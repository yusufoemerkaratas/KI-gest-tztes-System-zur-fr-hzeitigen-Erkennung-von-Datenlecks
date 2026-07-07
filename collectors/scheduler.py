import logging
import time
import schedule
from pathlib import Path
from datetime import datetime, timezone

from darknet_forum_collector_authenticated import AuthenticatedForumCollector, load_config
from js_collector import SPALeakCollector
from ransomwatch_collector import RansomwatchCollector
from paste_collector import PasteCollector
from ransomware_collector import RansomwareCollector
from ingestion_pipeline import run_pipeline

import os
import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from backend.db import SessionLocal
from backend.models import Source, CrawlJob

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] Scheduler — %(message)s",
)
logger = logging.getLogger(__name__)

CONFIG_PATH = Path(__file__).parent / "config" / "forums.yaml"


def _upsert_source(db, name: str, url: str) -> Source:
    s = db.query(Source).filter(Source.name == name).first()
    if not s:
        s = Source(name=name, url=url, is_active=True)
        db.add(s)
        db.commit()
        db.refresh(s)
    return s


def _apply_job_progress(db, job: CrawlJob, progress: dict) -> None:
    found = progress.get("found") or progress.get("documents_found") or 0
    new = progress.get("new") or progress.get("documents_new") or 0

    job.total_records = found
    job.inserted_records = new
    job.duplicate_records = max(0, found - new)
    job.error_count_transient = progress.get("errors_transient", job.error_count_transient or 0)
    job.error_count_persistent = progress.get("errors_persistent", job.error_count_persistent or 0)
    if "average_latency_ms" in progress:
        job.average_latency_ms = progress.get("average_latency_ms") or 0
    db.commit()


def _run_with_job(db, forum_id: str, source_url: str, run_fn, supports_progress: bool = False) -> None:
    """
    Wrap a collector's run() call with CrawlJob lifecycle tracking.
    Opens a 'running' job, calls run_fn(), then marks it 'completed' or 'failed'.
    """
    source = _upsert_source(db, forum_id, source_url)
    job = CrawlJob(
        source_id=source.id,
        status="running",
        total_records=0,
        inserted_records=0,
        duplicate_records=0,
        started_at=datetime.now(timezone.utc),
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    try:
        if supports_progress:
            result = run_fn(progress_callback=lambda progress: _apply_job_progress(db, job, progress))
        else:
            result = run_fn()
        if isinstance(result, int):
            found = result
            new = result
            job.total_records = found
            job.inserted_records = new
            job.duplicate_records = 0
            job.error_count_transient = 0
            job.error_count_persistent = 0
            job.average_latency_ms = 0
            job.status = "completed"
        elif isinstance(result, dict) and "error" not in result:
            found = result.get("found") or result.get("documents_found") or 0
            new   = result.get("new")   or result.get("documents_new")   or 0
            _apply_job_progress(db, job, result)

            # Alert if success rate (inserted/found) is too low and we found a significant number of records
            if found > 10 and (new / found) < 0.10:
                logger.warning(f"[{forum_id}] Alert: Low success rate! Only {new} inserted out of {found} found.")

            # Alert if too many persistent errors
            if job.error_count_persistent > 5:
                logger.error(f"[{forum_id}] Alert: High persistent errors detected! ({job.error_count_persistent} errors)")
                
            job.status = "completed"
        else:
            job.status = "failed"
    except Exception as e:
        logger.error(f"[{forum_id}] collector error: {e}")
        job.status = "failed"
    finally:
        job.finished_at = datetime.now(timezone.utc)
        db.commit()


def mark_orphaned_running_jobs() -> None:
    db = SessionLocal()
    try:
        orphaned = db.query(CrawlJob).filter(CrawlJob.status == "running").all()
        if not orphaned:
            return

        now = datetime.now(timezone.utc)
        for crawl_job in orphaned:
            crawl_job.status = "failed"
            crawl_job.finished_at = crawl_job.finished_at or now
        db.commit()
        logger.warning("Marked %s orphaned running crawl job(s) as failed after collector startup.", len(orphaned))
    except Exception as e:
        logger.error(f"Could not mark orphaned crawl jobs: {e}")
        db.rollback()
    finally:
        db.close()


def _make_collector(forum_cfg: dict, defaults: dict):
    """
    Return the correct collector based on the `type` field of the forum configuration.

    type: spa  → SPALeakCollector  (Playwright, JavaScript render)
    type: forum (default) → AuthenticatedForumCollector (requests + BS4)
    """
    forum_type = forum_cfg.get("type", "forum")
    if forum_type == "spa":
        logger.info(f"[scheduler] SPA collector selected: {forum_cfg['id']}")
        return SPALeakCollector(forum_cfg, defaults)
    logger.info(f"[scheduler] Forum collector selected: {forum_cfg['id']}")
    return AuthenticatedForumCollector(forum_cfg, defaults)


def job():
    logger.info("Starting scheduled scraping task...")
    db = SessionLocal()
    try:
        # 1. Forum / SPA collectors
        try:
            forums, defaults = load_config(CONFIG_PATH)
            for forum_cfg in forums:
                collector = _make_collector(forum_cfg, defaults)
                source_url = forum_cfg.get("base_url") or ""
                try:
                    _run_with_job(db, forum_cfg["id"], source_url, collector.run)
                finally:
                    collector.close()
        except Exception as e:
            logger.error(f"Config load or collector error: {e}")

        # 2. Clearnet: Ransomwatch public feed (no Tor, no login)
        try:
            rw = RansomwatchCollector()
            _run_with_job(
                db,
                "ransomwatch",
                "https://raw.githubusercontent.com/joshhighet/ransomwatch/main/posts.json",
                rw.run,
            )
            rw.close()
        except Exception as e:
            logger.error(f"[ransomwatch] Collector error: {e}")

        # 3. Paste sites (pastebin, paste.ee)
        try:
            pc = PasteCollector()
            _run_with_job(db, "paste_sites", "https://pastebin.com", pc.run)
        except Exception as e:
            logger.error(f"[paste] Collector error: {e}")

        # 4. Ransomware sites (tor + clearnet)
        try:
            rc = RansomwareCollector()
            _run_with_job(
                db,
                "ransomware_sites",
                "ransomware_sites.yaml",
                rc.run,
                supports_progress=True,
            )
            rc.close()
        except Exception as e:
            logger.error(f"[ransomware_sites] Collector error: {e}")

        logger.info("Scraping completed. Starting ingestion pipeline...")

        # 3. Pipeline — raw_storage → database
        try:
            run_pipeline()
        except Exception as e:
            logger.error(f"Pipeline error: {e}")

    finally:
        db.close()

    logger.info("Scheduled task completed.")
    
def check_db_for_jobs():
    db = SessionLocal()
    try:
        pending_jobs = db.query(CrawlJob).filter(CrawlJob.status == "running").all()
        if not pending_jobs:
            return

        forums, defaults = load_config(CONFIG_PATH)
        forums_by_id = {f["id"]: f for f in forums}

        for cj in pending_jobs:
            source = db.query(Source).filter(Source.id == cj.source_id).first()
            if not source:
                cj.status = "failed"
                db.commit()
                continue
                
            collector = None
            if source.name == "ransomwatch":
                logger.info(f"Picked up manual/stuck job {cj.id} for source {source.name}")
                collector = RansomwatchCollector()
            elif source.name == "paste_sites":
                logger.info(f"Picked up manual/stuck job {cj.id} for source {source.name}")
                collector = PasteCollector()
            elif source.name == "ransomware_sites":
                logger.info(f"Picked up manual/stuck job {cj.id} for source {source.name}")
                collector = RansomwareCollector()
            else:
                forum_cfg = forums_by_id.get(source.name)
                if not forum_cfg:
                    logger.error(f"Source {source.name} not configured in forums.yaml")
                    cj.status = "failed"
                    db.commit()
                    continue
                logger.info(f"Picked up manual/stuck job {cj.id} for source {source.name}")
                collector = _make_collector(forum_cfg, defaults)

            try:
                if source.name == "ransomware_sites":
                    collector.run(progress_callback=lambda progress, job=cj: _apply_job_progress(db, job, progress))
                else:
                    collector.run()
                cj.status = "completed"
            except Exception as e:
                logger.error(f"[{source.name}] API triggered collector error: {e}")
                cj.status = "failed"
            finally:
                if hasattr(collector, "close") and callable(collector.close):
                    collector.close()
                cj.finished_at = datetime.now(timezone.utc)
                db.commit()
                
        # Run pipeline after manual jobs
        run_pipeline()
    except Exception as e:
        logger.error(f"DB polling error: {e}")
    finally:
        db.close()

def start_scheduler():
    logger.info("Scheduler started. First run immediately, then every 3 hours.")
    mark_orphaned_running_jobs()
    job()
    schedule.every(3).hours.do(job)
    while True:
        schedule.run_pending()
        check_db_for_jobs()
        time.sleep(10)


if __name__ == "__main__":
    start_scheduler()
