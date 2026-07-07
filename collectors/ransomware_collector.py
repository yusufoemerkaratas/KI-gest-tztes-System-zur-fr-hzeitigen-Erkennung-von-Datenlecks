import hashlib
import json
import logging
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import urljoin

import yaml
from bs4 import BeautifulSoup

from tor_manager import TorManager

logger = logging.getLogger(__name__)

_CONFIG_PATH  = Path(__file__).parent / "config" / "ransomware_sites.yaml"
_DELTA_CONFIG_PATH = Path(__file__).parent / "config" / "ransomware_sites_ransomlook_delta.yaml"
_STORAGE_ROOT = Path(__file__).parent / "raw_storage"
_HASH_INDEX   = _STORAGE_ROOT / "ransomware_sites_hashes.json"
_SOURCE_ID    = "ransomware_sites"
_CARD_CLASS_RE = re.compile(
    r"(victim|leak|target|company|post|card|entry|item|listing|publication|case)",
    re.IGNORECASE,
)
_CARD_TEXT_RE = re.compile(
    r"\b(leak|leaked|published|victim|company|download|data|database|status|"
    r"country|revenue|employees|gb|mb|tb|records?)\b",
    re.IGNORECASE,
)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()

def _load_seen_hashes() -> set:
    if _HASH_INDEX.exists():
        with open(_HASH_INDEX) as f:
            return set(json.load(f))
    return set()

def _save_seen_hashes(hashes: set) -> None:
    _HASH_INDEX.parent.mkdir(parents=True, exist_ok=True)
    with open(_HASH_INDEX, "w") as f:
        json.dump(sorted(hashes), f)

def _save_doc(doc: dict) -> None:
    out = _STORAGE_ROOT / _SOURCE_ID
    out.mkdir(parents=True, exist_ok=True)
    fname = f"{doc['content_hash'][:16]}_{int(time.time())}.json"
    with open(out / fname, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=2)


def _slug_key(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(value or "").strip().lower()).strip("_")


def _group_keys(group: dict) -> set:
    return {
        key for key in (
            _slug_key(group.get("id")),
            _slug_key(group.get("name")),
        )
        if key
    }


def _load_config_file(path: Path) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def _merge_locations(base_locations: list, extra_locations: list) -> list:
    seen_urls = {loc.get("url") for loc in base_locations if loc.get("url")}
    merged = list(base_locations)
    for loc in extra_locations:
        url = loc.get("url")
        if not url or url in seen_urls:
            continue
        merged.append(loc)
        seen_urls.add(url)
    return merged


def _load_ransomware_config() -> dict:
    config = _load_config_file(_CONFIG_PATH)
    groups = config.get("groups", [])

    if not _DELTA_CONFIG_PATH.exists():
        return config

    delta = _load_config_file(_DELTA_CONFIG_PATH)
    groups_by_key = {}
    for group in groups:
        for key in _group_keys(group):
            groups_by_key[key] = group

    for extra_group in delta.get("groups", []):
        keys = _group_keys(extra_group)
        existing = next((groups_by_key[key] for key in keys if key in groups_by_key), None)
        if existing is None:
            groups.append(extra_group)
            for key in keys:
                groups_by_key[key] = extra_group
            continue

        existing["locations"] = _merge_locations(
            existing.get("locations", []),
            extra_group.get("locations", []),
        )
        existing["enabled"] = bool(existing.get("enabled")) or bool(extra_group.get("enabled"))
        for key in keys:
            groups_by_key[key] = existing

    config["groups"] = groups
    return config


class RansomwareCollector:
    def __init__(self, timeout: int = 45):
        self.timeout = timeout
        self.tor = TorManager()
        self.seen_hashes = _load_seen_hashes()

    def _clean_soup(self, raw_html: str) -> BeautifulSoup:
        soup = BeautifulSoup(raw_html, "lxml")
        
        # Remove script and style elements
        for script in soup(["script", "style"]):
            script.decompose()
        return soup

    def _to_doc(self, group_name: str, url: str, raw_html: str) -> dict:
        soup = self._clean_soup(raw_html)
        text = soup.get_text(separator="\n", strip=True)
        
        body = (
            f"Ransomware Group: {group_name}\n"
            f"URL: {url}\n"
            f"Content:\n{text}"
        )
        content_hash = _sha256(body)

        links = []
        for a in soup.find_all("a", href=True):
            links.append({"url": a["href"], "text": a.get_text(strip=True)})

        return {
            "forum_id":       _SOURCE_ID,
            "forum_name":     "Ransomware Leak Sites",
            "title":          f"{group_name} Leak Site Dump",
            "author":         group_name,
            "body_preview":   text[:500],
            "full_body_text": text,
            "detected_links": links[:50],  # Limit links to avoid massive payloads
            "high_risk":      True,
            "category":       group_name,
            "timestamp":      datetime.now(timezone.utc).isoformat(),
            "thread_url":     url,
            "source_url":     url,
            "source_type":    "ransomware",
            "content_hash":   content_hash,
            "raw_content":    raw_html,
            "fetched_at":     datetime.now(timezone.utc).isoformat(),
            "crawl_job_id":   "",
        }

    def _candidate_card_elements(self, soup: BeautifulSoup) -> list:
        candidates = []
        for tag in soup.find_all(["article", "li", "tr"]):
            candidates.append(tag)

        for tag in soup.find_all(True):
            classes = " ".join(tag.get("class", []))
            marker = " ".join(
                str(value)
                for value in (
                    classes,
                    tag.get("id", ""),
                    tag.get("data-testid", ""),
                    tag.get("role", ""),
                )
            )
            if _CARD_CLASS_RE.search(marker):
                candidates.append(tag)

        seen = set()
        unique = []
        for tag in candidates:
            ident = id(tag)
            if ident in seen:
                continue
            seen.add(ident)
            unique.append(tag)
        return unique

    def _has_card_marker(self, tag) -> bool:
        classes = " ".join(tag.get("class", []))
        marker = " ".join(
            str(value)
            for value in (
                classes,
                tag.get("id", ""),
                tag.get("data-testid", ""),
                tag.get("role", ""),
            )
        )
        return bool(_CARD_CLASS_RE.search(marker))

    def _card_title(self, tag, fallback: str) -> str:
        for selector in ["h1", "h2", "h3", "h4", "a", "strong", "b"]:
            el = tag.find(selector)
            if el:
                title = el.get_text(" ", strip=True)
                if title:
                    return title[:255]

        lines = [line.strip() for line in tag.get_text("\n", strip=True).splitlines()]
        for line in lines:
            if len(line) >= 3:
                return line[:255]
        return fallback[:255]

    def _card_links(self, tag, base_url: str) -> list:
        links = []
        seen_urls = set()
        for a in tag.find_all("a", href=True):
            absolute = urljoin(base_url, a["href"])
            if absolute in seen_urls:
                continue
            seen_urls.add(absolute)
            links.append({"url": absolute, "text": a.get_text(" ", strip=True)})
        return links[:50]

    def _to_leak_doc(
        self,
        group_name: str,
        url: str,
        card_html: str,
        card_text: str,
        title: str,
        links: list,
        index: int,
    ) -> dict:
        body = (
            f"Ransomware Group: {group_name}\n"
            f"URL: {url}\n"
            f"Leak Title: {title}\n"
            f"Content:\n{card_text}"
        )
        content_hash = _sha256(body)
        now = datetime.now(timezone.utc).isoformat()

        return {
            "forum_id":       _SOURCE_ID,
            "forum_name":     "Ransomware Leak Sites",
            "title":          title or f"{group_name} Leak",
            "author":         group_name,
            "body_preview":   card_text[:500],
            "full_body_text": card_text,
            "detected_links": links,
            "high_risk":      True,
            "category":       group_name,
            "timestamp":      now,
            "thread_url":     links[0]["url"] if links else url,
            "source_url":     url,
            "source_type":    "ransomware",
            "content_hash":   content_hash,
            "raw_content":    card_html,
            "fetched_at":     now,
            "crawl_job_id":   "",
            "extraction_method": "ransomware_card",
            "leak_index":     index,
        }

    def _extract_leak_docs(self, group_name: str, url: str, raw_html: str) -> list:
        soup = self._clean_soup(raw_html)
        page_text = soup.get_text("\n", strip=True)
        if len(page_text) < 80:
            return []

        accepted = []
        for tag in self._candidate_card_elements(soup):
            text = tag.get_text("\n", strip=True)
            normalized = re.sub(r"\s+", " ", text).strip()
            if len(normalized) < 40 or len(normalized) > 4000:
                continue
            if len(normalized) > len(re.sub(r"\s+", " ", page_text).strip()) * 0.8:
                continue
            if tag.name in ("li", "tr") and not self._has_card_marker(tag) and not _CARD_TEXT_RE.search(normalized):
                continue
            if not tag.find("a", href=True) and not _CARD_TEXT_RE.search(normalized):
                continue
            if any(existing is tag or existing in tag.parents or tag in existing.parents for existing in accepted):
                continue
            accepted.append(tag)

        docs = []
        seen_hashes = set()
        for index, tag in enumerate(accepted, start=1):
            text = tag.get_text("\n", strip=True)
            normalized = re.sub(r"\n{3,}", "\n\n", text).strip()
            title = self._card_title(tag, f"{group_name} Leak #{index}")
            links = self._card_links(tag, url)
            doc = self._to_leak_doc(
                group_name,
                url,
                str(tag),
                normalized,
                title,
                links,
                index,
            )
            if doc["content_hash"] in seen_hashes:
                continue
            seen_hashes.add(doc["content_hash"])
            docs.append(doc)
        return docs

    def run(self, progress_callback: Optional[Callable[[dict], None]] = None) -> dict:
        if not _CONFIG_PATH.exists():
            logger.error(f"[ransomware_sites] Config not found: {_CONFIG_PATH}")
            return {"forum_id": _SOURCE_ID, "found": 0, "new": 0}

        try:
            config = _load_ransomware_config()
        except Exception as e:
            logger.error(f"[ransomware_sites] Error parsing YAML: {e}")
            return {"forum_id": _SOURCE_ID, "found": 0, "new": 0}

        groups = config.get("groups", [])
        
        # Filter enabled groups
        enabled_groups = [g for g in groups if g.get("enabled", False)]
        logger.info(f"[ransomware_sites] Found {len(enabled_groups)} enabled groups out of {len(groups)}")
        
        found = 0
        new = 0
        errors_persistent = 0

        def emit_progress() -> None:
            if progress_callback is None:
                return
            progress_callback(
                {
                    "found": found,
                    "new": new,
                    "errors_persistent": errors_persistent,
                }
            )

        for group in enabled_groups:
            group_name = group.get("name", "Unknown")
            locations = group.get("locations", [])
            
            # Find an available location (prefer .onion, but any available is fine)
            available_locs = [loc for loc in locations if loc.get("available", False)]
            if not available_locs:
                continue
                
            # Try to fetch from the first available location
            success = False
            for loc in available_locs:
                url = loc.get("url")
                if not url:
                    continue
                
                logger.info(f"[ransomware_sites] Fetching {group_name} via {url}")
                try:
                    resp = self.tor.fetch(url, timeout=self.timeout)
                    if resp and resp.status_code == 200:
                        raw_html = resp.text
                        docs = self._extract_leak_docs(group_name, url, raw_html)
                        if not docs:
                            docs = [self._to_doc(group_name, url, raw_html)]
                        
                        found += len(docs)
                        saved = 0
                        for doc in docs:
                            if doc["content_hash"] not in self.seen_hashes:
                                _save_doc(doc)
                                self.seen_hashes.add(doc["content_hash"])
                                new += 1
                                saved += 1

                        if saved:
                            logger.info(
                                f"[ransomware_sites] ✓ Saved {saved}/{len(docs)} new leak document(s) for {group_name}"
                            )
                        else:
                            logger.info(f"[ransomware_sites] - Content unchanged for {group_name}")
                            
                        success = True
                        emit_progress()
                        break # Successfully fetched one mirror, move to next group
                    else:
                        logger.warning(f"[ransomware_sites] ✗ Failed to fetch {url}")
                except Exception as e:
                    logger.error(f"[ransomware_sites] ✗ Error fetching {url}: {e}")
                    
            if not success:
                errors_persistent += 1
                logger.warning(f"[ransomware_sites] ✗ All mirrors failed for {group_name}")
                emit_progress()

        _save_seen_hashes(self.seen_hashes)
        logger.info(f"[ransomware_sites] Run complete — found={found}, new={new}")
        
        return {
            "forum_id": _SOURCE_ID,
            "found": found,
            "new": new,
            "errors_persistent": errors_persistent,
        }

    def close(self) -> None:
        if self.tor:
            self.tor.close()


if __name__ == "__main__":
    import sys
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        stream=sys.stdout,
    )
    c = RansomwareCollector()
    result = c.run()
    c.close()
    print(f"\nResult: {result}")
