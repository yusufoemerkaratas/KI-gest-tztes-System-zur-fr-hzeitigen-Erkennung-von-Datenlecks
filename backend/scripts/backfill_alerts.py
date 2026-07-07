import argparse
import sys
from pathlib import Path


sys.path.append(str(Path(__file__).resolve().parents[1]))

from alert_generator import generate_alert  # noqa: E402
from db import SessionLocal  # noqa: E402
from models import Alert, LeakRecord  # noqa: E402


def iter_candidate_records(db, limit=None):
    query = (
        db.query(LeakRecord)
        .outerjoin(Alert, Alert.leak_record_id == LeakRecord.id)
        .filter(Alert.id.is_(None))
        .filter(LeakRecord.classification.in_(("suspicious", "high-risk")))
        .filter(LeakRecord.risk_score >= 60)
        .filter(LeakRecord.is_false_positive.is_(False))
        .order_by(LeakRecord.collected_at.asc(), LeakRecord.id.asc())
    )
    if limit is not None:
        query = query.limit(limit)
    return query.all()


def backfill_alerts(limit=None, apply=False):
    db = SessionLocal()
    inspected = 0
    created = 0

    try:
        for record in iter_candidate_records(db, limit):
            inspected += 1
            alert = generate_alert(db, record)
            if alert is not None:
                created += 1
                if not apply:
                    db.delete(alert)
                    db.commit()

        return {"inspected": inspected, "created": created, "apply": apply}
    finally:
        db.close()


def main():
    parser = argparse.ArgumentParser(description="Backfill missing security alerts.")
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()

    result = backfill_alerts(limit=args.limit, apply=args.apply)
    mode = "applied" if result["apply"] else "dry-run"
    print(
        f"{mode}: inspected={result['inspected']} "
        f"created={result['created']}"
    )


if __name__ == "__main__":
    main()
