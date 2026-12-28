"""Append a manual UTC marker to an event log."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path


def mark(path, label):
    now = datetime.now(timezone.utc)
    path.parent.mkdir(parents=True, exist_ok=True)
    row = dict(type=label, ts=now.isoformat(), epoch_ms=int(now.timestamp()*1000))
    with path.open("a", encoding="utf8") as stream:
        stream.write(json.dumps(row) + "\n")
    return row


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("--label", default="MARKER")
    args = parser.parse_args()
    print(json.dumps(mark(args.path, args.label)))
