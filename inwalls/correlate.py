"""Join recorded traffic to event markers using a backward time window."""
import argparse
from bisect import bisect_left, bisect_right
from datetime import datetime
import json
from pathlib import Path


def millis(row):
    for field in ("epoch_ms", "ts_epoch_ms"):
        if field in row:
            return int(row[field])
    instant = datetime.fromisoformat(row["ts"])
    if instant.tzinfo is None:
        raise ValueError("ISO timestamps require a UTC offset")
    return round(instant.timestamp() * 1000)


def join(events, traffic, window=5000):
    if window < 0:
        raise ValueError("Negative window")
    rows = sorted(traffic, key=millis)
    times = [millis(row) for row in rows]
    for event in events:
        end = millis(event)
        selected = rows[bisect_left(times, end-window):bisect_right(times, end)]
        yield dict(event=event["type"], epoch_ms=end, total=len(selected),
                   server_errors=sum(500 <= int(r.get("status") or 0) < 600 for r in selected),
                   slow=sum(float(r.get("latency_ms") or 0) > 2000 for r in selected))


def read(path):
    with path.open(encoding="utf8") as stream:
        return [json.loads(line) for line in stream if line.strip()]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=Path)
    parser.add_argument("traffic", type=Path)
    parser.add_argument("--ms", type=int, default=5000)
    args = parser.parse_args()
    for result in join(read(args.events), read(args.traffic), args.ms):
        print(json.dumps(result))
