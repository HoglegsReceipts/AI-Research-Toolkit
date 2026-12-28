"""Correlate captured traffic metadata with device event markers by time window."""
import argparse
from collections import Counter
from datetime import datetime
import json
from pathlib import Path


def epoch_ms(row):
    for key in ("ts_epoch_ms","epoch_ms"):
        if row.get(key) is not None:return int(row[key])
    stamp=datetime.fromisoformat(row["ts"].replace("Z","+00:00"))
    if stamp.tzinfo is None:raise ValueError("Timestamp requires timezone")
    return int(stamp.timestamp()*1000)


def read(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def correlate(traffic, events, seconds=60):
    if seconds<=0:raise ValueError("Window must be positive")
    windows=[]
    timed=[(epoch_ms(r),r) for r in traffic]
    previous_endpoints=set()
    for event in events:
        if event.get("type") not in {"MARKER","MEMORY_WARNING","APP_BACKGROUND","APP_RESIGN_ACTIVE","CRASH_POINT"}:continue
        center=epoch_ms(event)
        rows=[r for t,r in timed if center-seconds*1000<=t<=center]
        counts=Counter(r.get("host","unknown") for r in rows)
        tags=Counter(tag for r in rows for tag in r.get("tags",[]))
        endpoints={r.get("endpoint_sha256") or str(r.get("host","unknown")) for r in rows}
        recurring=Counter((r.get("endpoint_sha256") or r.get("host","unknown"),tag) for r in rows for tag in r.get("tags",[]))
        latencies=[r["latency_ms"] for r in rows if isinstance(r.get("latency_ms"),(int,float))]
        windows.append({"anchor":event.get("type"),"epoch_ms":center,"event_label":event.get("data",{}).get("label"),
                        "requests":len(rows),"hosts":dict(counts),"tags":dict(tags),
                        "request_bytes":sum(r.get("request_bytes",r.get("request_size",0)) or 0 for r in rows),
                        "response_bytes":sum(r.get("response_bytes",r.get("response_size",0)) or 0 for r in rows),
                        "mean_latency_ms":sum(latencies)/len(latencies) if latencies else None,
                        "new_endpoints":sorted(endpoints-previous_endpoints),
                        "missing_endpoints":sorted(previous_endpoints-endpoints),
                        "recurring_tags":[{"endpoint":e,"tag":tag,"count":n} for (e,tag),n in recurring.items() if n>1]})
        previous_endpoints=endpoints
    return {"window_seconds":seconds,"windows":windows,
            "note":"Temporal association is not evidence that traffic caused an event."}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--traffic",type=Path,required=True)
    p.add_argument("--monitor",type=Path,required=True)
    p.add_argument("--window",type=int,default=60)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    result=correlate(read(a.traffic),read(a.monitor),a.window)
    with a.output.open("x",encoding="utf-8") as f:json.dump(result,f,indent=2)


if __name__=="__main__":main()
