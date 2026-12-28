"""Portable event stamp: hash event name and UTC timestamp into a JSON record."""
import argparse
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json

def stamp(name, notes="", now=None):
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None: raise ValueError("Timezone-aware date required")
    utc = now.astimezone(timezone.utc).isoformat()
    return {"name":name,"notes":notes,"timestamp_utc":utc,
            "timestamp_local":now.astimezone().isoformat(),"unix_epoch":now.timestamp(),
            "sha256_hash":hashlib.sha256((name+utc).encode("utf-8")).hexdigest()}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("input",type=Path,help="First line is event name; remaining lines are notes")
    p.add_argument("output",type=Path)
    a=p.parse_args()
    lines=a.input.read_text(encoding="utf-8").splitlines()
    if not lines or not lines[0].strip(): p.error("Missing event name")
    record=stamp(lines[0].strip(),"\n".join(lines[1:]))
    with a.output.open("x",encoding="utf-8") as f: json.dump(record,f,indent=2,ensure_ascii=False)
if __name__=="__main__": main()
