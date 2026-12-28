"""mitmproxy addon for authorized lab traffic: metadata-only observations.

Load explicitly with mitmproxy -s traffic_metadata_addon.py in an authorized,
isolated test setup. This does not install interception certificates or bypass
pinning. Never logs request/response bodies, headers, query parameters, or URLs.
"""
import hashlib
from collections import defaultdict, deque
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time

# Set trusted hosts for your test environment; no unknown-host flag until supplied.
KNOWN_HOSTS = {h.strip().lower() for h in os.getenv("LAB_KNOWN_HOSTS","").split(",") if h.strip()}
OUT = Path(os.getenv("LAB_TRAFFIC_LOG","traffic_metadata.jsonl"))
WINDOW=60
MAX_RATE=10
MAX_UPLOAD=20000


def sha(data):
    return hashlib.sha256(data).hexdigest()


class MetadataAddon:
    def __init__(self):
        self.recent=defaultdict(deque)
    def response(self, flow):
        req=flow.request
        res=flow.response
        now=datetime.now(timezone.utc)
        host=req.host.lower()
        req_len=len(req.raw_content or b"")
        res_len=len(res.raw_content or b"")
        # Endpoint is a hash of host + path without query; host is kept for allowlist analysis.
        path=req.path.split("?",1)[0]
        endpoint=sha((host+path).encode())
        q=self.recent[endpoint]
        t=time.monotonic()
        while q and q[0]<t-WINDOW:q.popleft()
        q.append(t)
        flags=[]
        if KNOWN_HOSTS and host not in KNOWN_HOSTS:flags.append("HOST_NOT_ON_ALLOWLIST")
        if req_len>MAX_UPLOAD:flags.append("LARGE_REQUEST")
        if len(q)>MAX_RATE:flags.append("FREQUENT_ENDPOINT")
        row={"ts_epoch_ms":int(now.timestamp()*1000),"ts":now.isoformat(),"host":host,
             "endpoint_sha256":endpoint,"method":req.method,"status":res.status_code,
             "request_bytes":req_len,"response_bytes":res_len,"tags":flags}
        with OUT.open("a",encoding="utf-8") as f:f.write(json.dumps(row)+"\n")
    def error(self, flow):
        now=datetime.now(timezone.utc)
        row={"ts_epoch_ms":int(now.timestamp()*1000),"ts":now.isoformat(),
             "host":flow.request.host if flow.request else None,"tags":["CONNECTION_ERROR"]}
        with OUT.open("a",encoding="utf-8") as f:f.write(json.dumps(row)+"\n")


addons=[MetadataAddon()]
