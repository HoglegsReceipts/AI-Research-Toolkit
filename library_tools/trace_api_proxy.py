#!/usr/bin/env python3
"""Loopback-only streaming API proxy. Never logs authorization or raw text."""
import argparse, hashlib, json, os, re, threading, time, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
import httpx

MAX_BODY = 8 * 1024 * 1024
HEX = re.compile(r'^[0-9a-f]{32}$')

def digest(b): return hashlib.sha256(b).hexdigest()
def now(): return time.perf_counter_ns()
def ms(a,b): return (b-a)/1e6

class Proxy(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'
    def log_message(self, *args): pass
    def do_POST(self):
        if self.path != '/v1/chat/completions':
            self.send_error(404); return
        try:
            n = int(self.headers.get('Content-Length', '-1'))
            if not 0 <= n <= MAX_BODY: raise ValueError()
            raw = self.rfile.read(n)
            body = json.loads(raw)
            if not isinstance(body, dict): raise ValueError()
        except (ValueError, TypeError):
            self.send_error(400); return
        tid = self.headers.get('X-Client-Request-Id', '')
        if not HEX.fullmatch(tid): tid = uuid.uuid4().hex
        span = uuid.uuid4().hex[:16]
        tp = f'00-{tid}-{span}-01'
        headers = {'Content-Type':'application/json', 'Accept-Encoding':'identity',
                   'X-Client-Request-Id':tid, 'traceparent':tp}
        if self.server.experimental: headers['_internal_trace'] = tid
        if self.server.key: headers['Authorization'] = 'Bearer ' + self.server.key
        ev = {'trace_id':tid,'span_id':span,'traceparent':tp,'wall_ns':time.time_ns(),
              'request_sha256':digest(raw),'temperature':body.get('temperature'),
              'experimental_header_sent':self.server.experimental}
        start = now(); sent = False; h = hashlib.sha256(); count = 0; first = None; last = None; gaps = []
        try:
            with self.server.client.stream('POST',self.server.upstream + self.path,content=raw,headers=headers) as r:
                header_time = now(); ev.update(status=r.status_code,header_ms=ms(start,header_time))
                for name in ('x-request-id','x-client-request-id','traceparent','_internal_trace','openai-processing-ms'):
                    ev['response_'+name] = r.headers.get(name)
                self.send_response(r.status_code)
                self.send_header('Content-Type',r.headers.get('content-type','application/octet-stream'))
                self.send_header('X-Trace-Id',tid)
                self.send_header('Connection','close')
                self.end_headers(); sent = True
                for chunk in r.iter_bytes():
                    t = now()
                    if first is None: first = t
                    if last is not None: gaps.append(ms(last,t))
                    last = t; count += 1; h.update(chunk)
                    self.wfile.write(chunk); self.wfile.flush()
            ev['complete'] = True
        except (httpx.HTTPError,OSError) as exc:
            ev.update(complete=False,error=type(exc).__name__)
            if not sent:
                try: self.send_error(502)
                except OSError: pass
        finally:
            ev.update(duration_ms=ms(start,now()),first_body_ms=None if first is None else ms(start,first),
                      body_chunks=count,chunk_gaps_ms=gaps,response_body_sha256=h.hexdigest())
            with self.server.log_lock:
                with open(self.server.log_path,'a',encoding='utf-8') as f: f.write(json.dumps(ev)+'\n')
            self.close_connection = True

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--upstream',required=True); p.add_argument('--port',type=int,default=8765)
    p.add_argument('--log',default='proxy.jsonl'); p.add_argument('--experimental-header',action='store_true')
    p.add_argument('--no-auth',action='store_true',help='For local mock only')
    a=p.parse_args(); u=urlsplit(a.upstream)
    if u.scheme not in ('http','https') or not u.hostname or u.username or u.password or u.path not in ('','/') or u.query or u.fragment: p.error('upstream must be an HTTP(S) origin')
    local=u.hostname in ('localhost','127.0.0.1','::1')
    if u.scheme != 'https' and not local: p.error('nonlocal upstream requires HTTPS')
    if a.no_auth and not local: p.error('--no-auth requires local upstream')
    if not a.no_auth and (u.scheme != 'https' or u.hostname != 'api.openai.com' or u.port not in (None, 443)):
        p.error('Authenticated requests are restricted to https://api.openai.com')
    if a.experimental_header and not local: p.error('Experimental headers are for local mock only')
    key=None if a.no_auth else os.environ.get('OPENAI_API_KEY')
    if not key and not a.no_auth: p.error('set OPENAI_API_KEY')
    s=ThreadingHTTPServer(('127.0.0.1',a.port),Proxy); s.upstream=a.upstream.rstrip('/'); s.key=key
    s.experimental=a.experimental_header; s.log_path=a.log; s.log_lock=threading.Lock()
    with httpx.Client(timeout=httpx.Timeout(120,connect=15),follow_redirects=False,trust_env=False) as client:
        s.client=client
        try: s.serve_forever()
        except KeyboardInterrupt: pass
        finally: s.server_close()
if __name__=='__main__': main()
