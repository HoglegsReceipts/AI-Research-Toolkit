#!/usr/bin/env python3
"""End-to-end test against a loopback synthetic SSE endpoint; no API calls."""
import json, os, pathlib, socket, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
class Mock(BaseHTTPRequestHandler):
    def log_message(self,*a):pass
    def do_POST(self):
        body=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        self.send_response(200);self.send_header('Content-Type','text/event-stream');self.send_header('x-request-id','mock');self.send_header('_internal_trace',self.headers['_internal_trace']);self.end_headers()
        for text in ['The sky ','is blue.']:
            self.wfile.write(('data: '+json.dumps({'choices':[{'delta':{'content':text}}]})+'\n\n').encode());self.wfile.flush();time.sleep(.005)
        self.wfile.write(b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n')
def main():
    base=pathlib.Path(__file__).resolve().parent; mock=ThreadingHTTPServer(('127.0.0.1',0),Mock);threading.Thread(target=mock.serve_forever,daemon=True).start()
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    with tempfile.TemporaryDirectory() as tmp:
        cmd=lambda name,*args:[sys.executable,str(base/name),*args]
        proxy=subprocess.Popen(cmd('trace_proxy.py','--port',str(port),'--upstream',f'http://127.0.0.1:{mock.server_port}','--no-auth','--experimental-header'),cwd=tmp)
        try:
            for _ in range(100):
                try:
                    with socket.create_connection(('127.0.0.1',port),timeout=.1):break
                except OSError:time.sleep(.05)
            else:raise RuntimeError('proxy startup failed')
            subprocess.run(cmd('trace_runner.py','--model','mock','--proxy',f'http://127.0.0.1:{port}','--temperatures','.01,.9','--delays-ms','0,10','--reps','2','--metadata'),cwd=tmp,check=True)
            # The proxy writes its record after the last client byte is delivered.
            for _ in range(100):
                if (pathlib.Path(tmp)/'proxy.jsonl').exists() and len((pathlib.Path(tmp)/'proxy.jsonl').read_text().splitlines())==8:break
                time.sleep(.02)
            subprocess.run(cmd('trace_analyze.py'),cwd=tmp,check=True)
            report=json.loads((pathlib.Path(tmp)/'report.json').read_text()); assert len(report['conditions'])==4 and not report['issues'] and not report['orphan_proxy_ids'];assert all(c['complete_pairs']==2 and c['experimental_echo_count']==2 and c['pairwise_exact_disagreement']==0 for c in report['conditions'])
            # Negative test: corrupt one receiver digest and verify it is flagged.
            f=pathlib.Path(tmp)/'trials.jsonl'; rows=[json.loads(x) for x in f.read_text().splitlines()]; rows[0]['response_body_sha256']='0'*64; f.write_text(''.join(json.dumps(r)+'\n' for r in rows));subprocess.run(cmd('trace_analyze.py'),cwd=tmp,check=True)
            report=json.loads((pathlib.Path(tmp)/'report.json').read_text());assert any('response_boundary_digest_mismatch' in i['flags'] for i in report['issues']);print('PASS: 8 synthetic requests, 4 conditions, header echo, clean digest joins, injected digest mismatch detected.')
        finally:proxy.terminate();proxy.wait();mock.shutdown();mock.server_close()
if __name__=='__main__':main()
