#!/usr/bin/env python3
"""Randomized temperature × delay experiment; captures SSE and content fingerprints."""
import argparse, hashlib, itertools, json, random, re, time, uuid
import httpx

def sha(b): return hashlib.sha256(b).hexdigest()
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--model',required=True); p.add_argument('--prompt',default='Explain why the sky appears blue in exactly three sentences.')
    p.add_argument('--proxy',default='http://127.0.0.1:8765'); p.add_argument('--temperatures',default='.01,.1,.3,.5,.7,.9')
    p.add_argument('--delays-ms',default='0,10,50,100,250'); p.add_argument('--reps',type=int,default=2)
    p.add_argument('--seed',type=int,default=42); p.add_argument('--max-tokens',type=int,default=128)
    p.add_argument('--metadata',action='store_true',help='Add trace ID to request metadata when supported')
    p.add_argument('--save-text',action='store_true',help='Store response text for analysis; may contain sensitive data')
    p.add_argument('--out',default='trials.jsonl'); a=p.parse_args()
    from urllib.parse import urlsplit
    u=urlsplit(a.proxy)
    if u.scheme!='http' or u.hostname not in ('localhost','127.0.0.1','::1') or u.username or u.password: p.error('use a loopback HTTP proxy')
    ts=[float(v) for v in a.temperatures.split(',')]; ds=[float(v) for v in a.delays_ms.split(',')]
    if a.reps<1 or a.max_tokens<1 or any(not 0<=t<=2 for t in ts) or any(not 0<=d<=60000 for d in ds): p.error('invalid experiment bounds')
    plan=list(itertools.product(ts,ds,range(a.reps))); random.Random(a.seed).shuffle(plan)
    run_id=uuid.uuid4().hex
    with httpx.Client(timeout=130,trust_env=False) as client,open(a.out,'a',encoding='utf-8') as f:
        for order,(temp,delay,rep) in enumerate(plan):
            tid=uuid.uuid4().hex; body={'model':a.model,'messages':[{'role':'user','content':a.prompt}], 'temperature':temp,'stream':True,'stream_options':{'include_usage':True},'max_completion_tokens':a.max_tokens}
            if a.metadata: body['metadata']={'trace_id':tid}
            raw=json.dumps(body,separators=(',',':'),ensure_ascii=False).encode(); t0=time.perf_counter_ns(); time.sleep(delay/1000); t1=time.perf_counter_ns()
            ev={'run_id':run_id,'trace_id':tid,'seed':a.seed,'order':order,'rep':rep,'model':a.model,'temperature':temp,'delay_ms':delay,'actual_delay_ms':(t1-t0)/1e6,'prompt_sha256':sha(a.prompt.encode()),'request_sha256':sha(raw)}
            chunks=[]; first=None; last=None; gaps=[]; done=False; finish=None; usage=None; wire=hashlib.sha256(); pending=b''
            def consume(line):
                nonlocal first,last,done,finish,usage
                if not line.startswith(b'data:'): return
                data=line[5:].strip()
                if data==b'[DONE]': done=True; return
                try: obj=json.loads(data)
                except (ValueError,UnicodeError): ev['malformed_sse']=ev.get('malformed_sse',0)+1; return
                if obj.get('error'): ev['stream_error']=True
                if obj.get('usage'): usage=obj['usage']
                for c in obj.get('choices',[]):
                    if c.get('finish_reason'): finish=c['finish_reason']
                    part=c.get('delta',{}).get('content')
                    if isinstance(part,str) and part:
                        tick=time.perf_counter_ns()
                        if first is None: first=tick
                        if last is not None: gaps.append((tick-last)/1e6)
                        last=tick; chunks.append(part)
            try:
                with client.stream('POST',a.proxy.rstrip('/')+'/v1/chat/completions',content=raw,headers={'Content-Type':'application/json','X-Client-Request-Id':tid}) as r:
                    ev.update(status=r.status_code,header_ms=(time.perf_counter_ns()-t1)/1e6,proxy_trace_id=r.headers.get('X-Trace-Id'))
                    for b in r.iter_bytes():
                        wire.update(b)
                        if r.is_success:
                            pending+=b
                            while b'\n' in pending:
                                line,pending=pending.split(b'\n',1); consume(line.rstrip(b'\r'))
                    if pending and r.is_success: consume(pending)
            except (httpx.HTTPError,OSError) as exc: ev['error']=type(exc).__name__
            output=''.join(chunks)
            ev.update(e2e_ms=(time.perf_counter_ns()-t1)/1e6,first_text_ms=None if first is None else (first-t1)/1e6,fragment_gaps_ms=gaps,output_sha256=sha(output.encode()),response_body_sha256=wire.hexdigest(),characters=len(output),finish_reason=finish,usage=usage,sse_done=done,complete=done and finish is not None and not ev.get('error') and not ev.get('stream_error') and not ev.get('malformed_sse') and ev.get('status')==200)
            if a.save_text: ev['output']=output
            f.write(json.dumps(ev)+'\n'); f.flush(); print(f'{order+1}/{len(plan)} {tid} status={ev.get("status")} complete={ev["complete"]}',flush=True)
if __name__=='__main__': main()
