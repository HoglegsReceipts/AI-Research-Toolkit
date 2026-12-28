#!/usr/bin/env python3
"""Join traces, flag observed boundary discrepancies, summarize each condition."""
import argparse, collections, json, statistics as st, sys

def read(path):
    with open(path,encoding='utf-8') as f: return [json.loads(x) for x in f if x.strip()]
def quantile(xs,q):
    if not xs:return None
    a=sorted(xs); k=(len(a)-1)*q; i=int(k); return round(a[i]+(a[min(i+1,len(a)-1)]-a[i])*(k-i),3)
def summary(xs):
    return {'n':len(xs),'median':quantile(xs,.5),'p95':quantile(xs,.95),'mad':None if not xs else round(st.median(abs(x-st.median(xs)) for x in xs),3)}
def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--trials',default='trials.jsonl'); p.add_argument('--proxy',default='proxy.jsonl'); p.add_argument('--out',default='report.json'); a=p.parse_args()
    trials=read(a.trials); by=collections.defaultdict(list); groups=collections.defaultdict(list); issues=[]; seen=set()
    for v in read(a.proxy): by[v['trace_id']].append(v)
    for t in trials:
        tid=t['trace_id']; flags=[]; matches=by[tid]; v=matches[0] if len(matches)==1 else None
        if tid in seen: flags.append('duplicate_trial_id')
        seen.add(tid)
        if len(matches)!=1: flags.append('missing_proxy_record' if not matches else 'duplicate_proxy_id')
        if t.get('proxy_trace_id')!=tid: flags.append('proxy_echo_missing_or_mismatch')
        if not t.get('complete'): flags.append('incomplete_trial')
        if v:
            if t['request_sha256']!=v['request_sha256']: flags.append('request_boundary_digest_mismatch')
            if not v.get('complete'): flags.append('incomplete_proxy')
            if v.get('complete') and t.get('complete') and t['response_body_sha256']!=v['response_body_sha256']: flags.append('response_boundary_digest_mismatch')
            for name,expected in [('_internal_trace',tid),('x-client-request-id',tid),('traceparent',v['traceparent'])]:
                actual=v.get('response_'+name)
                if actual is not None and actual!=expected: flags.append('upstream_'+name+'_echo_differs')
        if flags: issues.append({'trace_id':tid,'flags':flags})
        groups[(t['run_id'],t['model'],t['prompt_sha256'],t['temperature'],t['delay_ms'])].append((t,v))
    conditions=[]
    for (run,model,prompt,temp,delay),rows in sorted(groups.items()):
        valid=[(t,v) for t,v in rows if t['complete'] and v and v['complete']]
        counts=collections.Counter(t['output_sha256'] for t,v in valid); n=len(valid)
        # Probability of unequal exact outputs among pairs, not a semantic or chaos metric.
        disagreement=None if n<2 else 1-sum(c*(c-1) for c in counts.values())/(n*(n-1))
        conditions.append({'run_id':run,'model':model,'prompt_sha256':prompt,'temperature':temp,'delay_ms':delay,'trials':len(rows),'complete_pairs':n,'unique_outputs':len(counts),'pairwise_exact_disagreement':disagreement,'e2e_ms':summary([t['e2e_ms'] for t,v in valid]),'first_text_ms':summary([t['first_text_ms'] for t,v in valid if t['first_text_ms'] is not None]),'proxy_duration_ms':summary([v['duration_ms'] for t,v in valid]),'actual_delay_ms':summary([t['actual_delay_ms'] for t,v in valid]),'provider_processing_ms':summary([float(v['response_openai-processing-ms']) for t,v in valid if str(v.get('response_openai-processing-ms','')).replace('.','',1).isdigit()]),'experimental_echo_count':sum(v.get('response__internal_trace')==t['trace_id'] for t,v in valid)})
    report={'conditions':conditions,'issues':issues,'orphan_proxy_ids':sorted(set(by)-seen),'limitations':['Absent upstream echo is not proof of dropped internal context.','Exact text disagreement is not semantic divergence or deterministic chaos.','Remote internal processing cannot be localized by this capture.','Timing is client/proxy-observed; fragments are not token timestamps.']}
    with open(a.out,'w',encoding='utf-8') as f:json.dump(report,f,indent=2)
    print(f'{len(trials)} trials; {len(conditions)} conditions; {len(issues)} flagged trials; report: {a.out}')
if __name__=='__main__':main()
