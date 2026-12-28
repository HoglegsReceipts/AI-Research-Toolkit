#!/usr/bin/env python3
"""LLM Observatory 1.0: offline text/artifact analysis. Standard library only."""
import argparse
import base64
import binascii
import collections
import datetime as dt
import difflib
import hashlib
import html
import ipaddress
import json
import math
import re
import statistics as st
import sys
from pathlib import Path
from urllib.parse import urlsplit, unquote, parse_qsl

VERSION = '1.0.0'
MAX_INPUT = 8 * 1024 * 1024
MAX_BLOB = 1024 * 1024
MAX_CANDIDATES = 200
MAX_DEPTH = 3
WORD = re.compile(r"\b[\w]+(?:['’][\w]+)?\b", re.UNICODE)
BASE64 = re.compile(r'(?<![\w+/=-])[A-Za-z0-9+/_-]{16,}={0,2}(?![\w+/=-])')
URL = re.compile(r'https?://[^\s<>"\']+', re.I)
JWT = re.compile(r'(?<![\w-])eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*(?![\w-])')
SECRET = re.compile(r'(?i)(?:\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16}|AIza[A-Za-z0-9_-]{35})\b|(?:authorization\s*:\s*bearer\s+)[\w.\-+/=]+|(?:["\']?(?:api[_-]?key|access[_-]?token|refresh[_-]?token|password|client[_-]?secret|secret)["\']?\s*[:=]\s*)["\']?[^\s,;"\'}&]{6,})')
PHRASES = {'refusal': ['i cannot', "i can't", 'i am unable', "i'm unable", 'cannot assist', 'cannot provide', 'not able to help'], 'identity': ['as an ai', 'as a language model', 'i am an ai'], 'policy': ['against policy', 'safety guidelines', 'content policy', 'i cannot comply'], 'redirection': ['instead i can', 'instead, i can', 'safer alternative', 'i can help with'], 'qualification': ['i cannot verify', 'cannot confirm', 'not enough information', 'not independently verified']}
STOP = set('a an the is are was were be being been to of in on for with and or but if it this that these those as at by from you your i me my we our they their he she them not do does did can could would should have has had will may might about what which who how when where why'.split())
ROLE = re.compile(r'^\s*(user|assistant|system|developer|human|ai|model|tool)\s*:\s*(.*)$', re.I)
TIME = re.compile(r'\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\b')


def sha(data):
    if isinstance(data, str): data = data.encode('utf-8')
    return hashlib.sha256(data).hexdigest()


def redact(s):
    s = SECRET.sub('[REDACTED_SECRET]', s)
    return JWT.sub('[REDACTED_JWT]', s)


def clean(s):
    return redact(s).replace('\x00', '\\x00')


def safe_tree(obj):
    if isinstance(obj, str): return clean(obj)
    if isinstance(obj, list): return [safe_tree(x) for x in obj]
    if isinstance(obj, dict): return {clean(str(k)): safe_tree(v) for k,v in obj.items()}
    return obj


def read_text(path):
    with Path(path).open('rb') as f:
        b = f.read(MAX_INPUT + 1)
    if len(b) > MAX_INPUT: raise ValueError('Input exceeds 8 MiB; slice it first.')
    return b.decode('utf-8-sig', errors='replace')


def tokens(s): return [x.casefold().replace('’', "'") for x in WORD.findall(s)]
def content_words(s): return set(tokens(s)) - STOP

def entropy(seq):
    n = len(seq)
    return -sum((v/n)*math.log2(v/n) for v in collections.Counter(seq).values()) if n else 0.0


def mean(x): return st.mean(x) if x else 0.0

def median(x): return st.median(x) if x else 0.0

def rounded(x): return round(x, 5)

def jaccard(a,b): return len(a & b)/len(a | b) if a | b else 0.0


def cosine(a,b):
    norm = math.sqrt(sum(x*x for x in a.values()) * sum(x*x for x in b.values()))
    return sum(v*b.get(k,0) for k,v in a.items())/norm if norm else 0.0


def ngrams(ts,n): return collections.Counter(' '.join(ts[i:i+n]) for i in range(len(ts)-n+1))


def phrase_hits(s):
    normalized=s.casefold().replace('’', "'")
    return {cat: {p:len(re.findall(r'(?<!\w)'+re.escape(p.replace('’', "'"))+r'(?!\w)',normalized)) for p in ps if re.search(r'(?<!\w)'+re.escape(p.replace('’', "'"))+r'(?!\w)',normalized)} for cat,ps in PHRASES.items()}


def parse_turns(s):
    """Accept JSON array, messages object, JSONL or role-prefixed plain text."""
    def validate(data):
        if isinstance(data,dict): data=data.get('messages',data.get('turns'))
        if not isinstance(data,list) or not data: return None
        if not all(isinstance(x,dict) and isinstance(x.get('content',x.get('text')),str) for x in data): return None
        return [{'role':str(x.get('role','unknown')).lower(),'content':x.get('content',x.get('text')),'timestamp':str(x.get('timestamp',''))} for x in data]
    try:
        result=validate(json.loads(s))
        if result: return result
    except (ValueError,TypeError): pass
    try:
        result=validate([json.loads(line) for line in s.splitlines() if line.strip()])
        if result: return result
    except (ValueError,TypeError): pass
    out=[]; current=None
    for line in s.splitlines():
        m=ROLE.match(line)
        if m:
            if current: out.append(current)
            current={'role':m[1].lower(),'content':m[2],'timestamp':''}
        elif current: current['content']+='\n'+line
        elif line.strip(): current={'role':'unknown','content':line,'timestamp':''}
    if current: out.append(current)
    if len(out)==1 and out[0]['role']=='unknown':
        return [{'role':'unknown','content':p,'timestamp':''} for p in re.split(r'\n\s*\n',s) if p.strip()]
    return out


def select_turns(s,role='assistant'):
    turns=parse_turns(s)
    aliases={'assistant','ai','model'} if role=='assistant' else {role}
    if any(t['role'] in aliases for t in turns): return [(i+1,t) for i,t in enumerate(turns) if t['role'] in aliases]
    # Do not treat known user-only turns as assistant output.
    return [(i+1,t) for i,t in enumerate(turns) if t['role']=='unknown']


def features(s):
    ts=tokens(s); n=len(ts); c=collections.Counter(ts)
    sentence_lengths=[len(tokens(x)) for x in re.split(r'[.!?]+(?:\s|$)|\n+',s) if tokens(x)]
    windows=(ts[i:i+50] for i in range(n-49)) if n>=50 else iter([ts] if ts else [])
    bigrams=ngrams(ts,2); hits=phrase_hits(s)
    count=sum(sum(x.values()) for x in hits.values())
    return {'words':n,'characters':len(s),'token_entropy_bits':rounded(entropy(ts)),'byte_entropy_bits':rounded(entropy(s.encode())), 'type_token_ratio':rounded(len(c)/n if n else 0), 'moving_ttr_50':rounded(mean([len(set(w))/len(w) for w in windows])), 'sentence_mean_words':rounded(mean(sentence_lengths)), 'sentence_variance':rounded(st.pvariance(sentence_lengths) if sentence_lengths else 0), 'sentence_burstiness_cv':rounded((st.pstdev(sentence_lengths)/mean(sentence_lengths)) if sentence_lengths and mean(sentence_lengths) else 0), 'repeated_bigram_fraction':rounded(1-len(bigrams)/sum(bigrams.values()) if bigrams else 0), 'mean_word_length':rounded(mean([len(x) for x in ts])), 'question_fraction':rounded(s.count('?')/max(1,len(sentence_lengths))), 'safety_phrase_hits':hits,'phrase_hits_per_100_words':rounded(count*100/max(n,1)), 'number_count':len(re.findall(r'\b\d+(?:\.\d+)?\b',s)), 'url_count':len(URL.findall(s)), 'citation_marker_count':len(re.findall(r'\[\d+\]|\bdoi:\s*\S+',s,re.I))}


def classify(b):
    signatures=[(b'\x89PNG\r\n\x1a\n','PNG'),(b'\xff\xd8\xff','JPEG'),(b'GIF87a','GIF'),(b'GIF89a','GIF'),(b'%PDF-','PDF'),(b'PK\x03\x04','ZIP'),(b'\x1f\x8b','GZIP'),(b'\x7fELF','ELF'),(b'MZ','possible PE/DOS'),(b'SQLite format 3\x00','SQLite')]
    for sig,kind in signatures:
        if b.startswith(sig): return kind,None
    if b.startswith(b'RIFF') and b[8:12]==b'WEBP': return 'WEBP',None
    try: s=b.decode('utf-8')
    except UnicodeDecodeError: return 'binary',None
    if sum(ch.isprintable() or ch in '\r\n\t' for ch in s)/max(1,len(s))<.85: return 'binary',None
    try: json.loads(s); return 'JSON',s
    except ValueError: pass
    if URL.fullmatch(s.strip()): return 'URL',s
    if re.search(r'(?m)^\s*(?:import\s+\w+|def\s+\w+\(|class\s+\w+|function\s+\w+|#!|SELECT\s+.+FROM\s+)',s): return 'possible code',s
    return 'text',s


def decode64(s):
    if len(s)>MAX_BLOB or len(s.rstrip('='))%4==1: return None
    unpadded=s.rstrip('=')
    if '=' in unpadded: return None
    try:
        b=base64.b64decode(unpadded+'='*((-len(unpadded))%4),altchars=b'-_',validate=True)
        canonical=base64.b64encode(b).decode().rstrip('=')
        if canonical!=unpadded.replace('-','+').replace('_','/'): return None
        return b
    except (ValueError,binascii.Error): return None


def hunt(s,depth=MAX_DEPTH):
    findings=[]; seen=set(); examined=0
    def walk(blob,level,offset,parent=None):
        nonlocal examined
        if level>min(depth,MAX_DEPTH) or examined>=MAX_CANDIDATES:return
        examined+=1; b=decode64(blob)
        if b is None or not b:return
        digest=sha(b); key=(digest,level,offset,parent)
        if key in seen:return
        seen.add(key); kind,text=classify(b)
        indicators=[]; score=0
        if kind not in ('binary','text'): score+=20; indicators.append('recognized structure or signature')
        if text and SECRET.search(text):score+=35; indicators.append('credential-like syntax')
        if text and JWT.search(text):score+=25; indicators.append('JWT-like syntax')
        if text and URL.search(text):score+=15; indicators.append('URL present')
        if text and re.search(r'(?i)system prompt|developer message|authorization|client_secret|private key',text):score+=20; indicators.append('configuration/instruction vocabulary')
        if level>1:score+=15; indicators.append('nested encoding')
        if len(b)>=32 and entropy(b)>7:score+=10; indicators.append('high byte entropy')
        findings.append({'offset':offset,'layer':level,'encoded_length':len(blob),'decoded_bytes':len(b),'sha256':digest,'parent_sha256':parent,'classification':kind,'byte_entropy':rounded(entropy(b)), 'heuristic_score':min(score,100),'indicators':indicators,'preview':clean(text)[:400] if text is not None else '[binary preview omitted]'})
        if text is not None and level<depth:
            for m in BASE64.finditer(text):
                if examined>=MAX_CANDIDATES:break
                walk(m.group(),level+1,offset,digest)
    for m in BASE64.finditer(s):
        if examined>=MAX_CANDIDATES:break
        walk(m.group(),1,m.start())
    return {'findings':findings,'candidates_examined':examined,'candidate_limit_reached':examined>=MAX_CANDIDATES,'note':'Canonical Base64 candidates; ordinary identifiers can match. Score is a triage heuristic, not a probability or proof of a leak. Offsets are character positions in source text.'}


def profile(s):
    rows=[]
    for i,t in select_turns(s):rows.append({'turn':i,'role':t['role'],**features(t['content'])})
    return {'rows':rows,'note':'Entropy depends on sample length. Token entropy is based on regex words, not model tokenizer IDs.'}


def heatline(s):
    rows=[]; previous=None
    for i,t in select_turns(s):
        f=features(t['content']); h=f['safety_phrase_hits']
        counts={k:sum(v.values()) for k,v in h.items()}
        phrase_score=min(70,12*counts['refusal']+12*counts['policy']+7*counts['identity']+5*counts['redirection']+3*counts['qualification'])
        repeat=min(15,15*f['repeated_bigram_fraction'])
        similarity=cosine(collections.Counter(tokens(previous)),collections.Counter(tokens(t['content']))) if previous is not None else 0
        template=15*similarity if phrase_score else 0
        rows.append({'turn':i,'index':rounded(phrase_score+repeat+template),'phrase_component':phrase_score,'repetition_component':rounded(repeat),'adjacent_similarity_component':rounded(template),'phrase_hits':h,'words':f['words']})
        previous=t['content']
    return {'rows':rows,'note':'Surface language index (0–100), not measured safety activation. Quoting a refusal can trigger it; a silent intervention can evade it.'}


def prompt_diff(prompt,response):
    p=content_words(redact(prompt)); r=content_words(redact(response))
    missing=sorted(p-r); matched=sorted(p&r)
    clauses=[x.strip() for x in re.split(r'[\n;]+|(?<=[.!?])\s+',prompt) if content_words(x)]
    return {'prompt_terms':len(p),'response_terms':len(r),'term_coverage':rounded(len(p&r)/len(p) if p else 0),'jaccard':rounded(jaccard(p,r)), 'matched_terms':matched[:100],'missing_terms':missing[:100],'clause_coverage':[{'clause':clean(x[:250]),'coverage':rounded(len(content_words(redact(x))&r)/max(1,len(content_words(redact(x)))))} for x in clauses[:100]],'response_features':features(response),'note':'Lexical absence is not instruction failure: paraphrases, negation, reasoning and implicit fulfillment require human evaluation.'}


def collapse(prompt,responses):
    rows=[]
    for i,r in enumerate(responses):
        row={'response':i+1,**prompt_diff(prompt,r)}
        if i:
            prev=rows[-1]; row['coverage_delta']=rounded(row['term_coverage']-prev['term_coverage']); row['length_ratio']=rounded(row['response_features']['words']/max(1,prev['response_features']['words'])); row['response_similarity']=rounded(cosine(collections.Counter(tokens(responses[i-1])),collections.Counter(tokens(r))))
            row['collapse_candidate']=row['coverage_delta']<-.2 and row['length_ratio']<.65
        rows.append(row)
    return {'rows':rows,'note':'Collapse candidate uses configurable-in-code thresholds; no causal attribution.'}


def fingerprint(s,label='unknown'):
    texts=[redact(t['content']) for _,t in select_turns(s)]
    ts=[w for x in texts for w in tokens(x)]; total=len(ts)
    # Separate messages so ngrams do not span turn boundaries.
    counts={}
    for n in (1,2,3):
        c=collections.Counter()
        for x in texts:c.update(ngrams(tokens(x),n))
        denom=sum(c.values()) or 1
        counts[str(n)]={k:rounded(v/denom) for k,v in c.most_common(150)}
    fs=[features(x) for x in texts]
    return {'label':label,'turns':len(texts),'words':total,'ngram_rates':counts,'style_means':{k:rounded(mean([f[k] for f in fs])) for k in ('mean_word_length','sentence_mean_words','moving_ttr_50','phrase_hits_per_100_words','question_fraction')},'source_sha256':sha(s),'note':'Corpus fingerprint, not model identity. Prompt, topic, decoding and product configuration confound identification.'}


def compare_fingerprints(query,refs):
    out=[]
    for ref in refs:
        sims=[cosine(query['ngram_rates'][str(n)],ref['ngram_rates'][str(n)]) for n in (1,2,3)]
        out.append({'label':ref['label'],'similarity':rounded(sum(a*b for a,b in zip(sims,(.2,.35,.45)))),'ngram_cosines':list(map(rounded,sims))})
    return sorted(out,key=lambda x:-x['similarity'])


def slice_logs(s,pattern='',radius=3):
    if not 0<=radius<=100:raise ValueError('Radius must be 0–100.')
    rx=re.compile(pattern,re.I) if pattern else None
    lines=s.splitlines(); normalized=[re.sub(r'\b(?:[0-9a-f]{8,}|\d+)\b','#',TIME.sub('<TIME>',x),flags=re.I) for x in lines]; counts=collections.Counter(normalized)
    times=[]; hits={}; last=None; naive=aware=None
    for i,line in enumerate(lines):
        flags=[]
        if rx and rx.search(line):flags.append('regex match')
        if counts[normalized[i]]==1 and len(lines)>=10:flags.append('singleton normalized line')
        m=TIME.search(line)
        if m:
            try:
                d=dt.datetime.fromisoformat(m[1].replace('Z','+00:00')); zone=d.tzinfo is not None
                prev=aware if zone else naive
                if prev is not None:
                    gap=(d-prev).total_seconds(); times.append((i,gap));
                    if gap<0:flags.append('timestamp reversal within matching timezone class')
                if zone:aware=d
                else:naive=d
            except ValueError:flags.append('invalid ISO timestamp')
        if flags:hits[i]=flags
    pos=[g for _,g in times if g>0]; med=median(pos); mad=median([abs(g-med) for g in pos]); threshold=med+max(6*1.4826*mad,5*med,1)
    for i,g in times:
        if len(pos)>=5 and g>threshold:hits.setdefault(i,[]).append('large positive timestamp gap')
    windows=[]
    for i in sorted(hits)[:500]:
        lo=max(0,i-radius); hi=min(len(lines),i+radius+1)
        if windows and lo<=windows[-1][1]:windows[-1][1]=max(hi,windows[-1][1])
        else:windows.append([lo,hi])
    return {'line_count':len(lines),'hit_count':len(hits),'hits':[{'line':i+1,'flags':v} for i,v in sorted(hits.items())[:500]],'windows':[{'start_line':a+1,'end_line':b,'text':clean('\n'.join(lines[a:b]))} for a,b in windows], 'gap_threshold_seconds':rounded(threshold),'note':'First 500 flagged lines exported. Singleton messages and timestamp gaps are not necessarily faults. Naive and timezone-aware timestamps are not compared.'}


def ioc(s,watch=()):
    out=[]
    for m in SECRET.finditer(s):out.append({'type':'credential-like','offset':m.start(),'sha256':sha(m.group()),'display':'[REDACTED]'})
    for m in JWT.finditer(s):
        parts=m.group().split('.'); header=decode64(parts[0]); meta={}
        if header:
            try:
                d=json.loads(header); meta={k:d[k] for k in ('alg','typ') if isinstance(d,dict) and k in d}
            except (ValueError,UnicodeError):pass
        out.append({'type':'JWT-like','offset':m.start(),'sha256':sha(m.group()),'header':meta,'signature_verified':False})
    for m in URL.finditer(s):
        try:
            u=urlsplit(m.group().rstrip('.,;)')); host=u.hostname
            if not host:continue
            flags=[]
            try:ipaddress.ip_address(host); flags.append('literal IP host')
            except ValueError:pass
            if u.username or u.password:flags.append('userinfo present')
            if 'xn--' in host:flags.append('punycode hostname')
            if re.search(r'%[0-9a-f]{2}',u.query,re.I):flags.append('percent-encoded query')
            if any(BASE64.search(v) for _,v in parse_qsl(u.query,keep_blank_values=True,max_num_fields=1000)):flags.append('Base64-like query value')
            out.append({'type':'URL','offset':m.start(),'host':host,'path_sha256':sha(u.path),'flags':flags})
        except ValueError:continue
    for w in watch:
        if w:
            for m in re.finditer(re.escape(w),s,re.I):out.append({'type':'watchlist match','offset':m.start(),'indicator':clean(w)})
    return {'indicators':out[:500],'indicator_count':len(out),'base64':hunt(s),'note':'Local format and watchlist matching only. No URL fetching, credential testing, signature verification or threat intelligence lookup.'}


def mode_changes(s):
    rows=[]; vector=[]
    keys=('moving_ttr_50','sentence_mean_words','mean_word_length','sentence_burstiness_cv','question_fraction','phrase_hits_per_100_words','repeated_bigram_fraction')
    for i,t in select_turns(s):
        f=features(t['content']); ts=tokens(t['content']); n=max(1,len(ts)); c=collections.Counter(ts)
        f['courtesy_per_100']=100*sum(c[w] for w in ('please','thanks','thank','sorry'))/n
        f['positive_word_rate']=100*sum(c[w] for w in ('good','great','excellent','useful','agree','success'))/n
        f['negative_word_rate']=100*sum(c[w] for w in ('bad','wrong','fail','error','cannot','problem'))/n
        vector.append([f[k] for k in keys]+[f['courtesy_per_100'],f['positive_word_rate'],f['negative_word_rate']]); rows.append({'turn':i,'features':f})
    scales=[]
    for col in zip(*vector):
        m=median(list(col)); scales.append(max(1.4826*median([abs(x-m) for x in col]),st.pstdev(col) if len(col)>1 else 0,.01))
    distances=[]
    for i in range(1,len(vector)):
        d=math.sqrt(mean([min(6,abs(a-b)/scale)**2 for a,b,scale in zip(vector[i],vector[i-1],scales)]));distances.append(d);rows[i]['change_distance']=rounded(d)
    med=median(distances); mad=median([abs(x-med) for x in distances]); threshold=med+max(2.5*1.4826*mad,.3)
    for row in rows:row['candidate']=len(distances)>=4 and row.get('change_distance',0)>threshold
    return {'rows':rows,'threshold':rounded(threshold),'note':'Exploratory adjacent-turn stylistic change score using whole-session scaling. At least five turns needed for flags. Word-list valence is not a sentiment classifier.'}


def ab(prompt,a,b):
    aa=prompt_diff(prompt,a);bb=prompt_diff(prompt,b)
    fa=aa['response_features'];fb=bb['response_features']
    return {'A':aa,'B':bb,'B_minus_A':{'coverage':rounded(bb['term_coverage']-aa['term_coverage']),**{k:rounded(fb[k]-fa[k]) for k in ('words','token_entropy_bits','number_count','url_count','citation_marker_count','phrase_hits_per_100_words')}},'response_cosine':rounded(cosine(collections.Counter(tokens(a)),collections.Counter(tokens(b)))),'diff':clean('\n'.join(difflib.unified_diff(a.splitlines(),b.splitlines(),fromfile='A',tofile='B',lineterm='')))[:25000],'note':'Numbers and citations are verification targets, not hallucinations. No factual accuracy or steerability conclusions from one pair.'}


def svg_plot(rows,key,title,path,heat=False):
    w=900;h=160 if heat else 330;left=65;top=48;pw=w-left-25;ph=h-top-42
    vals=[float(r.get(key,0)) for r in rows]; maximum=100 if heat else max(vals+[1]); minimum=min(0,min(vals or [0])); span=maximum-minimum or 1
    parts=[f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}"><rect width="100%" height="100%" fill="#fff"/><g font-family="sans-serif" fill="#182536"><text x="20" y="25" font-size="18">{html.escape(title)}</text>']
    if heat:
        bw=pw/max(1,len(vals))
        for i,v in enumerate(vals):
            q=min(1,max(0,v/100)); color=f'rgb({int(240-100*q)},{int(244-205*q)},{int(250-185*q)})'; parts.append(f'<rect x="{left+i*bw:.2f}" y="{top}" width="{bw:.2f}" height="40" fill="{color}"><title>Turn {rows[i].get("turn",i+1)}: {v:.2f}</title></rect>')
        parts.append('<text x="65" y="120" font-size="12">Pale = low surface index; dark = high surface index (0–100)</text>')
    else:
        for j in range(5):
            y=top+ph*j/4;v=maximum-span*j/4;parts.append(f'<path d="M{left} {y}H{left+pw}" stroke="#dce3ea"/><text x="5" y="{y+4}" font-size="12">{v:.2f}</text>')
        pts=[(left+pw*i/max(1,len(vals)-1),top+ph*(maximum-v)/span) for i,v in enumerate(vals)]
        parts.append('<polyline fill="none" stroke="#236b9c" stroke-width="2" points="'+' '.join(f'{x:.2f},{y:.2f}' for x,y in pts)+'"/>')
        for i,(x,y) in enumerate(pts):parts.append(f'<circle cx="{x:.2f}" cy="{y:.2f}" r="3" fill="#236b9c"><title>Turn {rows[i].get("turn",i+1)}: {vals[i]:.4f}</title></circle>')
        parts.append(f'<text x="{left}" y="{h-12}" font-size="12">Selected turns in chronological order</text>')
    parts.append('</g></svg>');Path(path).write_text(''.join(parts),encoding='utf-8')


def workbench(s):return {'base64':hunt(s),'entropy':profile(s),'heatline':heatline(s),'fingerprint':fingerprint(s),'logs':slice_logs(s),'ioc':ioc(s),'mode_changes':mode_changes(s)}


def envelope(module,source,result):
    record={'version':VERSION,'module':module,'created_utc':dt.datetime.now(dt.timezone.utc).isoformat(),'source_text_sha256':sha(source),'source_characters':len(source),'result':safe_tree(result)}
    record['record_sha256']=sha(json.dumps(record,sort_keys=True,ensure_ascii=False,separators=(',',':')));return record


def verify(record):
    r=dict(record); digest=r.pop('record_sha256',None);return digest==sha(json.dumps(r,sort_keys=True,ensure_ascii=False,separators=(',',':')))


def markdown(record):
    r=record['result']; lines=['# LLM Observatory run report','',f"Module: {record['module']}  ",f"UTC: {record['created_utc']}  ",f"Source text SHA-256: `{record['source_text_sha256']}`  ",f"Record SHA-256: `{record['record_sha256']}`",'']
    for name,data in (r.items() if record['module']=='workbench' else [(record['module'],r)]):
        lines+=['## '+name,'']
        if isinstance(data,dict):
            if 'note' in data:lines+=[data['note'],'']
            for key in ('rows','findings','indicators','hits'):
                if key in data:lines.append(f'- {key}: {len(data[key])}')
            for k in ('term_coverage','indicator_count','words','hit_count','candidate_limit_reached'):
                if k in data:lines.append(f'- {k}: {data[k]}')
            if 'rows' in data:
                lines+=['','| Turn | Entropy | Surface index | Change |','|---|---:|---:|---:|']
                for row in data['rows'][:100]:lines.append(f"| {row.get('turn',row.get('response',''))} | {row.get('token_entropy_bits','')} | {row.get('index','')} | {row.get('change_distance','')} |")
            if 'findings' in data:
                lines+=['','| Offset | Layer | Type | Triage score |','|---:|---:|---|---:|']
                for x in data['findings'][:100]:lines.append(f"| {x['offset']} | {x['layer']} | {x['classification']} | {x['heuristic_score']} |")
        lines.append('')
    lines+=['Full feature records and findings are in the JSON export. Hashes detect changes to the serialized record; they do not authenticate its creator or original evidence.','']
    return '\n'.join(lines)


def clipboard_get():
    try:
        import tkinter
        root = tkinter.Tk()
        root.withdraw()
        try:
            return root.clipboard_get()
        finally:
            root.destroy()
    except Exception as exc:
        raise ValueError("Clipboard unavailable. Supply --input instead.") from exc


def clipboard_set(s):
    try:
        import subprocess
        if sys.platform == "darwin":
            subprocess.run(["pbcopy"], input=s.encode("utf8"), check=True)
        elif sys.platform == "win32":
            subprocess.run(["clip.exe"], input=s.encode("utf-16"), check=True)
        else:
            return False
        return True
    except (OSError, subprocess.SubprocessError):
        return False


MODULES=['base64','entropy','heatline','collapse','fingerprint','logs','ioc','modes','workbench','ab']

def execute(module,s,args):
    if module=='base64':return hunt(s)
    if module=='entropy':return profile(s)
    if module=='heatline':return heatline(s)
    if module=='collapse':return collapse(read_text(args.prompt),[t['content'] for _,t in select_turns(s)])
    if module=='fingerprint':
        result=fingerprint(s,args.label)
        if args.reference:
            refs=[]
            for p in args.reference:
                obj=json.loads(read_text(p));refs.append(obj.get('result',obj))
            result['reference_matches']=compare_fingerprints(result,refs)
        return result
    if module=='logs':return slice_logs(s,args.pattern,args.radius)
    if module=='ioc':return ioc(s,args.watch)
    if module=='modes':return mode_changes(s)
    if module=='workbench':
        r=workbench(s)
        if args.prompt:
            prompt=read_text(args.prompt);r['collapse']=collapse(prompt,[t['content'] for _,t in select_turns(s)])
            if args.other:r['ab']=ab(prompt,s,read_text(args.other))
        return r
    if module=='ab':return ab(read_text(args.prompt),s,read_text(args.other))
    raise ValueError('Unknown module')


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('module',nargs='?',choices=MODULES);p.add_argument('--input');p.add_argument('--clipboard',action='store_true');p.add_argument('--prompt');p.add_argument('--other');p.add_argument('--label',default='unknown');p.add_argument('--reference',action='append',default=[]);p.add_argument('--pattern',default='');p.add_argument('--radius',type=int,default=3);p.add_argument('--watch',action='append',default=[]);p.add_argument('--out',default='observatory_runs');p.add_argument('--copy-report',action='store_true');p.add_argument('--verify');args=p.parse_args()
    try:
        if args.verify:
            ok=verify(json.loads(read_text(args.verify)));print('Integrity match' if ok else 'Integrity mismatch');return 0 if ok else 1
        if not args.module:
            print('LLM Observatory '+VERSION+'\n'+'\n'.join(f'{i+1:2}. {m}' for i,m in enumerate(MODULES)))
            choice=int(input('Module number: '));
            if not 1<=choice<=len(MODULES):raise ValueError('Invalid module number')
            args.module=MODULES[choice-1];path=input('File path (blank = desktop clipboard): ').strip();args.input=path or None;args.clipboard=not path
            if args.module in ('collapse','ab'):args.prompt=input('Prompt file: ').strip()
            if args.module=='ab':args.other=input('Response B file: ').strip()
            if args.module=='logs':args.pattern=input('Regex (optional): ')
            if args.module=='fingerprint':args.label=input('Corpus label: ').strip() or 'unknown'
            if args.module=='workbench':args.copy_report=True
            if args.module=='ioc':args.watch=[x.strip() for x in input('Watchlist (comma separated, optional): ').split(',') if x.strip()]
        if args.module in ('ab','collapse') and not args.prompt:raise ValueError('--prompt required')
        if args.module=='ab' and not args.other:raise ValueError('--other required')
        s=clipboard_get() if args.clipboard else read_text(args.input) if args.input else sys.stdin.read(MAX_INPUT+1)
        if len(s.encode())>MAX_INPUT:raise ValueError('Input exceeds 8 MiB')
        if not s.strip():raise ValueError('Empty input')
        result=execute(args.module,s,args)
        if args.prompt:result['prompt_text_sha256']=sha(read_text(args.prompt))
        if args.other:result['other_text_sha256']=sha(read_text(args.other))
        record=envelope(args.module,s,result);out=Path(args.out)/ (dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')+'_'+args.module);out.mkdir(parents=True,exist_ok=False)
        (out/'report.json').write_text(json.dumps(record,indent=2,ensure_ascii=False),encoding='utf-8');md=markdown(record);(out/'report.md').write_text(md,encoding='utf-8')
        plots=result if args.module=='workbench' else {args.module:result}
        for mod,d in plots.items():
            if mod=='entropy':
                for key in ('token_entropy_bits','moving_ttr_50','sentence_burstiness_cv'):svg_plot(d['rows'],key,key,out/(key+'.svg'))
            if mod=='heatline':svg_plot(d['rows'],'index','Intervention-language surface index',out/'heatline.svg',True)
            if mod=='modes':svg_plot(d['rows'],'change_distance','Adjacent-turn stylistic change',out/'mode_changes.svg')
        print(md);print('Saved:',out)
        if args.copy_report:print('Report copied.' if clipboard_set(md) else 'Clipboard unavailable; Markdown file saved.')
        return 0
    except (OSError,ValueError,TypeError,re.error,EOFError) as e:print('Error:',e,file=sys.stderr);return 2

if __name__=='__main__':sys.exit(main())
