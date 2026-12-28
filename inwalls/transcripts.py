"""Offline Word transcript inventory. Python 3.9+. Run with a folder argument or use the folder picker."""
import csv, hashlib, re, sys, tempfile, zipfile
from pathlib import Path
from xml.etree import ElementTree as ET
from contextlib import ExitStack

rules = {
    'model':r'\b(?:gpt[-_\s]?\d[\w.-]*|astra|sol|model(?:[_ -]?(?:slug|id|name|version))?)\b',
    'routing':r'\b(?:router|routing|routed|fallback|auto[-_ ]?switch|selected_model|default_model_slug|requested_model|actual_model)\b',
    'effort':r'\b(?:reasoning[_ -]?effort|light|lite|medium|heavy|high|xhigh)\b',
    'instructions':r'\b(?:system|developer)[_ -]?(?:prompt|message|instructions?)\b|["\x27]?role["\x27]?\s*[:=]\s*["\x27]?(?:system|developer)\b',
    'record':r'\b(?:conversation_id|message_id|parent_id|request_id|create_time|update_time|timestamp)\b'}
rules={k:re.compile(v,re.I) for k,v in rules.items()}
def safe(v):
    return "'"+v if isinstance(v,str) and v.lstrip().startswith(('=','+','-','@')) else v
def digest(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(1048576),b''): h.update(chunk)
    return h.hexdigest()
def paragraphs(z,part):
    with z.open(part) as src:
        stack=[]
        for event,e in ET.iterparse(src,events=('start','end')):
            tag=e.tag.split('}')[-1]
            if event=='start':
                if tag=='p': stack.append([])
                continue
            if stack:
                if tag=='p': yield ''.join(stack.pop())
                elif tag in ('t','delText','instrText','delInstrText'): stack[-1].append(e.text or '')
                elif tag in ('tab','br','cr'): stack[-1].append(' ')
            e.clear()

import datetime as dt, uuid, base64, json
def utc(ms):
    try: return (dt.datetime(1970,1,1)+dt.timedelta(milliseconds=ms)).isoformat()+'Z'
    except OverflowError: return ''
alphabet='0123456789ABCDEFGHJKMNPQRSTVWXYZ'
pattern=re.compile(r'''(?ix)
(?<![a-z0-9])(?:
(?P<guid>[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12})|
(?P<ulid>[0-7][0-9a-hjkmnp-tv-z]{25})|
(?P<number>\d{9,20}(?:\.\d{1,9})?)|
(?P<hex>[0-9a-f]{12,})|
(?P<b64>[a-z0-9_+/-]{16,}={0,2})
)(?![a-z0-9])''')
invis=re.compile('[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\ufe00-\ufe0f\U000e0100-\U000e01ef]+')
chunk=re.compile(r'(?i)\b(?:chunk|part|fragment)\s*(\d+)\s*/\s*(\d+)\s*[:=]\s*([a-zA-Z0-9_+/-]+=*)\s*$')
def readable(b):
    try: s=b.decode()
    except UnicodeError: return ''
    return s if s.strip() and all(c.isprintable() or c in '\n\r\t' for c in s) else ''
def decode(x):
    if len(x)>1000000: return
    if re.fullmatch('[a-fA-F0-9]+',x) and len(x)%2==0:
        yield 'hex',bytes.fromhex(x)
    try:
        v=x.replace('-','+').replace('_','/')
        b=base64.b64decode(v+'='*(-len(v)%4),validate=True)
        if base64.b64encode(b).decode().rstrip('=')==v.rstrip('='): yield 'base64',b
    except ValueError: pass
def interpret(x,k):
    if k=='guid' or (k=='hex' and len(x)==32):
        u=uuid.UUID(x); v=u.version; t=''
        if v==7: t=utc(u.int>>80)
        if v in (1,6):
            ticks=u.time if v==1 else ((u.int>>80)<<12)|((u.int>>64)&4095)
            t=utc((ticks-122192928000000000)//10000)
        yield 'UUID shape '+('v'+str(v) if v in range(1,9) else 'unspecified'),t,'raw hex '+u.hex
    if k=='ulid':
        a=0
        for c in x.upper(): a=a*32+alphabet.index(c)
        yield 'ULID shape',utc(a>>80),'lower 80 bits %020x'%(a%(1<<80))
    if k=='number':
        n=int(x.split('.')[0])
        for unit,f in [('s',1),('ms',1000),('us',10**6),('ns',10**9)]:
            if 946684800*f<=n<4102444800*f:
                yield 'Unix '+unit,utc(n*1000//f+(int((x.split('.')[1]+'000')[:3]) if '.' in x and f==1 else 0)),'2000-2099 filter'
        if '.' not in x and 10**14<=n<2**64:
            for mode,e in [('Discord',1420070400000),('Twitter classic',1288834974657)]:
                if mode.startswith('Twitter') and n>=2**63: continue
                yield mode+' layout',utc((n>>22)+e),'5/5/12 fields %d %d %d'%((n>>17)&31,(n>>12)&31,n&4095)
        yield 'decimal','', 'unclassified raw'
    if k in ('hex','b64','number','ulid'):
        found=False
        for enc,b in decode(x):
            msg=readable(b)
            if msg or enc=='hex' or x.endswith('='):
                found=True
                yield enc,'',msg or 'binary prefix '+b[:32].hex()
        if not found and k=='b64': yield 'opaque token','','unresolved'
def scan(s,loc,emit,groups):
    for a in pattern.finditer(s):
        for kind,t,d in interpret(a[0],a.lastgroup):
            emit(*loc,a.start(),kind,a[0],t,d,s[max(0,a.start()-40):a.end()+40])
    for a in invis.finditer(s):
        x=a[0]
        emit(*loc,a.start(),'Unicode controls',x,'',' '.join('U+%04X'%ord(c) for c in x),'may be ordinary formatting')
        if set(x)==set('\u200b\u200c') and len(x)%8==0 and 32<=len(x)<=800000:
            for zero in '\u200b\u200c':
                b=bytes(int(''.join('01'[c!=zero] for c in x[i:i+8]),2) for i in range(0,len(x),8))
                if readable(b): emit(*loc,a.start(),'binary hypothesis',x,'',readable(b),'zero=U+%04X'%ord(zero))
    m=chunk.search(s)
    if m and len(m[1])<6 and len(m[2])<6:
        groups.setdefault((loc[1],int(m[2])),[]).append((int(m[1]),m[3],loc[2]))
def rebuild(key,groups,emit):
    for (part,count),rows in groups.items():
        refs=','.join(str(r[2]) for r in sorted(rows))
        if count<2 or sorted(r[0] for r in rows)!=list(range(1,count+1)):
            emit(key,part,refs,0,'unresolved fragments','','','missing or ambiguous numbering','')
            continue
        x=''.join(r[1] for r in sorted(rows))
        emit(key,part,refs,0,'joined hypothesis',x,'','verify fragments belong together','')
        for enc,b in decode(x):
            if readable(b): emit(key,part,refs,0,'joined '+enc,x,'',readable(b),'verify source grouping')

def main(root):
    if not root.is_dir(): raise SystemExit('Select an existing folder')
    out=Path(tempfile.mkdtemp(prefix='TranscriptAudit-',dir=root))
    with ExitStack() as ctx:
        def table(name,header):
            w=csv.writer(ctx.enter_context((out/name).open('w',newline='',encoding='utf-8-sig')))
            w.writerow(header.split())
            return lambda *args:w.writerow(map(safe,args))
        log=table('files.csv','ID Source SHA256 DuplicateOf Paragraphs Matches Status')
        hit=table('matches.csv','ID Part Paragraph Category Match Context')
        parts=table('parts.csv','ID Part Bytes')
        report=table('candidates.csv','ID Part Paragraph Offset Interpretation Raw UTC Detail Context')
        full=ctx.enter_context((out/'candidates.jsonl').open('w',encoding='utf8'))
        def emit(*row):
            full.write(json.dumps(dict(zip('id part paragraph offset interpretation raw utc detail context'.split(),row)))+'\n')
            report(*(('ID: '+str(x) if i==5 else str(x))[:3000] for i,x in enumerate(row)))
        seen={}
        for i,p in enumerate((p for p in root.rglob('*') if p.suffix.lower() in ('.doc','.docx','.docm','.rtf') and not p.name.startswith('~$') and p.is_file()),1):
            key=f'D{i:05d}'
            groups={}
            h=dup=''
            n=m=0
            try:
                h=digest(p)
                dup=seen.setdefault(h,key)
                if dup==key: dup=''
                if p.suffix.lower() in ('.doc','.rtf'):
                    status='Skipped. Convert a copy to DOCX.'
                else:
                    with zipfile.ZipFile(p) as z,(out/(key+'.txt')).open('w',encoding='utf8') as f:
                        if sum(item.file_size for item in z.infolist()) > 64*1024*1024:
                            raise ValueError("Unpacked document exceeds 64 MiB")
                        for item in z.infolist(): parts(key,item.filename,item.file_size)
                        z.getinfo('word/document.xml')
                        for part in z.namelist():
                            if not re.fullmatch(r'word/(document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml',part): continue
                            for j,s in enumerate(paragraphs(z,part),1):
                                if not s.strip(): continue
                                n+=1
                                scan(s,(key,part,j),emit,groups)
                                f.write(f'[{part} #{j}] {s}\n')
                                for label,rx in rules.items():
                                    for a in rx.finditer(s):
                                        hit(key,part,j,label,a.group(),s[max(0,a.start()-100):a.end()+100])
                                        m+=1
                        rebuild(key,groups,emit)
                    status='Parsed' if n else 'No text found'
            except Exception as exc:
                status='Incomplete: '+str(exc)
            log(key,str(p.relative_to(root)),h,dup,n,m,status)
            print(key,status,n,m)
    print('Results:',out)
    return out
if __name__=='__main__':
    if len(sys.argv)>1: main(Path(sys.argv[1]).resolve())
    else:
        import tkinter as tk
        from tkinter import filedialog,messagebox
        tk.Tk().withdraw()
        folder=filedialog.askdirectory(title='Choose the Word archive folder')
        if folder:
            result=main(Path(folder))
            messagebox.showinfo('Word Audit','Start with candidates.csv. All matches are hypotheses. Check files.csv for skipped or incomplete files.\n'+str(result))
