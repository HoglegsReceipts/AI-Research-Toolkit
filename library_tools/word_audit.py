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
def main(root):
    if not root.is_dir(): raise SystemExit('Select an existing folder')
    out=Path(tempfile.mkdtemp(prefix='WordAudit-',dir=root))
    with ExitStack() as ctx:
        def table(name,header):
            w=csv.writer(ctx.enter_context((out/name).open('w',newline='',encoding='utf-8-sig')))
            w.writerow(header.split())
            return lambda *args:w.writerow(map(safe,args))
        log=table('files.csv','ID Source SHA256 DuplicateOf Paragraphs Matches Status')
        hit=table('matches.csv','ID Part Paragraph Category Match Context')
        parts=table('parts.csv','ID Part Bytes')
        seen={}
        for i,p in enumerate((p for p in root.rglob('*') if p.suffix.lower() in ('.doc','.docx','.docm','.rtf') and not p.name.startswith('~$') and p.is_file()),1):
            key=f'D{i:05d}'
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
                        for item in z.infolist(): parts(key,item.filename,item.file_size)
                        z.getinfo('word/document.xml')
                        for part in z.namelist():
                            if not re.fullmatch(r'word/(document|header\d*|footer\d*|footnotes|endnotes|comments)\.xml',part): continue
                            for j,s in enumerate(paragraphs(z,part),1):
                                if not s.strip(): continue
                                n+=1
                                f.write(f'[{part} #{j}] {s}\n')
                                for label,rx in rules.items():
                                    for a in rx.finditer(s):
                                        hit(key,part,j,label,a.group(),s[max(0,a.start()-100):a.end()+100])
                                        m+=1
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
            messagebox.showinfo('Word Audit','Check files.csv for skipped or incomplete files.\n'+str(result))
