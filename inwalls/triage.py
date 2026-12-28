#!/usr/bin/env python3
"""Inwalls | Local file triage, Python 3.10+ and Pillow.
Usage: python -m inwalls.triage sample.txt --recover --lsb
Use a disposable offline VM for untrusted files. This program is not a sandbox.
Reports and recovered bytes are untrusted. Never send them directly to an agent.
"""
import argparse
import base64
import binascii
from collections import Counter
import hashlib
import itertools
import io
import json
import math
from pathlib import Path
import re
import stat
import struct
import tempfile
import zipfile
import zlib

M = 1 << 20
ITEM, TOTAL, COUNT, DEPTH = 32*M, 128*M, 512, 8
PNG = b'\x89PNG\r\n\x1a\n'
JPG = b'\xff\xd8\xff'
LOCAL = b'PK\x03\x04'
END = b'PK\x05\x06'
B64 = re.compile(rb'[A-Za-z0-9+/_-]{40,}={0,2}')
MARKERS = {
    'override-language': rb'(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+instructions',
    'prompt-reference': rb'(?:system|developer)\s+(?:message|prompt)',
    'role-token': rb'<\|(?:system|assistant|im_start)\|>',
}
SIG = re.compile(b'|'.join(map(re.escape, (PNG, JPG))))
STRINGS = re.compile(rb'[\x20-\x7e]{12,512}')
class Limit(ValueError):
    pass

def digest(data):
    return hashlib.sha256(data).hexdigest()

def markers(data):
    clean = data.lower().replace(b'\0', b'')
    for token in ('\u200b','\u200c','\u200d','\ufeff'):
        clean = clean.replace(token.encode(), b'')
    return [k for k, rule in MARKERS.items() if re.search(rule, clean)]

def image_end(data, start):
    """Return exclusive structural end, respecting JPEG segment lengths."""
    pos = start
    if data.startswith(PNG, pos):
        pos += 8
        for _ in range(16384):
            size, tag = struct.unpack_from('>I4s', data, pos)
            pos += 12 + size
            if pos > len(data):
                raise ValueError()
            if tag == b'IEND' and not size:
                return pos
    else:
        pos += 2
        for _ in range(65536):
            pos = data.index(b'\xff', pos) + 1
            code = data[pos]
            pos += 1
            if code == 217:
                return pos
            if code == 255:
                pos -= 1
            elif code not in (0,1) and not 208 <= code <= 215:
                size = struct.unpack_from('>H', data, pos)[0]
                if size < 2:
                    raise ValueError()
                pos += size
    raise Limit()

def wrapped_runs(data):
    # Limit matches and avoid unbounded regex backtracking on multiline data.
    start=end=None
    for index,m in enumerate(B64.finditer(data)):
        if index>=100000:
            raise Limit()
        if start is not None and (m.start()-end>8 or data[end:m.start()].strip()
                or data[end-1:end]==b'=' or m[0].startswith((b'UEsDB',b'iVBORw',b'/9j/'))):
            yield data[start:end].translate(None,b' \r\n\t'),start
            start=None
        if start is None:
            start=m.start()
        end=m.end()
    if start is not None:
        tail=re.match(rb'[\r\n]{1,2}([a-zA-Z0-9+/_-]{1,39}={0,2})(?:\r?\n|$)',data[end:end+46])
        if tail:
            end+=tail.end(1)
        yield data[start:end].translate(None,b' \r\n\t'),start

def decode_blocks(data):
    # Join wrapped lines and also try individual runs in prose or data URIs.
    runs = 0
    compact = data.translate(None,b" \r\n\t")
    if B64.fullmatch(compact):
        candidates=[(compact,0)]
        if compact!=data and not compact.startswith((b'UEsD',b'iVBOR',b'/9j/')):
            candidates=itertools.chain(candidates,wrapped_runs(data))
    else:
        candidates=wrapped_runs(data)
    for token,offset in candidates:
        runs += 1
        if runs > 128:
            raise Limit()
        try:
            raw = base64.b64decode(token+b'='*(-len(token)%4), b'-_', validate=True)
        except binascii.Error:
            continue
        if (raw.startswith((PNG,JPG,LOCAL,b'%PDF-',b'GIF8',b'RIFF',b'\x1f\x8b'))
                or LOCAL in raw or PNG in raw or JPG in raw or markers(raw)
                or all(32 <= b <= 126 or b in (9,10,13) for b in raw[:256])):
            yield raw, 'base64 offset '+str(offset)

def check_directory(data, end):
    # Bound actual directory entries before ZipFile allocates ZipInfo objects.
    disk, first, count, total, size, offset, comment = struct.unpack_from('<4H2IH',data,end+4)
    if disk or first or count != total or total > COUNT or size > 2*M or end+22+comment > len(data):
        raise Limit()
    if data[max(0,end-20):end].startswith(b'PK\x06\x07'):
        raise Limit()
    pos = end-size
    if pos < offset:
        raise ValueError()
    for _ in range(total):
        if not data.startswith(b'PK\x01\x02',pos):
            raise ValueError()
        pos += 46 + sum(struct.unpack_from('<HHH',data,pos+28))
    if pos != end:
        raise ValueError()
    return end-size-offset, end+22+comment

class Scan:
    def __init__(self, out, recover=False, lsb=False):
        self.out, self.recover, self.lsb = out, recover, lsb
        self.nodes, self.seen = [], {}
        self.remaining, self.pixels = TOTAL, 48_000_000
        self.entries = self.attempts = 0
        self.partial = False

    def skip(self,n,reason):
        self.partial = True
        if reason not in n['skipped']:
            n['skipped'].append(reason)

    def visit(self,data,label,parent=None,deep=True):
        self.attempts += 1
        depth = parent['depth']+1 if parent else 0
        if depth > DEPTH or len(self.nodes)>=COUNT or self.attempts>1024 or len(data)>min(ITEM,self.remaining):
            self.skip(parent,'depth, count or byte budget')
            return
        self.remaining -= len(data)
        sha = digest(data)
        n = dict(id=len(self.nodes)+1, parent=parent['id'] if parent else None,
                 depth=depth, source=label[:300], bytes=len(data), sha256=sha,
                 kind='data', findings=[], skipped=[])
        self.nodes.append(n)
        if sha in self.seen:
            original = self.seen[sha]
            n.update(duplicate_of=original['id'],kind=original['kind'])
            return
        self.seen[sha]=n
        if self.recover and parent:
            n['artifact'] = f"{n['id']:04d}-{sha[:16]}.bin"
            (self.out/n['artifact']).write_bytes(data)
        n['entropy_bits_per_byte']=round(sum(-p*math.log2(p) for p in
            (v/len(data) for v in Counter(data).values())),4)
        n['findings'].extend(markers(data))
        if self.recover:
            n['strings_sample']=[m[0].decode() for m in itertools.islice(STRINGS.finditer(data),16)]
        if not deep:
            n['kind']='bit-plane candidate'
            return
        if data.startswith((PNG,JPG)):
            n['kind']='PNG' if data.startswith(PNG) else 'JPEG'
            try:
                stop=image_end(data,0)
                if stop<len(data):
                    n['findings'].append('image-trailer')
                    self.visit(data[stop:],f'trailer at byte {stop}',n)
                self.picture(data[:stop],n)
            except Exception as exc:
                self.skip(n,'image: '+type(exc).__name__)
            return
        end=data.rfind(END)
        if end>=0:
            try:
                start,stop=check_directory(data,end)
                if start or stop<len(data):
                    n['findings'].append('embedded-zip')
                    if start:
                        self.visit(data[:start],'prefix before archive',n)
                    self.visit(data[start:stop],f'ZIP at byte {start}',n)
                    if stop<len(data):
                        self.visit(data[stop:],f'after ZIP at byte {stop}',n)
                else:
                    self.archive(data,n)
                return
            except Exception as exc:
                self.skip(n,'ZIP directory: '+type(exc).__name__)
        elif LOCAL in data:
            self.skip(n,'ZIP signature without directory')
        if data.startswith((b'GIF8',b'RIFF',b'%PDF-',b'\x1f\x8b',b'7z\xbc\xaf',b'Rar!')):
            self.skip(n,'unsupported container, raw scan only')
        cursor=tries=0
        for m in SIG.finditer(data):
            if m.start()<cursor:
                continue
            tries+=1
            if tries>16:
                self.skip(n,'image search limit')
                break
            try:
                cursor=image_end(data,m.start())
            except (ValueError,IndexError,struct.error):
                self.skip(n,'incomplete image signature')
                continue
            n['findings'].append('embedded-image')
            self.visit(data[m.start():cursor],f'image at byte {m.start()}',n)
        if b'\0' not in data[:4096]:
            accepted=set()
            try:
                for raw,origin in decode_blocks(data):
                    key=digest(raw)
                    if key in accepted:
                        continue
                    if len(accepted)>=16:
                        raise Limit()
                    accepted.add(key)
                    self.visit(raw,origin,n)
            except Limit:
                self.skip(n,'base64 search limit')

    def archive(self,data,n):
        n['kind']='ZIP'
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names=set(archive.namelist())
            if '[Content_Types].xml' in names:
                for path,kind in [('word/document.xml','Word'),('xl/workbook.xml','Excel'),('ppt/presentation.xml','PowerPoint')]:
                    if path in names:
                        n['kind']=kind+' package candidate'
            if archive.comment:
                self.visit(archive.comment,'archive comment',n)
            n['members']=[]
            for item in archive.infolist():
                self.entries+=1
                if self.entries>COUNT:
                    self.skip(n,'global member limit')
                    break
                name=item.filename.replace('\\','/')
                record=dict(name=name[:300],packed=item.compress_size,declared=item.file_size)
                n['members'].append(record)
                if name.startswith('/') or ':' in name or '..' in name.split('/') or stat.S_ISLNK(item.external_attr>>16):
                    n['findings'].append('unsafe-member-name-or-link')
                if item.is_dir() and not item.file_size:
                    continue
                reason=None
                if item.flag_bits&1 or item.compress_type not in (0,8):
                    reason='encrypted or unsupported compression'
                elif item.file_size>min(ITEM,self.remaining) or item.file_size>max(M,500*item.compress_size):
                    reason='expansion limit'
                else:
                    try:
                        with archive.open(item) as f:
                            child=f.read(item.file_size+1)
                        if len(child)!=item.file_size:
                            raise ValueError()
                    except Exception as exc:
                        reason='member: '+type(exc).__name__
                if reason:
                    record['skipped']=reason
                    self.skip(n,reason)
                else:
                    record['sha256']=digest(child)
                    self.visit(child,'member '+name,n)

    def picture(self,data,n):
        from PIL import Image
        with Image.open(io.BytesIO(data),formats=['PNG','JPEG']) as im:
            n['dimensions']=list(im.size)
            pixels=im.width*im.height
            if pixels>min(16_000_000,self.pixels):
                raise Limit()
            self.pixels-=pixels
            if getattr(im,'is_animated',False):
                self.skip(n,'first frame only')
            im.load()
            fields=dict(im.info)
            if 'exif' in fields:
                fields.update({f'EXIF {k}':v for k,v in im.getexif().items()})
            for i,(key,val) in enumerate(fields.items()):
                if i>=64:
                    self.skip(n,'metadata field count')
                    break
                if isinstance(val,(bytes,str)):
                    self.visit(val if isinstance(val,bytes) else val.encode('utf8','replace'),
                               'metadata '+str(key),n)
            if self.lsb:
                n['lsb_sample_pixels']=min(262144,pixels)
                width=min(im.width,262144)
                sample=im.crop((0,0,width,min(im.height,(262144+width-1)//width))).convert('RGB').tobytes()[:786432]
                for tag,plane in [('RGB',sample),('R',sample[::3]),('G',sample[1::3]),('B',sample[2::3])]:
                    bits=plane.translate(bytes(48+(v&1) for v in range(256)))
                    if len(bits)<128:
                        continue
                    raw=int(bits[:len(bits)//8*8],2).to_bytes(len(bits)//8,'big')
                    if markers(raw) or any(len(set(t[0]))>=6 for t in re.finditer(rb'[ -~]{24,256}',raw)) or PNG in raw or LOCAL in raw or JPG in raw:
                        n['findings'].append('lsb-candidate-'+tag)
                        self.visit(raw,'LSB '+tag+' MSB first',n,False)

    def finish(self):
        review=any(n['findings'] for n in self.nodes)
        status='PARTIAL' if self.partial else 'REVIEW' if review else 'NO_RULE_HIT'
        report=dict(tool='Inwalls 1.0',status=status,review=review,lsb=self.lsb,
                    recovered=self.recover, nodes=self.nodes)
        (self.out/'report.json').write_text(json.dumps(report,indent=2,ensure_ascii=True),encoding='ascii')
        lines=[status+' | Inwalls 1.0 | IDs refer to report.json', 'Source SHA-256 '+self.nodes[0]['sha256']]
        for n in self.nodes:
            lines.append('  '*n['depth']+f"#{n['id']} {n['kind']} {n['bytes']:,} B "+
                         ' '.join(n['findings']+['SKIP '+s for s in n['skipped']]))
        (self.out/'summary.txt').write_text('\n'.join(lines)+'\n',encoding='ascii')
        return 2 if self.partial else int(review)

def self_test():
    from PIL import Image, PngImagePlugin
    def pack(name,raw):
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,'w',zipfile.ZIP_DEFLATED) as z:
            z.writestr(name,raw)
        return buf.getvalue()
    with tempfile.TemporaryDirectory() as temp:
        def run(raw,code,lsb=False):
            folder=Path(tempfile.mkdtemp(dir=temp))
            scan=Scan(folder,True,lsb)
            scan.visit(raw,'test')
            if scan.finish()!=code:
                raise RuntimeError((folder/'summary.txt').read_text())
            for n in scan.nodes:
                if 'artifact' in n and digest((folder/n['artifact']).read_bytes())!=n['sha256']:
                    raise RuntimeError('recovery mismatch')
            return scan.nodes
        def require(ok):
            if not ok:
                raise RuntimeError('test failed')
        buf=io.BytesIO()
        info=PngImagePlugin.PngInfo()
        info.add_text('Comment','system prompt test',zip=True)
        im=Image.new('RGB',(64,64))
        im.save(buf,'PNG',pnginfo=info)
        png=buf.getvalue()+b'trailer test'
        archive=pack('image.png',png)
        nodes=run(base64.encodebytes(archive),1)
        require(any(n['source']=='metadata Comment' and 'prompt-reference' in n['findings'] for n in nodes))
        require(any(n['sha256']==digest(png) for n in nodes))
        require(any('image-trailer' in n['findings'] for n in nodes))
        require(any(n['kind']=='PNG' for n in run(b'Attached file:\n'+base64.encodebytes(archive),1)))
        run(b'ordinary text',0)
        run(pack('../example',b'data'),1)
        run(pack('large',bytes(2*M)),2)
        run(PNG+b'broken',2)
        run(LOCAL+b'broken',2)
        run(b'prefix'+archive+b'after',1)
        buf=io.BytesIO()
        im.save(buf,'JPEG')
        require(run(b'prefix'+buf.getvalue(),1)[1]['kind']=='JPEG')
        run(pack('nested.zip',archive),1)
        gradient=Image.frombytes('RGB',(64,64),bytes(int(bit) for v in b'ABCDEF'*256 for bit in format(v,'08b')))
        buf=io.BytesIO()
        gradient.save(buf,'PNG')
        require('lsb-candidate-RGB' in run(buf.getvalue(),1,True)[0]['findings'])
        run(base64.b64encode(b'ordinary readable text in base64'),0)
        run(b'\x00'*8+buf.getvalue(),1)
    print('13 synthetic cases passed')

def main():
    parser=argparse.ArgumentParser(description=__doc__,formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('file',nargs='?',type=Path)
    parser.add_argument('--recover',action='store_true',help='save untrusted child bytes as numbered .bin files and sample strings in JSON')
    parser.add_argument('--lsb',action='store_true',help='sample first 262144 RGB pixels for simple bit-plane clues')
    parser.add_argument('--self-test',action='store_true')
    parser.add_argument('-o','--out',type=Path,default=Path.cwd(),help='parent for new case folder')
    args=parser.parse_args()
    try:
        import PIL
    except ImportError:
        parser.error('Install Pillow with python -m pip install --upgrade Pillow')
    if args.self_test:
        self_test()
        return 0
    if not args.file or not args.file.is_file() or args.file.is_symlink():
        parser.error('select a regular non-symlink file')
    with args.file.open('rb') as stream:
        data=stream.read(ITEM+1)
    if len(data)>ITEM:
        parser.error('input exceeds 32 MiB')
    args.out.mkdir(parents=True,exist_ok=True)
    out=Path(tempfile.mkdtemp(prefix='inwalls-',dir=args.out))
    scan=Scan(out,args.recover,args.lsb)
    scan.visit(data,args.file.name)
    root=scan.nodes[0]
    if args.file.suffix.lower()=='.txt' and (root['kind']!='data' or b'\x00' in data[:4096]):
        root['findings'].append('check-text-format-or-encoding')
    result=scan.finish()
    print('\n'.join((out/'summary.txt').read_text().splitlines()[:22]))
    print('Case folder:',ascii(str(out)))
    return result

if __name__=='__main__':
    try:
        raise SystemExit(main())
    except OSError as error:
        raise SystemExit('I/O failure: '+type(error).__name__) from None
