"""Boundary-level content provenance prototype. Python 3.10+, stdlib only.
Run: python span_trace.py --self-test
Demo: python span_trace.py --demo trace.jsonl --key-file trace.key
Verify: python span_trace.py --verify trace.jsonl --key-file trace.key --checkpoint trace.jsonl.checkpoint
Keep key/checkpoint separately in real deployments. Only use synthetic data for demo.
"""
import argparse
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import unittest
from pathlib import Path

ZERO = '0' * 64

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')

def sha(data):
    return hashlib.sha256(data).hexdigest()

def mac(key, domain, data):
    return hmac.new(key, domain + b'\0' + data, hashlib.sha256).hexdigest()

class Trace:
    def __init__(self, key):
        if len(key) < 32:
            raise ValueError('Require at least 32 bytes of key material')
        self.key = key
        self.trace_id = secrets.token_hex(16)
        self.records = []
        self.lock = threading.Lock()

    def digest(self, data):
        if data is None:
            return None
        if not isinstance(data, bytes):
            raise TypeError('Pass exact bytes; do not silently normalize evidence')
        return mac(self.key, b'content-v1', data)

    def capture(self, stage, *, message_id, request_id, source, representation,
                incoming=None, outgoing=None, parent=None, expected='unknown',
                expected_message_id=None, expected_request_id=None, start_ns=None):
        """Record an operation at completion. expected applies to input/output.
        Parent denotes an upstream observed data producer, not temporal nesting.
        Expected identity comes from an independent routing/test oracle, if available.
        """
        if expected not in ('preserve', 'transform', 'unknown'):
            raise ValueError('Unknown comparison contract')
        with self.lock:
            if parent is not None and not any(r['span_id'] == parent for r in self.records):
                raise ValueError('Parent must already be captured in this trace')
            end_ns = time.monotonic_ns()
            if start_ns is not None and start_ns > end_ns:
                raise ValueError('Invalid monotonic start time')
            r = dict(trace_id=self.trace_id, span_id=secrets.token_hex(8),
                     parent_span_id=parent, stage=stage, sequence_number=len(self.records)+1,
                     timestamp_ns=time.time_ns(), monotonic_ns=end_ns,
                     duration_ns=None if start_ns is None else end_ns-start_ns,
                     message_id=message_id, request_id=request_id, capture_source=source,
                     representation=representation, expected=expected,
                     expected_message_id=expected_message_id, expected_request_id=expected_request_id,
                     input_digest=self.digest(incoming), output_digest=self.digest(outgoing),
                     previous_record_hash=self.records[-1]['record_hash'] if self.records else ZERO)
            r['record_hash'] = sha(canonical(r))
            r['record_signature'] = mac(self.key, b'record-v1', canonical(r))
            self.records.append(r)
            return r['span_id']

    def checkpoint(self):
        with self.lock:
            c = dict(trace_id=self.trace_id, count=len(self.records),
                     head=self.records[-1]['record_hash'] if self.records else ZERO)
            c['signature'] = mac(self.key, b'checkpoint-v1', canonical(c))
            return c


def verify(records, key, checkpoint=None):
    """Verify one trace, ordered records and optional independently retained head."""
    if len(key) < 32:
        raise ValueError('Invalid key')
    prev, trace_id, seen = ZERO, None, set()
    for n, record in enumerate(records, 1):
        r = dict(record)
        sig = r.pop('record_signature')
        if not hmac.compare_digest(sig, mac(key, b'record-v1', canonical(r))):
            raise ValueError(f'Record {n}: authentication failure')
        digest = r.pop('record_hash')
        if not hmac.compare_digest(digest, sha(canonical(r))):
            raise ValueError(f'Record {n}: hash mismatch')
        trace_id = trace_id or r['trace_id']
        if r['trace_id'] != trace_id or r['sequence_number'] != n or r['previous_record_hash'] != prev:
            raise ValueError(f'Record {n}: trace, sequence or chain mismatch')
        if r['span_id'] in seen or (r['parent_span_id'] is not None and r['parent_span_id'] not in seen):
            raise ValueError(f'Record {n}: invalid span ancestry')
        seen.add(r['span_id'])
        prev = digest
    if checkpoint is not None:
        c = dict(checkpoint)
        sig = c.pop('signature')
        if not hmac.compare_digest(sig, mac(key, b'checkpoint-v1', canonical(c))):
            raise ValueError('Checkpoint authentication failure')
        if c['count'] != len(records) or c['head'] != prev or (records and c['trace_id'] != trace_id):
            raise ValueError('Checkpoint mismatch: incomplete or different trace')
    return 'authenticated_checkpoint_match' if checkpoint is not None else 'authenticated_prefix_only'


def analyze(records):
    """Run only after verify. Returns observations, never asserted root causes."""
    by_id, findings = {}, []
    for r in records:
        def add(kind, detail):
            findings.append(dict(stage=r['stage'], span_id=r['span_id'], kind=kind, detail=detail))
        for field in ('message_id', 'request_id'):
            expected = r['expected_' + field]
            if expected is not None and r[field] != expected:
                add('identity_mismatch', field + ' differs from independent expected identity')
        p = by_id.get(r['parent_span_id'])
        if p:
            if p['representation'] != r['representation']:
                add('incomparable_boundary', 'Representation changed; explicit projection required')
            elif p['output_digest'] is None or r['input_digest'] is None:
                add('unobserved_boundary', 'Missing upstream output or downstream input')
            elif p['output_digest'] != r['input_digest']:
                add('boundary_divergence', 'Upstream output differs from downstream input')
        a, b = r['input_digest'], r['output_digest']
        if r['expected'] == 'preserve':
            if a is None or b is None:
                add('unobserved_operation', 'Missing input or output for preservation contract')
            elif a != b:
                add('preservation_violation', 'Observed input/output differ at preservation stage')
        elif r['expected'] == 'unknown' and a is not None and b is not None and a != b:
            add('unclassified_change', 'No transformation contract supplied')
        by_id[r['span_id']] = r
    return findings


def demo(key, mode='mutation'):
    t = Trace(key)
    common = dict(message_id='m-001', request_id='r-001', source='synthetic', representation='utf8-text', expected_message_id='m-001', expected_request_id='r-001')
    original, wrong = b'The answer is 42.', b'The answer is 24.'
    p = t.capture('api_response', outgoing=original, **common)
    actual = wrong if mode == 'mutation' else original
    q = t.capture('postprocess', incoming=original, outgoing=actual, parent=p, expected='preserve', **common)
    t.capture('ui', incoming=actual, outgoing=actual, parent=q, expected='preserve', **common)
    incoming = wrong if mode == 'boundary' else actual
    t.capture('clipboard', incoming=incoming, outgoing=incoming, parent=q, expected='preserve', **common)
    identity = dict(common, message_id='m-002' if mode == 'binding' else 'm-001')
    t.capture('tts_input', incoming=actual, outgoing=actual, parent=q, expected='preserve', **identity)
    return t

class Tests(unittest.TestCase):
    key = b'k' * 32
    def test_clean(self):
        t=demo(self.key,'clean'); self.assertEqual(analyze(t.records), []); verify(t.records,self.key,t.checkpoint())
    def test_mutation(self):
        t=demo(self.key); self.assertEqual([(x['stage'],x['kind']) for x in analyze(t.records)], [('postprocess','preservation_violation')])
    def test_boundary(self):
        t=demo(self.key,'boundary'); self.assertEqual(analyze(t.records)[0]['kind'],'boundary_divergence')
    def test_binding(self):
        t=demo(self.key,'binding'); self.assertEqual(analyze(t.records)[0]['kind'],'identity_mismatch')
    def test_tamper(self):
        t=demo(self.key); t.records[1]['stage']='fake'; self.assertRaises(ValueError,verify,t.records,self.key)
    def test_truncate(self):
        t=demo(self.key); self.assertEqual(verify(t.records[:-1],self.key),'authenticated_prefix_only'); self.assertRaises(ValueError,verify,t.records[:-1],self.key,t.checkpoint())
    def test_reorder(self):
        t=demo(self.key); self.assertRaises(ValueError,verify,t.records[::-1],self.key)
    def test_missing(self):
        t=Trace(self.key); p=t.capture('a', message_id='m',request_id='r',source='synthetic',representation='bytes',outgoing=b'a'); t.capture('b',message_id='m',request_id='r',source='synthetic',representation='bytes',parent=p,expected='preserve'); self.assertEqual({f['kind'] for f in analyze(t.records)},{'unobserved_boundary','unobserved_operation'})
    def test_transform(self):
        t=Trace(self.key); t.capture('a',message_id='m',request_id='r',source='synthetic',representation='bytes',incoming=b'a',outgoing=b'b',expected='transform'); self.assertEqual(analyze(t.records),[])
    def test_wrong_key(self):
        t=demo(self.key); self.assertRaises(ValueError,verify,t.records,b'x'*32)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    group=p.add_mutually_exclusive_group(required=True); group.add_argument('--self-test',action='store_true'); group.add_argument('--demo',type=Path); group.add_argument('--verify',type=Path)
    p.add_argument('--key-file',type=Path); p.add_argument('--checkpoint',type=Path)
    args=p.parse_args()
    if args.self_test:
        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests)); return 0 if result.wasSuccessful() else 1
    if not args.key_file: p.error('--key-file is required')
    if args.demo:
        fd=os.open(args.key_file,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'wb') as f: f.write(secrets.token_bytes(32))
        t=demo(args.key_file.read_bytes()); records=t.records; cp=t.checkpoint()
        with args.demo.open('x',encoding='utf8') as f:
            for r in records: f.write(canonical(r).decode()+'\n')
        with Path(str(args.demo)+'.checkpoint').open('x',encoding='utf8') as f: json.dump(cp,f)
    else:
        records=[json.loads(line) for line in args.verify.read_text(encoding='utf8').splitlines()]; cp=json.loads(args.checkpoint.read_text()) if args.checkpoint else None
    print(json.dumps(dict(integrity=verify(records,args.key_file.read_bytes(),cp),findings=analyze(records)),indent=2))
    return 0

if __name__=='__main__':
    raise SystemExit(main())
