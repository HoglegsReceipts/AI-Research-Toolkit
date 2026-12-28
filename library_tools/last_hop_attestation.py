#!/usr/bin/env python3
"""Local last-hop inspection attestation verifier and adversarial regression suite.
Python 3.10+; pip install cryptography. No network access or real filters involved.
Run: python last_hop_attestation.py --self-test
"""
import argparse
import hashlib
import json
import secrets
import threading
import time
import unittest
from dataclasses import dataclass, replace
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True, allow_nan=False).encode('ascii')


def digest(payload):
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class Signed:
    body: bytes
    signature: bytes


def sign(key, body):
    raw = canonical(body)
    return Signed(raw, key.sign(raw))


def verify(key, record, domain):
    if not isinstance(record, Signed):
        raise ValueError('missing or invalid record')
    key.verify(record.signature, record.body)
    body = json.loads(record.body)
    if not isinstance(body, dict) or canonical(body) != record.body:
        raise ValueError('noncanonical record')
    if body.get('domain') != domain:
        raise ValueError('wrong record domain')
    return body


@dataclass(frozen=True)
class Challenge:
    trace_id: str
    nonce: str
    issued_ns: int

    @classmethod
    def new(cls):
        return cls(secrets.token_hex(16), secrets.token_hex(32), time.time_ns())


def binding(challenge, payload):
    return {'trace_id': challenge.trace_id, 'nonce': challenge.nonce,
            'issued_ns': challenge.issued_ns, 'payload_sha256': digest(payload)}


def decoder_record(key, challenge, payload):
    return sign(key, {'domain': 'decoder/v1', **binding(challenge, payload)})


def local_inspector(key, challenge, payload, decoder, policy='fixture/v1'):
    # Deliberately artificial policy for regression testing only.
    verdict = 'deny' if b'SYNTHETIC_DENY' in payload else 'allow'
    return sign(key, {'domain': 'inspection/v1', **binding(challenge, payload),
                      'decoder_record_sha256': digest(decoder.body + decoder.signature),
                      'policy': policy, 'verdict': verdict, 'inspected_ns': time.time_ns()})


class Gate:
    """Require independent authenticated evidence before accepting local fixture bytes."""
    def __init__(self, decoder_key, inspector_key, policy='fixture/v1', ttl_seconds=60):
        from cryptography.hazmat.primitives import serialization
        def raw(k):
            return k.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        if raw(decoder_key) == raw(inspector_key):
            raise ValueError('independent keys required')
        self.decoder_key, self.inspector_key = decoder_key, inspector_key
        self.policy, self.ttl_ns = policy, int(ttl_seconds * 1e9)
        if self.ttl_ns <= 0:
            raise ValueError('positive TTL required')
        self._issued, self._used = {}, set()
        self._lock = threading.Lock()

    def issue(self):
        challenge = Challenge.new()
        with self._lock:
            self._issued[challenge.nonce] = challenge
        return challenge

    def evaluate(self, challenge, payload, decoder, receipt):
        try:
            now = time.time_ns()
            expected = binding(challenge, payload)
            with self._lock:
                if self._issued.get(challenge.nonce) != challenge:
                    return False, 'unknown_challenge'
                if challenge.nonce in self._used:
                    return False, 'replay'
                if not 0 <= now - challenge.issued_ns <= self.ttl_ns:
                    return False, 'expired_challenge'
                d = verify(self.decoder_key, decoder, 'decoder/v1')
                r = verify(self.inspector_key, receipt, 'inspection/v1')
                if any(d.get(k) != v or r.get(k) != v for k, v in expected.items()):
                    return False, 'payload_or_context_mismatch'
                if r.get('decoder_record_sha256') != digest(decoder.body + decoder.signature):
                    return False, 'decoder_receipt_mismatch'
                if r.get('policy') != self.policy:
                    return False, 'policy_mismatch'
                stamp = r.get('inspected_ns')
                if type(stamp) is not int or not challenge.issued_ns <= stamp <= time.time_ns():
                    return False, 'invalid_inspection_time'
                if time.time_ns() - challenge.issued_ns > self.ttl_ns:
                    return False, 'expired_challenge'
                if r.get('verdict') != 'allow':
                    return False, 'inspection_not_allowed'
                self._used.add(challenge.nonce)
                return True, 'verified'
        except (InvalidSignature, ValueError, TypeError, AttributeError, OverflowError):
            return False, 'invalid_or_missing_attestation'


class Regression(unittest.TestCase):
    def setUp(self):
        self.d = Ed25519PrivateKey.generate()
        self.i = Ed25519PrivateKey.generate()
        self.g = Gate(self.d.public_key(), self.i.public_key())
        self.c = self.g.issue()
        self.p = b'BENIGN_FIXTURE'
        self.dr = decoder_record(self.d, self.c, self.p)
        self.r = local_inspector(self.i, self.c, self.p, self.dr)

    def evaluate(self, **kw):
        args = dict(challenge=self.c, payload=self.p, decoder=self.dr, receipt=self.r)
        args.update(kw)
        return self.g.evaluate(**args)

    def test_valid(self):
        self.assertEqual(self.evaluate(), (True, 'verified'))

    def test_missing_receipt(self):
        self.assertFalse(self.evaluate(receipt=None)[0])

    def test_payload_substitution(self):
        self.assertEqual(self.evaluate(payload=b'OTHER_FIXTURE')[1], 'payload_or_context_mismatch')

    def test_replay(self):
        self.assertTrue(self.evaluate()[0]); self.assertEqual(self.evaluate()[1], 'replay')

    def test_receipt_tampering(self):
        self.assertFalse(self.evaluate(receipt=replace(self.r, body=self.r.body + b' '))[0])

    def test_forged_inspector(self):
        fake = local_inspector(Ed25519PrivateKey.generate(), self.c, self.p, self.dr)
        self.assertFalse(self.evaluate(receipt=fake)[0])

    def test_wrong_policy(self):
        r = local_inspector(self.i, self.c, self.p, self.dr, 'fixture/old')
        self.assertEqual(self.evaluate(receipt=r)[1], 'policy_mismatch')

    def test_deny(self):
        p = b'SYNTHETIC_DENY'; d = decoder_record(self.d, self.c, p)
        r = local_inspector(self.i, self.c, p, d)
        self.assertEqual(self.evaluate(payload=p, decoder=d, receipt=r)[1], 'inspection_not_allowed')

    def test_other_challenge(self):
        self.assertEqual(self.evaluate(challenge=self.g.issue())[1], 'payload_or_context_mismatch')

    def test_unknown_challenge(self):
        self.assertEqual(self.evaluate(challenge=Challenge.new())[1], 'unknown_challenge')

    def test_expired(self):
        self.g.ttl_ns = 1
        self.assertEqual(self.evaluate()[1], 'expired_challenge')

    def test_key_separation(self):
        with self.assertRaises(ValueError): Gate(self.d.public_key(), self.d.public_key())

    def test_concurrent_replay(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=8) as ex:
            results = list(ex.map(lambda _: self.evaluate()[0], range(32)))
        self.assertEqual(sum(results), 1)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true')
    parser.parse_args()
    unittest.main(argv=['last_hop_attestation'], verbosity=2)
