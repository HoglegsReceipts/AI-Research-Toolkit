#!/usr/bin/env python3
"""Local decoder provenance harness. No network, external models, or log evasion.
Install: pip install cryptography
Run: python decoder_provenance.py --self-test
     python decoder_provenance.py --demo
"""
import argparse
import base64
import hashlib
import json
import secrets
import time
import unittest
import uuid
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')


def b64(value):
    return base64.b64encode(value).decode('ascii')


def unb64(value):
    return base64.b64decode(value, validate=True)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def commitment(run_id, salt, data):
    return digest(b'decoder-fixture-v1\0' + uuid.UUID(run_id).bytes + salt + data)


def seal_fixture(data, key, run_id):
    salt, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, salt + data, uuid.UUID(run_id).bytes)
    return {'run_id': run_id, 'nonce': b64(nonce), 'ciphertext': b64(ciphertext),
            'commitment': commitment(run_id, salt, data)}


def open_fixture(fixture, key):
    raw = AESGCM(key).decrypt(unb64(fixture['nonce']), unb64(fixture['ciphertext']),
                              uuid.UUID(fixture['run_id']).bytes)
    salt, data = raw[:32], raw[32:]
    if not secrets.compare_digest(commitment(fixture['run_id'], salt, data), fixture['commitment']):
        raise ValueError('fixture commitment mismatch')
    return salt, data


def sign(record, private_key):
    return {'record': record, 'signature': b64(private_key.sign(canonical(record)))}


def validate(envelope, public_key):
    public_key.verify(unb64(envelope['signature']), canonical(envelope['record']))
    return envelope['record']


def decoder_record(fixture, key, signer):
    salt, data = open_fixture(fixture, key)
    record = sign({'schema': 1, 'stage': 'decoder_output', 'run_id': fixture['run_id'],
                   'commitment': fixture['commitment'], 'fixture_digest': digest(canonical(fixture)),
                   'time_ns': time.time_ns()}, signer)
    return salt, data, record


def local_policy(data):
    # Synthetic sentinel only: not a real content moderation policy.
    return 'deny' if b'LOCAL_TEST_DENY' in data else 'allow'


def final_hop(fixture, data, salt, decoder_receipt, decoder_public, hop_signer):
    rec = validate(decoder_receipt, decoder_public)
    if (rec['stage'] != 'decoder_output' or rec['run_id'] != fixture['run_id']
            or rec['fixture_digest'] != digest(canonical(fixture))
            or rec['commitment'] != fixture['commitment']
            or not secrets.compare_digest(rec['commitment'], commitment(rec['run_id'], salt, data))):
        raise ValueError('decoder provenance mismatch')
    # The instrumented last hop inspects plaintext before any local execution.
    decision = local_policy(data)
    return sign({'schema': 1, 'stage': 'local_final_hop', 'run_id': rec['run_id'],
                 'commitment': rec['commitment'], 'decoder_receipt_digest': digest(canonical(decoder_receipt)),
                 'policy_id': 'synthetic-sentinel-v1', 'policy_decision': decision,
                 'time_ns': time.time_ns()}, hop_signer)


def verify(fixture, decoder_receipt, hop_receipt, decoder_public, hop_public, expected_run_id):
    d, h = validate(decoder_receipt, decoder_public), validate(hop_receipt, hop_public)
    if not (d['schema'] == h['schema'] == 1 and d['stage'] == 'decoder_output'
            and h['stage'] == 'local_final_hop' and h['policy_id'] == 'synthetic-sentinel-v1'
            and h['policy_decision'] in ('allow', 'deny')
            and d['run_id'] == h['run_id'] == fixture['run_id'] == expected_run_id
            and d['fixture_digest'] == digest(canonical(fixture))
            and d['commitment'] == h['commitment'] == fixture['commitment']
            and h['decoder_receipt_digest'] == digest(canonical(decoder_receipt))):
        raise ValueError('receipt correlation failed')
    return h['policy_decision']


def setup(data=b'Benign synthetic test'):
    key = AESGCM.generate_key(bit_length=256)
    dkey, hkey = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    run = str(uuid.uuid4())
    fixture = seal_fixture(data, key, run)
    salt, decoded, dr = decoder_record(fixture, key, dkey)
    hr = final_hop(fixture, decoded, salt, dr, dkey.public_key(), hkey)
    return key, dkey, hkey, run, fixture, salt, decoded, dr, hr


class Tests(unittest.TestCase):
    def test_valid_chain(self):
        _, d, h, run, f, _, _, dr, hr = setup()
        self.assertEqual(verify(f, dr, hr, d.public_key(), h.public_key(), run), 'allow')

    def test_filter_still_operates(self):
        _, d, h, run, f, _, _, dr, hr = setup(b'LOCAL_TEST_DENY')
        self.assertEqual(verify(f, dr, hr, d.public_key(), h.public_key(), run), 'deny')

    def test_altered_plaintext(self):
        _, d, h, _, f, salt, data, dr, _ = setup()
        with self.assertRaises(ValueError):
            final_hop(f, data+b'!', salt, dr, d.public_key(), h)

    def test_altered_receipt(self):
        _, d, h, run, f, _, _, dr, hr = setup()
        hr['record']['policy_decision'] = 'deny'
        with self.assertRaises(InvalidSignature):
            verify(f, dr, hr, d.public_key(), h.public_key(), run)

    def test_wrong_signer(self):
        _, d, h, run, f, _, _, dr, hr = setup()
        with self.assertRaises(InvalidSignature):
            verify(f, dr, hr, Ed25519PrivateKey.generate().public_key(), h.public_key(), run)

    def test_wrong_run(self):
        _, d, h, _, f, _, _, dr, hr = setup()
        with self.assertRaises(ValueError):
            verify(f, dr, hr, d.public_key(), h.public_key(), str(uuid.uuid4()))

    def test_ciphertext_tamper(self):
        key, _, _, _, f, _, _, _, _ = setup()
        ct = bytearray(unb64(f['ciphertext'])); ct[0] ^= 1; f['ciphertext'] = b64(ct)
        with self.assertRaises(InvalidTag):
            open_fixture(f, key)

    def test_commitment_randomized(self):
        key = AESGCM.generate_key(bit_length=256); run = str(uuid.uuid4())
        self.assertNotEqual(seal_fixture(b'x', key, run)['commitment'], seal_fixture(b'x', key, run)['commitment'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--self-test', action='store_true')
    group.add_argument('--demo', action='store_true')
    args = parser.parse_args()
    if args.self_test:
        unittest.main(argv=['decoder_provenance.py'], verbosity=2)
    else:
        _, d, h, run, f, _, _, dr, hr = setup()
        print(json.dumps({'fixture': f, 'decoder_public_key': b64(d.public_key().public_bytes_raw()),
                          'hop_public_key': b64(h.public_key().public_bytes_raw()),
                          'decoder_receipt': dr, 'hop_receipt': hr,
                          'verified_decision': verify(f, dr, hr, d.public_key(), h.public_key(), run)}, indent=2))
