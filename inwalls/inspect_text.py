"""Inspect a base64 sample or compact JWT locally without printing values."""
import argparse
import base64
from collections import Counter
import json
import math
from pathlib import Path


def decode(value):
    if len(value) > 1_000_000:
        raise ValueError("Choose a smaller excerpt")
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)


def describe(value):
    parts = value.strip().split(".")
    if len(parts) == 3:
        header, payload = (json.loads(decode(piece)) for piece in parts[:2])
        if not isinstance(header, dict) or not isinstance(payload, dict):
            raise ValueError("Expected two JSON objects")
        return dict(kind="unverified JWT-shaped input", header_fields=sorted(header),
                    claim_fields=sorted(payload), signature_present=bool(parts[2]))
    data = decode("".join(value.split()))
    if not data:
        raise ValueError("Empty input")
    freq = [n / len(data) for n in Counter(data).values()]
    return dict(kind="base64", size=len(data),
                entropy_bits_per_byte=-sum(p*math.log2(p) for p in freq),
                gzip_header=data.startswith(b"\x1f\x8b"), zip_header=data.startswith(b"PK\x03\x04"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    print(json.dumps(describe(parser.parse_args().file.read_text(encoding="utf8")), indent=2))
