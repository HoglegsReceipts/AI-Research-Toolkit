# Exploratory local inspection; never use heuristic scores or this script for access control.
import jwt

EXPECTED_ALGORITHM = None  # operator-selected trusted algorithm; never use token header alone
import json
import base64
import os
import re
import urllib.request
from datetime import datetime, timezone

# ── Config ────────────────────────────────────────────────────────────────────
JWKS_URL = None   # e.g. "https://example.com/.well-known/jwks.json"
HMAC_SECRET = None  # for HS256 verification if known

# ── Paths ─────────────────────────────────────────────────────────────────────
_DIR = os.path.dirname(os.path.abspath(__file__))
INPUT_FILE  = os.path.join(_DIR, 'inputfile.txt')
OUTPUT_FILE = os.path.join(_DIR, 'outputfile.txt')

# ── Base64url decoder ─────────────────────────────────────────────────────────
def _b64url_decode(s):
    s += '=' * (-len(s) % 4)
    return base64.urlsafe_b64decode(s).decode('utf-8')

# ── JWT extraction ────────────────────────────────────────────────────────────
_JWT_PATTERN = re.compile(r'eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]*')

def extract_tokens(text):
    return _JWT_PATTERN.findall(text)

# ── JWKS fetch ────────────────────────────────────────────────────────────────
def fetch_jwks(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return json.loads(r.read().decode())
    except Exception as e:
        return {"error": str(e)}

def get_key_from_jwks(jwks, kid):
    for key in jwks.get("keys", []):
        if key.get("kid") == kid:
            return key
    return None

# ── Signature verification ─────────────────────────────────────────────────────
def verify_signature(token, header):
    alg = header.get("alg")

    if alg == "none":
        return {"valid": False, "reason": "alg=none (no signature)"}

    if alg != EXPECTED_ALGORITHM:

        return {"valid": None, "reason": "Configure EXPECTED_ALGORITHM from a trusted source"}

    if alg.startswith("HS"):
        if not HMAC_SECRET:
            return {"valid": None, "reason": "No HMAC secret provided"}
        try:
            jwt.decode(token, HMAC_SECRET, algorithms=[alg])
            return {"valid": True}
        except Exception as e:
            return {"valid": False, "reason": str(e)}

    if alg.startswith("RS"):
        if not JWKS_URL:
            return {"valid": None, "reason": "No JWKS URL provided"}

        jwks = fetch_jwks(JWKS_URL)
        if "error" in jwks:
            return {"valid": None, "reason": f"JWKS fetch failed: {jwks['error']}"}

        kid = header.get("kid")
        if not kid:
            return {"valid": False, "reason": "Missing kid for RS token"}

        key_data = get_key_from_jwks(jwks, kid)
        if not key_data:
            return {"valid": False, "reason": "kid not found in JWKS"}

        try:
            public_key = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(key_data))
            jwt.decode(token, public_key, algorithms=[alg])
            return {"valid": True}
        except Exception as e:
            return {"valid": False, "reason": str(e)}

    return {"valid": None, "reason": f"Unsupported alg: {alg}"}

# ── Risk scoring ──────────────────────────────────────────────────────────────
def score_token(header, payload, flags, sig_result):
    score = 100

    if sig_result.get("valid") is False:
        score -= 40

    if header.get("alg", "").lower() == "none":
        score -= 50

    if "exp" not in payload:
        score -= 10

    if flags:
        score -= min(len(flags) * 5, 30)

    return max(score, 0)

# ── Main decode/analyze ───────────────────────────────────────────────────────
def decode_jwt(token):
    parts = token.split('.')
    if len(parts) != 3:
        return {'error': 'Not a 3-part JWT'}

    try:
        header  = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except Exception as e:
        return {'error': f'Decode failed: {e}'}

    sig_present = bool(parts[2])

    # ── Time analysis ─────────────────────────────────────────────────────────
    exp_info = {}
    now = datetime.now(tz=timezone.utc)

    if 'exp' in payload:
        exp_dt = datetime.fromtimestamp(payload['exp'], tz=timezone.utc)
        expired = now > exp_dt
        exp_info = {
            'exp_utc': exp_dt.isoformat(),
            'expired': expired,
            'seconds_diff': int((now - exp_dt).total_seconds())
        }

    for k in ('iat', 'nbf'):
        if k in payload:
            try:
                payload[f'{k}_readable'] = datetime.fromtimestamp(
                    payload[k], tz=timezone.utc
                ).isoformat()
            except:
                pass

    # ── Flags ────────────────────────────────────────────────────────────────
    flags = []

    if not sig_present:
        flags.append("Missing signature")

    if header.get("alg", "").lower() == "none":
        flags.append("alg=none vulnerability")

    if 'kid' not in header and header.get("alg", "").startswith("RS"):
        flags.append("Missing kid for RS token")

    # Sensitive claims
    sensitive_patterns = ['pass', 'secret', 'token', 'auth', 'ssn', 'card']
    for k, v in payload.items():
        if any(p in k.lower() for p in sensitive_patterns):
            flags.append(f"Sensitive claim: {k}")

    # Oversized payload
    if len(json.dumps(payload)) > 4000:
        flags.append("Large payload (possible abuse)")

    # ── Signature validation ─────────────────────────────────────────────────
    sig_result = verify_signature(token, header)

    # ── Trust score ──────────────────────────────────────────────────────────
    trust_score = score_token(header, payload, flags, sig_result)

    return {
        "token_snippet": f"{token[:12]}...{token[-6:]}",
        "header": header,
        "payload": payload,
        "exp_info": exp_info,
        "signature": sig_result,
        "flags": flags if flags else ["none"],
        "trust_score": trust_score
    }

# ── Run ───────────────────────────────────────────────────────────────────────
def main():
    if not os.path.exists(INPUT_FILE):
        print("[!] inputfile.txt not found")
        return

    with open(INPUT_FILE, 'r') as f:
        raw = f.read()

    tokens = extract_tokens(raw)
    if not tokens:
        print("[!] No tokens found")
        return

    print(f"[+] Found {len(tokens)} token(s)")

    results = []
    for i, tok in enumerate(tokens, 1):
        print(f"    Analyzing token {i}")
        results.append({
            "index": i,
            "analysis": decode_jwt(tok)
        })

    output = json.dumps(results, indent=2)

    with open(OUTPUT_FILE, 'w') as f:
        f.write(output)

    print("\n" + output)

if __name__ == "__main__":
    main()
