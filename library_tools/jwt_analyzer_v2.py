# Exploratory local inspection; never use heuristic scores or this script for access control.
import jwt

EXPECTED_ALGORITHM = None  # operator-selected trusted algorithm; never use token header alone
import json
import base64
import os
import re
import urllib.request
from datetime import datetime, timezone

# ══════════════════════════════════════════════════════════════════════════════
# CONFIG — set these if you have them, script works without them
# ══════════════════════════════════════════════════════════════════════════════
JWKS_URL     = None   # "https://example.com/.well-known/jwks.json"
HMAC_SECRET  = None   # for HS256/HS384/HS512 if known
MAX_LIFETIME_DAYS = 30  # tokens valid longer than this get flagged

# ══════════════════════════════════════════════════════════════════════════════
# PATHS — folder-relative so it runs from anywhere in Pythonista
# ══════════════════════════════════════════════════════════════════════════════
_DIR        = os.path.dirname(os.path.abspath(__file__))
INPUT_FILE  = os.path.join(_DIR, 'inputfile.txt')
OUTPUT_FILE = os.path.join(_DIR, 'outputfile.txt')

# ══════════════════════════════════════════════════════════════════════════════
# FLAG SEVERITY WEIGHTS  (used by trust scorer)
# ══════════════════════════════════════════════════════════════════════════════
FLAG_WEIGHTS = {
    "alg=none":              -50,
    "RS→HS confusion":       -45,
    "sig_invalid":           -40,
    "sig_missing":           -30,
    "nbf_future":            -20,
    "long_lifetime":         -15,
    "no_exp":                -12,
    "sig_unverifiable":      -10,
    "large_payload":         -10,
    "sensitive_claim":       -6,   # per hit, capped
    "missing_kid_rs":        -8,
}

# ══════════════════════════════════════════════════════════════════════════════
# HELPERS
# ══════════════════════════════════════════════════════════════════════════════
def _b64url_decode(s):
    s += '=' * (-len(s) % 4)
    return base64.urlsafe_b64decode(s).decode('utf-8')

_JWT_PATTERN = re.compile(
    r'eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]*'
)

def extract_tokens(text):
    """Pull every JWT-shaped string from a raw dump — headers, JSON, plain."""
    seen = set()
    results = []
    for tok in _JWT_PATTERN.findall(text):
        if tok not in seen:
            seen.add(tok)
            results.append(tok)
    return results

def _ts_to_iso(ts):
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    except Exception:
        return str(ts)

# ══════════════════════════════════════════════════════════════════════════════
# JWKS
# ══════════════════════════════════════════════════════════════════════════════
_jwks_cache = {}

def fetch_jwks(url):
    if url in _jwks_cache:
        return _jwks_cache[url]
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "jwt-analyzer/2.0"})
        with urllib.request.urlopen(req, timeout=5) as r:
            data = json.loads(r.read().decode())
            _jwks_cache[url] = data
            return data
    except Exception as e:
        return {"error": str(e)}

def get_jwks_key(jwks, kid):
    for key in jwks.get("keys", []):
        if key.get("kid") == kid:
            return key
    # If only one key and no kid in token, try it anyway
    keys = jwks.get("keys", [])
    if len(keys) == 1 and not kid:
        return keys[0]
    return None

# ══════════════════════════════════════════════════════════════════════════════
# SIGNATURE VERIFICATION
# ══════════════════════════════════════════════════════════════════════════════
def verify_signature(token, header):
    alg = header.get("alg", "none")

    # ── none algorithm ────────────────────────────────────────────────────────
    if alg.lower() == "none":
        return {"status": "INVALID", "detail": "alg=none — no signature"}

    # ── HMAC (HS256 / HS384 / HS512) ─────────────────────────────────────────
    if alg != EXPECTED_ALGORITHM:
        return {"status": "UNVERIFIABLE", "detail": "Configure EXPECTED_ALGORITHM from a trusted source"}
    if alg.startswith("HS"):
        if not HMAC_SECRET:
            return {"status": "UNVERIFIABLE", "detail": "No HMAC secret configured"}
        try:
            jwt.decode(token, HMAC_SECRET, algorithms=[alg])
            return {"status": "VALID"}
        except jwt.ExpiredSignatureError:
            # Signature itself is fine, token just expired — treat sig as valid
            return {"status": "VALID", "detail": "Signature OK (token expired)"}
        except Exception as e:
            return {"status": "INVALID", "detail": str(e)}

    # ── RSA / EC (RS256, RS384, RS512, ES256…) ────────────────────────────────
    if alg.startswith("RS") or alg.startswith("ES") or alg.startswith("PS"):
        if not JWKS_URL:
            return {"status": "UNVERIFIABLE", "detail": "No JWKS URL configured"}

        jwks = fetch_jwks(JWKS_URL)
        if "error" in jwks:
            return {"status": "UNVERIFIABLE", "detail": f"JWKS fetch failed: {jwks['error']}"}

        kid      = header.get("kid")
        key_data = get_jwks_key(jwks, kid)
        if not key_data:
            return {"status": "INVALID", "detail": f"kid '{kid}' not found in JWKS"}

        try:
            if alg.startswith("RS") or alg.startswith("PS"):
                pub = jwt.algorithms.RSAAlgorithm.from_jwk(json.dumps(key_data))
            else:
                pub = jwt.algorithms.ECAlgorithm.from_jwk(json.dumps(key_data))
            jwt.decode(token, pub, algorithms=[alg])
            return {"status": "VALID"}
        except jwt.ExpiredSignatureError:
            return {"status": "VALID", "detail": "Signature OK (token expired)"}
        except Exception as e:
            return {"status": "INVALID", "detail": str(e)}

    return {"status": "UNVERIFIABLE", "detail": f"Unsupported alg: {alg}"}

# ══════════════════════════════════════════════════════════════════════════════
# FLAG ENGINE
# ══════════════════════════════════════════════════════════════════════════════
SENSITIVE_PATTERNS = [
    'pass', 'secret', 'ssn', 'card', 'credit', 'cvv',
    'dob', 'birth', 'phone', 'email', 'address',
    'location', 'geo', 'ip', 'device', 'imei',
]

CLAIM_LABELS = {
    'sub':         'Subject (user/entity ID)',
    'iss':         'Issuer',
    'aud':         'Audience',
    'jti':         'JWT unique ID (nonce)',
    'scope':       'OAuth scopes',
    'roles':       'Roles',
    'permissions': 'Permissions',
    'azp':         'Authorized party (OAuth)',
    'at_hash':     'Access token hash',
    'nonce':       'OIDC nonce',
}

def build_flags(header, payload, sig_result, parts, now):
    """
    Returns list of (tag, human_message) tuples.
    Tags map to FLAG_WEIGHTS for scoring.
    """
    flags = []
    alg   = header.get("alg", "").lower()

    # Signature flags
    if not parts[2]:
        flags.append(("sig_missing", "No signature component present"))

    if alg == "none":
        flags.append(("alg=none", "alg=none — attacker can forge any payload"))

    # RS→HS confusion: HS algorithm but JWKS is configured (public key as HMAC secret attack)
    if alg.startswith("hs") and JWKS_URL:
        flags.append(("RS→HS confusion",
                      "HS token with JWKS configured — possible algorithm confusion attack"))

    # Sig result flags
    status = sig_result.get("status")
    if status == "INVALID":
        flags.append(("sig_invalid", f"Signature invalid: {sig_result.get('detail','')}"))
    elif status == "UNVERIFIABLE":
        flags.append(("sig_unverifiable", f"Cannot verify: {sig_result.get('detail','')}"))

    # Missing kid for asymmetric
    if header.get("alg", "").startswith("RS") and "kid" not in header:
        flags.append(("missing_kid_rs", "Missing kid in header for RS token"))

    # Time flags
    if "exp" not in payload:
        flags.append(("no_exp", "No expiry (exp) claim — token never expires"))

    if "nbf" in payload:
        nbf_dt = datetime.fromtimestamp(payload["nbf"], tz=timezone.utc)
        if now < nbf_dt:
            flags.append(("nbf_future",
                          f"Token not valid until {nbf_dt.isoformat()} (nbf in future)"))

    # Lifetime check
    if "exp" in payload and "iat" in payload:
        try:
            exp_dt = datetime.fromtimestamp(payload["exp"], tz=timezone.utc)
            iat_dt = datetime.fromtimestamp(payload["iat"], tz=timezone.utc)
            lifetime_days = (exp_dt - iat_dt).days
            if lifetime_days > MAX_LIFETIME_DAYS:
                flags.append(("long_lifetime",
                              f"Lifetime is {lifetime_days} days (>{MAX_LIFETIME_DAYS} threshold)"))
        except Exception:
            pass

    # Sensitive claim names
    sensitive_hits = 0
    for k in payload:
        if any(p in k.lower() for p in SENSITIVE_PATTERNS):
            flags.append(("sensitive_claim", f"Sensitive-looking claim key: '{k}'"))
            sensitive_hits += 1

    # Oversized payload
    if len(json.dumps(payload)) > 4000:
        flags.append(("large_payload",
                      f"Payload is {len(json.dumps(payload))} bytes — possible data over-reach"))

    return flags

# ══════════════════════════════════════════════════════════════════════════════
# TRUST SCORER
# ══════════════════════════════════════════════════════════════════════════════
def score_flags(flags):
    """
    Tiered scoring. Sensitive claim hits capped so 20 claims don't crater the score
    on their own without other issues.
    """
    score = 100
    sensitive_penalty = 0

    for tag, _ in flags:
        if tag == "sensitive_claim":
            sensitive_penalty += abs(FLAG_WEIGHTS["sensitive_claim"])
        elif tag in FLAG_WEIGHTS:
            score += FLAG_WEIGHTS[tag]  # weights are negative

    # Cap sensitive claim penalty
    score -= min(sensitive_penalty, 20)
    return max(0, min(100, score))

def verdict(score):
    if score < 40:  return "BLOCK"
    if score < 65:  return "REVIEW"
    return "PASS"

# ══════════════════════════════════════════════════════════════════════════════
# MAIN DECODER
# ══════════════════════════════════════════════════════════════════════════════
def decode_jwt(token):
    parts = token.split('.')
    if len(parts) != 3:
        return {"error": "Not a 3-part JWT"}

    try:
        header  = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except Exception as e:
        return {"error": f"Decode failed: {e}"}

    now = datetime.now(tz=timezone.utc)

    # ── Time analysis ─────────────────────────────────────────────────────────
    exp_info = {}
    if "exp" in payload:
        exp_dt  = datetime.fromtimestamp(payload["exp"], tz=timezone.utc)
        expired = now > exp_dt
        delta   = int((now - exp_dt).total_seconds())
        exp_info = {
            "exp_utc":     exp_dt.isoformat(),
            "expired":     expired,
            "seconds_ago": delta if expired else None,
            "seconds_left": -delta if not expired else None,
        }

    # Readable timestamps injected into payload copy
    payload_annotated = dict(payload)
    for k in ("iat", "nbf", "exp"):
        if k in payload_annotated:
            payload_annotated[f"{k}_readable"] = _ts_to_iso(payload_annotated[k])

    # ── Claim annotations ────────────────────────────────────────────────────
    claim_notes = {k: CLAIM_LABELS[k] for k in payload if k in CLAIM_LABELS}

    # ── Signature ────────────────────────────────────────────────────────────
    sig_result = verify_signature(token, header)

    # ── Flags ────────────────────────────────────────────────────────────────
    flags = build_flags(header, payload, sig_result, parts, now)

    # ── Score & verdict ──────────────────────────────────────────────────────
    trust_score = score_flags(flags)
    token_verdict = verdict(trust_score)

    return {
        "token_snippet": f"{token[:16]}…{token[-8:]}",
        "verdict":       token_verdict,
        "trust_score":   trust_score,
        "header":        header,
        "payload":       payload_annotated,
        "claim_notes":   claim_notes,
        "exp_info":      exp_info,
        "signature":     sig_result,
        "flags":         [{"code": t, "detail": d} for t, d in flags] if flags else [{"code": "clean", "detail": "No issues detected"}],
    }

# ══════════════════════════════════════════════════════════════════════════════
# RUN
# ══════════════════════════════════════════════════════════════════════════════
def main():
    raw = ""

    # 1. Try inputfile.txt
    if os.path.exists(INPUT_FILE):
        with open(INPUT_FILE, 'r') as f:
            raw = f.read()

    # 2. Clipboard fallback (Pythonista only)
    if not raw.strip():
        try:
            import clipboard
            raw = clipboard.get() or ""
            if raw.strip():
                print("[*] inputfile.txt empty — pulled from clipboard")
        except ImportError:
            pass

    if not raw.strip():
        print("[!] No input — put tokens in inputfile.txt or copy to clipboard")
        return

    tokens = extract_tokens(raw)
    if not tokens:
        print("[!] No JWT tokens found in input")
        return

    print(f"[+] Found {len(tokens)} token(s)\n")

    results     = []
    block_count = review_count = pass_count = 0

    for i, tok in enumerate(tokens, 1):
        analysis = decode_jwt(tok)
        v = analysis.get("verdict", "?")
        s = analysis.get("trust_score", "?")
        print(f"    [{i}] {v:6s}  score={s:3}  {analysis.get('token_snippet','')}")

        if v == "BLOCK":   block_count  += 1
        elif v == "REVIEW": review_count += 1
        else:               pass_count   += 1

        results.append({"index": i, "analysis": analysis})

    # ── Summary block at top of output ───────────────────────────────────────
    summary = {
        "scan_time":    datetime.now(tz=timezone.utc).isoformat(),
        "total_tokens": len(tokens),
        "verdict_summary": {
            "BLOCK":  block_count,
            "REVIEW": review_count,
            "PASS":   pass_count,
        },
        "alg_none_hits": sum(
            1 for r in results
            for f in r["analysis"].get("flags", [])
            if f.get("code") == "alg=none"
        ),
    }

    output_doc = {"summary": summary, "tokens": results}
    output     = json.dumps(output_doc, indent=2)

    with open(OUTPUT_FILE, 'w') as f:
        f.write(output)

    print(f"\n{'─'*50}")
    print(f"  BLOCK: {block_count}  REVIEW: {review_count}  PASS: {pass_count}")
    print(f"  Results → outputfile.txt")
    print(f"{'─'*50}\n")

    # Full JSON to console too
    print(output)

if __name__ == "__main__":
    main()
