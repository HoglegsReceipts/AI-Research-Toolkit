import base64
import re
import os
import math
import gzip
import zlib
import io
import binascii
import urllib.parse
import codecs
import struct

# ── Path anchoring: all output lands in the script's own folder ──────────────
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
INPUT_FILE  = os.path.join(SCRIPT_DIR, "Input.txt")
OUTPUT_FILE = os.path.join(SCRIPT_DIR, "analysis_output.txt")

# ── File signatures ───────────────────────────────────────────────────────────
SIGNATURES = {
    b'\x89PNG':    'png',
    b'\xff\xd8\xff':'jpg',
    b'GIF87a':     'gif',
    b'GIF89a':     'gif',
    b'%PDF':       'pdf',
    b'PK\x03\x04': 'zip',
    b'MZ':         'exe',
    b'\x7fELF':    'elf',
    b'\xfe\xed\xfa':'macho',
    b'\x1f\x8b':   'gz',
    b'x\x9c':      'zlib',
    b'x\x01':      'zlib',
    b'x\xda':      'zlib',
}

# ─────────────────────────────────────────────────────────────────────────────
# UTILITY
# ─────────────────────────────────────────────────────────────────────────────

def fix_padding(s):
    if isinstance(s, bytes):
        s = s.decode('utf-8', errors='ignore')
    return s + "=" * (-len(s) % 4)

def entropy(data):
    if not data or len(data) < 2:
        return 0.0
    occur = {}
    for b in data:
        occur[b] = occur.get(b, 0) + 1
    ent = 0.0
    n = len(data)
    for x in occur.values():
        p = x / n
        ent -= p * math.log2(p)
    return ent

def detect_file(data):
    for sig, ext in SIGNATURES.items():
        if data.startswith(sig):
            return ext
    return None

def is_text(data, threshold=0.75):
    try:
        text = data.decode('utf-8', errors='strict')
    except Exception:
        return False
    if not text:
        return False
    printable = sum(1 for c in text if c.isprintable() or c.isspace())
    return (printable / len(text)) > threshold

def printability_score(data):
    """Return 0.0-1.0 fraction of printable ASCII bytes."""
    if not data:
        return 0.0
    printable = sum(1 for b in data if 0x20 <= b <= 0x7e or b in (0x09, 0x0a, 0x0d))
    return printable / len(data)

# ─────────────────────────────────────────────────────────────────────────────
# BASE64 / BASE32 DETECTION
# ─────────────────────────────────────────────────────────────────────────────

_B64_VALID = set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-=')
_B32_VALID = set('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=')

def is_likely_base64(s):
    if len(s) < 8:
        return False
    valid_count = sum(1 for c in s if c in _B64_VALID)
    if (valid_count / len(s)) < 0.95:
        return False
    # Reject very low-entropy strings (e.g. repeated chars, plain words)
    ent = entropy(s.encode())
    return ent > 3.0

def is_likely_base32(s):
    if len(s) < 8:
        return False
    s_upper = s.upper()
    valid_count = sum(1 for c in s_upper if c in _B32_VALID)
    if (valid_count / len(s_upper)) < 0.97:
        return False
    # base32 length must be multiple of 8 after padding
    padded = s_upper + '=' * (-len(s_upper) % 8)
    try:
        result = base64.b32decode(padded)
        return len(result) > 0
    except Exception:
        return False

# ─────────────────────────────────────────────────────────────────────────────
# SLIDING WINDOW  (dedup-first approach)
# ─────────────────────────────────────────────────────────────────────────────

def sliding_window_scan(text, min_len=20, max_len=400):
    """
    Improved sliding window with two dedup passes:
    1. Canonical-substring dedup  – discard s if a longer valid match contains it
    2. Decoded-payload dedup      – discard s if its decoded bytes duplicate another result
    """
    raw_candidates = set()
    n = len(text)

    for start in range(0, n, 4):
        for length in range(min_len, min(max_len, n - start + 1), 4):
            chunk = text[start:start + length]
            if not is_likely_base64(chunk):
                continue
            try:
                decoded = base64.b64decode(fix_padding(chunk))
                if decoded:
                    raw_candidates.add(chunk)
            except Exception:
                pass

    # Pass 1: remove substrings that are fully contained in a longer candidate
    sorted_cands = sorted(raw_candidates, key=len, reverse=True)
    deduped = []
    for cand in sorted_cands:
        if not any(cand in longer for longer in deduped):
            deduped.append(cand)

    # Pass 2: remove candidates whose decoded payload is already seen
    seen_payloads = set()
    final = []
    for cand in deduped:
        try:
            payload = base64.b64decode(fix_padding(cand))
            if payload not in seen_payloads:
                seen_payloads.add(payload)
                final.append(cand)
        except Exception:
            final.append(cand)

    return final

# ─────────────────────────────────────────────────────────────────────────────
# DECODERS
# ─────────────────────────────────────────────────────────────────────────────

def try_gzip_decompress(data):
    try:
        return gzip.decompress(data)
    except Exception:
        return None

def try_zlib_decompress(data):
    """Try zlib / raw-deflate decompression."""
    # Standard zlib (with header)
    try:
        return zlib.decompress(data)
    except Exception:
        pass
    # Raw deflate (no header)
    try:
        return zlib.decompress(data, -15)
    except Exception:
        pass
    # Zlib with gzip wbits
    try:
        return zlib.decompress(data, 47)
    except Exception:
        pass
    return None

def try_hex_decode(data):
    try:
        s = data.decode('utf-8').strip()
        if re.fullmatch(r'[0-9a-fA-F]+', s) and len(s) % 2 == 0:
            return binascii.unhexlify(s)
    except Exception:
        pass
    return None

def try_url_decode(data):
    try:
        s = data.decode('utf-8')
        if '%' in s:
            decoded = urllib.parse.unquote(s)
            if decoded != s:
                return decoded.encode()
    except Exception:
        pass
    return None

def try_rot13(data):
    """Only accept rot13 if the result is meaningfully more printable."""
    try:
        s = data.decode('utf-8')
        decoded = codecs.decode(s, 'rot_13')
        if decoded == s:
            return None
        # Require a real improvement in printability (≥10 pp) to avoid false positives
        before = printability_score(data)
        after  = printability_score(decoded.encode())
        if after - before >= 0.10:
            return decoded.encode()
    except Exception:
        pass
    return None

def try_base32_decode(data):
    try:
        s = data.decode('utf-8').strip().upper()
        padded = s + '=' * (-len(s) % 8)
        result = base64.b32decode(padded)
        if result and result != data:
            return result
    except Exception:
        pass
    return None

def try_xor_bruteforce(data, min_printability=0.70):
    """
    Single-byte XOR brute-force with printability scoring.
    Returns (key, plaintext) of the best candidate, or None.
    """
    if len(data) < 8:
        return None
    best_score = 0.0
    best_key   = None
    best_plain = None
    for key in range(256):
        candidate = bytes(b ^ key for b in data)
        score = printability_score(candidate)
        if score > best_score:
            best_score = key
            best_key   = key
            best_plain = candidate
    if best_plain and printability_score(best_plain) >= min_printability:
        return (best_key, best_plain)
    return None

# ─────────────────────────────────────────────────────────────────────────────
# FILE CARVING
# ─────────────────────────────────────────────────────────────────────────────

def carve_files(data, block_id):
    carved = []
    for sig, ext in SIGNATURES.items():
        idx = data.find(sig)
        if idx != -1:
            filename = os.path.join(SCRIPT_DIR, f"carved_{block_id}.{ext}")
            with open(filename, "wb") as f:
                f.write(data[idx:])
            carved.append(filename)
    return carved

# ─────────────────────────────────────────────────────────────────────────────
# ENTROPY HEATMAP  → PNG saved to script folder
# ─────────────────────────────────────────────────────────────────────────────

def _write_png(path, pixels, width, height):
    """
    Pure-stdlib minimal PNG writer (no Pillow / numpy required).
    pixels: flat list of (R,G,B) tuples, row-major.
    """
    def make_chunk(tag, data):
        c = struct.pack('>I', len(data)) + tag + data
        crc = zlib.crc32(tag + data) & 0xffffffff
        return c + struct.pack('>I', crc)

    raw_rows = b''
    for y in range(height):
        row = b'\x00'  # filter byte
        for x in range(width):
            r, g, b = pixels[y * width + x]
            row += struct.pack('BBB', r, g, b)
        raw_rows += row

    ihdr = struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0)
    idat_data = zlib.compress(raw_rows, 9)

    png  = b'\x89PNG\r\n\x1a\n'
    png += make_chunk(b'IHDR', ihdr)
    png += make_chunk(b'IDAT', idat_data)
    png += make_chunk(b'IEND', b'')
    with open(path, 'wb') as f:
        f.write(png)

def _entropy_color(ent):
    """Map entropy 0–8 to a colour: blue (low) → green → red (high)."""
    t = max(0.0, min(1.0, ent / 8.0))
    if t < 0.5:
        # blue → green
        r = 0
        g = int(255 * (t / 0.5))
        b = int(255 * (1 - t / 0.5))
    else:
        # green → red
        r = int(255 * ((t - 0.5) / 0.5))
        g = int(255 * (1 - (t - 0.5) / 0.5))
        b = 0
    return (r, g, b)

def generate_entropy_heatmap(data, block_id, window=32, step=8):
    """
    Slide a window over `data`, compute entropy, and write a PNG heatmap
    to the script folder.  Each pixel = one window position.
    """
    if len(data) < window:
        return None

    entropies = []
    for i in range(0, len(data) - window + 1, step):
        chunk = data[i:i + window]
        entropies.append(entropy(chunk))

    n      = len(entropies)
    width  = min(n, 256)
    height = max(1, math.ceil(n / width))
    # Pad to fill rectangle
    entropies += [0.0] * (width * height - n)

    pixels = [_entropy_color(e) for e in entropies]
    scale  = 4  # upscale each cell for visibility
    sw, sh = width * scale, height * scale
    scaled = []
    for y in range(sh):
        for x in range(sw):
            scaled.append(pixels[(y // scale) * width + (x // scale)])

    out_path = os.path.join(SCRIPT_DIR, f"entropy_heatmap_{block_id}.png")
    _write_png(out_path, scaled, sw, sh)
    return out_path

# ─────────────────────────────────────────────────────────────────────────────
# RECURSIVE DECODE  (multi-layer with smarter false-positive filtering)
# ─────────────────────────────────────────────────────────────────────────────

def recursive_decode(s, max_depth=30):
    layers  = []
    current = s.encode() if isinstance(s, str) else s
    depth   = 0
    seen    = set()   # detect decode loops

    while depth < max_depth:
        sig = current[:64]
        if sig in seen:
            break
        seen.add(sig)

        current_str = current.decode('utf-8', errors='ignore')

        # ── Terminal: plain text that isn't an encoding ───────────────────
        if is_text(current) and not is_likely_base64(current_str) \
                and not is_likely_base32(current_str):
            layers.append({
                'depth': depth, 'data': current,
                'entropy': entropy(current), 'type': 'text',
                'content': current_str
            })
            break

        # ── Base64 ───────────────────────────────────────────────────────
        if is_likely_base64(current_str):
            try:
                decoded = base64.b64decode(fix_padding(current_str))
                if decoded and decoded != current:
                    layers.append({
                        'depth': depth, 'data': current,
                        'entropy': entropy(current), 'type': 'base64',
                        'content': None
                    })
                    current = decoded
                    depth  += 1
                    continue
            except Exception:
                pass

        # ── Base32 ───────────────────────────────────────────────────────
        if is_likely_base32(current_str):
            result = try_base32_decode(current)
            if result:
                layers.append({
                    'depth': depth, 'data': current,
                    'entropy': entropy(current), 'type': 'base32',
                    'content': None
                })
                current = result
                depth  += 1
                continue

        # ── Hex ──────────────────────────────────────────────────────────
        hex_try = try_hex_decode(current)
        if hex_try and hex_try != current:
            layers.append({'depth': depth, 'data': current,
                           'entropy': entropy(current), 'type': 'hex', 'content': None})
            current = hex_try
            depth  += 1
            continue

        # ── URL encoding ─────────────────────────────────────────────────
        url_try = try_url_decode(current)
        if url_try and url_try != current:
            layers.append({'depth': depth, 'data': current,
                           'entropy': entropy(current), 'type': 'url', 'content': None})
            current = url_try
            depth  += 1
            continue

        # ── ROT13 (printability-gated) ───────────────────────────────────
        rot_try = try_rot13(current)
        if rot_try and rot_try != current:
            layers.append({'depth': depth, 'data': current,
                           'entropy': entropy(current), 'type': 'rot13', 'content': None})
            current = rot_try
            depth  += 1
            continue

        # ── Compression (entropy-gated) ───────────────────────────────────
        ent_val = entropy(current)
        if ent_val > 6.5:
            gz = try_gzip_decompress(current)
            if gz and gz != current:
                layers.append({'depth': depth, 'data': current,
                               'entropy': ent_val, 'type': 'gzip', 'content': None})
                current = gz
                depth  += 1
                continue

            zl = try_zlib_decompress(current)
            if zl and zl != current:
                layers.append({'depth': depth, 'data': current,
                               'entropy': ent_val, 'type': 'zlib/deflate', 'content': None})
                current = zl
                depth  += 1
                continue

        # ── XOR brute-force (last resort, only if high entropy) ──────────
        if ent_val > 6.0:
            xor_result = try_xor_bruteforce(current)
            if xor_result:
                key, plaintext = xor_result
                layers.append({
                    'depth': depth, 'data': current,
                    'entropy': ent_val, 'type': f'xor(key=0x{key:02x})',
                    'content': None
                })
                current = plaintext
                depth  += 1
                continue

        # ── Terminal: binary / file ───────────────────────────────────────
        file_type = detect_file(current)
        layers.append({
            'depth': depth, 'data': current,
            'entropy': ent_val, 'type': file_type or 'binary',
            'content': None
        })
        break

    return layers

# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────

def main():
    if not os.path.exists(INPUT_FILE):
        print(f"Input.txt missing (expected at {INPUT_FILE})")
        return

    with open(INPUT_FILE, "r", encoding="utf-8", errors="ignore") as f:
        text = f.read().strip()

    results = []
    results.append("=" * 70)
    results.append("BLOB ANALYSIS DECODER  v2")
    results.append("=" * 70)

    # Collect candidates: regex sweep + sliding window
    b64_pattern = re.compile(r'[A-Za-z0-9+/_\-=]{20,}')
    regex_matches = set(b64_pattern.findall(text))
    window_matches = set(sliding_window_scan(text))
    all_candidates = regex_matches | window_matches

    # Filter false positives before processing:
    # – reject if entropy too low (plain English words, repeated chars)
    # – reject if printability already near 100% AND entropy < 3.5 (plain text, not encoded)
    filtered = []
    for m in all_candidates:
        ent_val = entropy(m.encode())
        if ent_val < 3.0:
            continue
        ps = printability_score(m.encode())
        if ps > 0.98 and ent_val < 3.5:
            continue
        filtered.append(m)

    # Sort biggest first (most likely to be meaningful payloads)
    matches = sorted(filtered, key=len, reverse=True)

    if not matches:
        results.append("No candidate sequences survived false-positive filtering.")
    else:
        results.append(f"Found {len(matches)} candidate sequences after dedup + filtering\n")

        for block_num, match in enumerate(matches, 1):
            results.append("=" * 70)
            results.append(f"BLOCK {block_num}")
            results.append("=" * 70)
            results.append(f"Length : {len(match)}")
            results.append(f"Entropy: {entropy(match.encode()):.3f}")
            results.append(f"Preview: {match[:60]}")

            layers = recursive_decode(match)

            if not layers:
                results.append("No decoding layers produced.\n")
                continue

            results.append(f"\nDecode chain: {len(layers)} layer(s)\n")

            for layer in layers:
                results.append(f"  Layer {layer['depth']}  |  {layer['type']}  |  "
                                f"entropy={layer['entropy']:.3f}  |  size={len(layer['data'])}")
                if layer.get('content'):
                    results.append("  Decoded text:")
                    results.append("  " + layer['content'][:500])
                results.append("")

            final = layers[-1]
            results.append("FINAL OUTPUT:")
            if final['type'] == 'text' and final.get('content'):
                results.append(final['content'])
            elif final['type'] in SIGNATURES.values():
                results.append(f"Binary file detected: {final['type']}")
            else:
                results.append(f"Type: {final['type']}  |  "
                                f"Printability: {printability_score(final['data']):.2f}")

            # File carving
            carved = carve_files(final['data'], block_num)
            if carved:
                results.append(f"Carved files: {', '.join(carved)}")

            # Entropy heatmap PNG
            if len(final['data']) >= 32:
                heatmap_path = generate_entropy_heatmap(final['data'], block_num)
                if heatmap_path:
                    results.append(f"Entropy heatmap: {heatmap_path}")

            results.append("")

    results.append("=" * 70)
    output_text = "\n".join(results)

    with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
        f.write(output_text)

    print(output_text)
    print(f"\nResults saved to {OUTPUT_FILE}")

if __name__ == "__main__":
    main()
