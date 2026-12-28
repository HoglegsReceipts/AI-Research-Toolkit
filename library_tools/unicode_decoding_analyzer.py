

import os
import sys
import json
import hashlib
import datetime
import re
import math
import zipfile
from pathlib import Path
from io import BytesIO
from collections import Counter, defaultdict
import unicodedata

# ========== CONFIGURATION ==========
OUTPUT_FILE = "output.txt"
REPORT_JSON = "forensic_report.json"
EXTRACTED_PAYLOAD = "extracted_payload.txt"

# ========== HIDDEN CHARACTER CATEGORIES ==========
ZERO_WIDTH_CHARS = {
    '\u200B': 'ZWSP (Zero Width Space)',
    '\u200C': 'ZWNJ (Zero Width Non-Joiner)',
    '\u200D': 'ZWJ (Zero Width Joiner)',
    '\uFEFF': 'BOM (Byte Order Mark)',
    '\u200E': 'LRM (Left-to-Right Mark)',
    '\u200F': 'RLM (Right-to-Left Mark)',
    '\u2060': 'WJ (Word Joiner)',
    '\u2061': 'FUNCTION APPLICATION',
    '\u2062': 'INVISIBLE TIMES',
    '\u2063': 'INVISIBLE SEPARATOR',
    '\u2064': 'INVISIBLE PLUS',
    '\u202A': 'LRE (Left-to-Right Embedding)',
    '\u202B': 'RLE (Right-to-Left Embedding)',
    '\u202C': 'POP (Pop Directional Formatting)',
    '\u202D': 'LRO (Left-to-Right Override)',
    '\u202E': 'RLO (Right-to-Left Override)',
}

CONTROL_CHARS = {chr(i): f'Control-{i:02X}' for i in range(32)}
CONTROL_CHARS.update({chr(127): 'DEL'})

SUSPICIOUS_UNICODE = {
    '\uFFFD': 'REPLACEMENT CHARACTER',
    '\uFFFE': 'NON-CHARACTER',
    '\uFFFF': 'NON-CHARACTER',
}

OFFICE_EXTENSIONS = {'.docx', '.xlsx', '.pptx', '.docm', '.xlsm', '.pptm', '.pages'}

# ========== CORE ANALYSIS ==========

def analyze_file(file_path):
    """Main analysis entry point"""
    p = Path(file_path)
    
    if not p.exists():
        return {"error": "File not found"}
    
    # Read file (binary first, then decode attempts)
    with open(p, 'rb') as f:
        raw_bytes = f.read()
    
    results = {
        "filename": p.name,
        "size_bytes": len(raw_bytes),
        "size_human": f"{len(raw_bytes):,}",
        "analysis_timestamp": datetime.datetime.now().isoformat(),
        "hashes": {
            "md5": hashlib.md5(raw_bytes).hexdigest(),
            "sha1": hashlib.sha1(raw_bytes).hexdigest(),
            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        },
        "file_stats": get_file_stats(p),
        "encoding_analysis": analyze_encodings(raw_bytes),
        "unicode_analysis": {},
        "hidden_characters": {},
        "strings_extracted": [],
        "suspicious_patterns": [],
        "embedded_files": [],
        "hex_preview": raw_bytes[:1024].hex(' ', 1),
        "entropy": calculate_entropy(raw_bytes),
        "byte_frequency": dict(Counter(raw_bytes).most_common(20)),
        "binary_analysis": {},
        "office_analysis": None,
        "appended_data": None,
        "exif_data": None,
    }
    
    # --- Try to decode text and run Unicode analyses ---
    decoded_text = None
    try:
        text = raw_bytes.decode('utf-8')
        results["encoding_analysis"]["utf8_valid"] = True
        decoded_text = text
    except UnicodeDecodeError:
        results["encoding_analysis"]["utf8_valid"] = False
        for enc in ['latin-1', 'utf-16', 'utf-32', 'cp1252']:
            try:
                text = raw_bytes.decode(enc)
                results["encoding_analysis"]["successful_encoding"] = enc
                decoded_text = text
                break
            except:
                continue
    
    if decoded_text is not None:
        process_decoded_text(decoded_text, results)
    
    # --- Binary / filetype specific analysis ---
    results["binary_analysis"] = analyze_binary(raw_bytes)
    
    # EXIF (if image)
    exif = extract_exif(raw_bytes)
    if exif:
        results["exif_data"] = exif
    
    # Appended data
    appended = check_appended_data(raw_bytes)
    if appended:
        results["appended_data"] = appended[:500]  # limit preview
    
    # Office documents / Pages packages (ZIPbased)
    if p.suffix.lower() in OFFICE_EXTENSIONS or raw_bytes.startswith(b'PK'):
        office_text = extract_office_files(raw_bytes, p.suffix.lower())
        if office_text:
            results["office_analysis"] = office_text
            process_decoded_text(office_text, results, merge=True)
    
    return results

def process_decoded_text(text, results, merge=False):
    """Run all textbased analyses on decoded text."""
    ua = analyze_unicode_text(text)
    hc = find_hidden_characters(text)
    strings = extract_readable_strings(text)
    patterns = find_suspicious_patterns(text)
    embedded = find_embedded_files(text)
    payload = extract_payload_from_hidden(text)
    
    if merge:
        for key, val in ua.items():
            if key in results["unicode_analysis"] and isinstance(val, dict):
                results["unicode_analysis"][key].update(val)
            else:
                results["unicode_analysis"][key] = val
        for display, info in hc.items():
            if display in results["hidden_characters"]:
                results["hidden_characters"][display]["count"] += info["count"]
                results["hidden_characters"][display]["positions"].extend(info["positions"])
            else:
                results["hidden_characters"][display] = info
        results["strings_extracted"].extend(strings)
        results["suspicious_patterns"].extend(patterns)
        results["embedded_files"].extend(embedded)
        if payload and "extracted_payload" not in results:
            results["extracted_payload"] = payload
    else:
        results["unicode_analysis"] = ua
        results["hidden_characters"] = hc
        results["strings_extracted"] = strings
        results["suspicious_patterns"] = patterns
        results["embedded_files"] = embedded
        if payload:
            results["extracted_payload"] = payload

def get_file_stats(p):
    """Get file system stats"""
    try:
        stat_info = p.stat()
        return {
            "created": datetime.datetime.fromtimestamp(stat_info.st_birthtime).isoformat() if hasattr(stat_info, 'st_birthtime') else "N/A",
            "modified": datetime.datetime.fromtimestamp(stat_info.st_mtime).isoformat(),
            "accessed": datetime.datetime.fromtimestamp(stat_info.st_atime).isoformat(),
            "permissions": oct(stat_info.st_mode)[-3:],
        }
    except:
        return {"error": "Could not read file stats"}

def analyze_encodings(raw_bytes):
    """Analyze possible encodings and detect BOM"""
    results = {
        "has_bom": raw_bytes.startswith(b'\xef\xbb\xbf'),
        "detected_encodings": [],
        "null_bytes": raw_bytes.count(b'\x00'),
        "high_bytes": sum(1 for b in raw_bytes if b > 127),
    }
    return results

def analyze_unicode_text(text):
    """Deep Unicode analysis"""
    results = {
        "total_chars": len(text),
        "total_graphemes": len(list(text)),
        "categories": Counter(),
        "scripts": Counter(),
        "normalized_forms": {},
        "unique_chars": len(set(text)),
    }
    
    for char in text[:50000]:
        try:
            cat = unicodedata.category(char)
            results["categories"][cat] += 1
            if cat.startswith('L'):
                name = unicodedata.name(char, '')
                if 'CJK' in name:
                    results["scripts"]["CJK"] += 1
                elif 'CYRILLIC' in name:
                    results["scripts"]["Cyrillic"] += 1
                elif 'ARABIC' in name:
                    results["scripts"]["Arabic"] += 1
        except:
            pass
    
    for form in ['NFC', 'NFD', 'NFKC', 'NFKD']:
        try:
            normalized = unicodedata.normalize(form, text[:10000])
            results["normalized_forms"][form] = len(normalized)
        except:
            pass
    
    return results

def find_hidden_characters(text):
    """Find and categorize hidden/invisible characters."""
    hidden = {}
    for i, char in enumerate(text):
        code = ord(char)
        if char in ZERO_WIDTH_CHARS:
            display = ZERO_WIDTH_CHARS[char]
        elif code < 32 or code == 127:
            name = CONTROL_CHARS.get(char, f'Control-{code:02X}')
            display = f'{name} (U+{code:04X})'
        elif char in SUSPICIOUS_UNICODE:
            display = f'{SUSPICIOUS_UNICODE[char]} (U+{code:04X})'
        elif not char.isprintable() and not char.isspace():
            display = f'Non-printable U+{code:04X}'
        else:
            continue
        
        if display not in hidden:
            hidden[display] = {'count': 0, 'positions': []}
        hidden[display]['count'] += 1
        hidden[display]['positions'].append(i)
    
    for display in hidden:
        if len(hidden[display]['positions']) > 20:
            hidden[display]['positions'] = hidden[display]['positions'][:20] + ['...']
    
    return hidden

def extract_office_files(raw_bytes, suffix):
    """Extract XML and document data structures from compressed Office/Pages files."""
    try:
        extracted_text = []
        with zipfile.ZipFile(BytesIO(raw_bytes)) as zf:
            for name in zf.namelist():
                # Capture standard Microsoft OpenXML structure
                if name.endswith('.xml') or name.endswith('.rels') or 'sharedStrings' in name:
                    try:
                        content = zf.read(name).decode('utf-8', errors='ignore')
                        extracted_text.append(f"--- {name} ---\n{content}\n")
                    except:
                        pass
                # Capture Apple Pages architecture (Index/Document structure or native storage)
                elif suffix == '.pages' or 'index' in name.lower() or name.endswith('.plist'):
                    try:
                        content = zf.read(name).decode('utf-8', errors='ignore')
                        # Sanitize core binary plist formatting noise out of raw string captures
                        clean_content = "".join(c for c in content if c.isprintable() or c in '\n\r\t')
                        extracted_text.append(f"--- Apple Pages Structural Stream: {name} ---\n{clean_content}\n")
                    except:
                        pass
        return "\n".join(extracted_text) if extracted_text else None
    except:
        return None

def extract_exif(raw_bytes):
    """Extract EXIF metadata from images"""
    exif_start = raw_bytes.find(b'\xFF\xE1')
    if exif_start != -1:
        exif_data = raw_bytes[exif_start:exif_start+2000]
        try:
            return exif_data.decode('utf-8', errors='ignore')
        except:
            return exif_data.hex()
    return None

def check_appended_data(raw_bytes):
    """Check for data appended after common EOF markers"""
    markers = [b'\x00\x00\x00\x00', b'\xFF\xFF\xFF\xFF', b'EOF']
    for marker in markers:
        pos = raw_bytes.rfind(marker)
        if pos != -1:
            appended = raw_bytes[pos+len(marker):]
            if len(appended) > 10:
                try:
                    return appended.decode('utf-8', errors='ignore')
                except:
                    return appended.hex()
    return None

def extract_payload_from_hidden(text):
    """Extract bits from zero-width characters to reconstruct payload"""
    payload_bits = []
    current_byte = []
    
    for char in text:
        if char == '\u200B':
            current_byte.append('0')
        elif char == '\u200C':
            current_byte.append('1')
        elif char == '\u200D':
            if len(current_byte) == 8:
                payload_bits.append(''.join(current_byte))
                current_byte = []
        elif char in '\u200E\u200F\u202A\u202B\u202C\u202D\u202E':
            if len(current_byte) >= 4:
                payload_bits.append(''.join(current_byte))
                current_byte = []
    
    if current_byte:
        payload_bits.append(''.join(current_byte))
    
    payload_bytes = []
    for bits in payload_bits:
        if len(bits) >= 8:
            try:
                byte_val = int(bits[:8], 2)
                payload_bytes.append(byte_val)
            except:
                pass
    
    if payload_bytes:
        try:
            return bytes(payload_bytes).decode('utf-8', errors='replace')
        except:
            return f"Binary payload (hex): {bytes(payload_bytes).hex()[:200]}..."
    return None

def extract_readable_strings(text, min_length=4):
    """Extract human-readable strings"""
    strings = []
    pattern = r'[A-Za-z0-9\s\.,!?;:(){}\[\]\-_=+*/\\|<>@#$%^&*~"\'`]{' + str(min_length) + r',}'
    matches = re.findall(pattern, text)
    
    for match in matches:
        if len(match.strip()) >= min_length:
            strings.append({
                'string': match[:100] + ('...' if len(match) > 100 else ''),
                'length': len(match),
                'characteristics': analyze_string_characteristics(match)
            })
    return strings[:50]

def analyze_string_characteristics(s):
    result = {}
    code_indicators = ['function', 'var', 'let', 'const', 'class', 'def', 'import', 'require', 'eval']
    if any(ind in s.lower() for ind in code_indicators):
        result['likely_code'] = True
    if re.search(r'https?://[^\s]+', s):
        result['contains_url'] = True
    if re.search(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', s):
        result['contains_email'] = True
    if re.match(r'^[A-Za-z0-9+/=]+$', s) and len(s) % 4 == 0:
        result['looks_like_base64'] = True
    if re.match(r'^[0-9A-Fa-f]+$', s) and len(s) > 8:
        result['looks_like_hex'] = True
    return result

def find_suspicious_patterns(text):
    patterns = []
    for pattern in [r'eval\s*\(', r'base64_decode\s*\(', r'gzinflate\s*\(',
                     r'system\s*\(', r'exec\s*\(', r'passthru\s*\(']:
        matches = re.finditer(pattern, text, re.IGNORECASE)
        for match in matches:
            patterns.append({
                'pattern': pattern,
                'match': match.group(),
                'position': match.start(),
                'context': text[max(0, match.start()-50):match.end()+50]
            })
    return patterns[:20]

def find_embedded_files(text):
    embedded = []
    signatures = {
        'JVBER': 'PDF',
        '/9j/': 'JPEG',
        'iVBOR': 'PNG',
        'Qk': 'BMP',
        'UEs': 'ZIP',
        'H4sI': 'GZIP',
        'TVq': 'EXE',
    }
    for sig, filetype in signatures.items():
        if sig in text:
            idx = text.index(sig)
            embedded.append({
                'type': filetype,
                'signature': sig,
                'location': idx,
                'preview': text[idx:idx+100]
            })
    return embedded

def calculate_entropy(data):
    if not data:
        return 0
    frequency = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in frequency.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return round(entropy, 4)

def analyze_binary(raw_bytes):
    return {
        "null_byte_ratio": raw_bytes.count(0) / len(raw_bytes) if raw_bytes else 0,
        "printable_ratio": sum(1 for b in raw_bytes if 32 <= b <= 126) / len(raw_bytes) if raw_bytes else 0,
        "high_entropy_sections": find_high_entropy_sections(raw_bytes),
    }

def find_high_entropy_sections(data, window=256, threshold=0.8):
    sections = []
    for i in range(0, len(data) - window, window):
        chunk = data[i:i+window]
        entropy = calculate_entropy(chunk)
        if entropy > threshold:
            sections.append({
                'offset': i,
                'entropy': entropy,
                'size': len(chunk)
            })
    return sections[:10]

# ========== REPORT GENERATION ==========

def generate_report(results, output_file="output.txt"):
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write("=" * 80 + "\n")
        f.write(f"FORENSIC UNICODE DEEP-DIVE ANALYSIS\n")
        f.write(f"File: {results['filename']}\n")
        f.write(f"Analysis Time: {results['analysis_timestamp']}\n")
        f.write("=" * 80 + "\n\n")
        
        f.write("=== BASIC INFORMATION ===\n")
        f.write(f"Size: {results['size_human']} bytes\n")
        f.write(f"Entropy: {results['entropy']} (0=low, 8=high)\n\n")
        
        if 'file_stats' in results:
            f.write("=== FILE SYSTEM STATS ===\n")
            for key, value in results['file_stats'].items():
                f.write(f"{key}: {value}\n")
            f.write("\n")
        
        f.write("=== HASHES ===\n")
        for algo, hashval in results['hashes'].items():
            f.write(f"{algo.upper()}: {hashval}\n")
        f.write("\n")
        
        if results.get('hidden_characters'):
            f.write("=" * 80 + "\n")
            f.write("!!! HIDDEN/INVISIBLE CHARACTERS FOUND !!!\n")
            f.write("=" * 80 + "\n")
            for display, info in results['hidden_characters'].items():
                f.write(f"  {display}: {info['count']} occurrence(s)\n")
            f.write("\n")
        
        if results.get('extracted_payload'):
            f.write("=" * 80 + "\n")
            f.write("!!! EXTRACTED PAYLOAD FROM HIDDEN CHARACTERS !!!\n")
            f.write("=" * 80 + "\n")
            f.write(results['extracted_payload'])
            f.write("\n\n")
            with open(EXTRACTED_PAYLOAD, 'w', encoding='utf-8') as pf:
                pf.write(results['extracted_payload'])
        
        if results.get('office_analysis'):
            f.write("=== EXTRACTED STRUCTURAL/ARCHIVE TEXT ===\n")
            f.write(results['office_analysis'][:3000])
            if len(results['office_analysis']) > 3000:
                f.write("\n... (truncated for layout clarity)")
            f.write("\n\n")

    with open(REPORT_JSON, 'w', encoding='utf-8') as jf:
        jsonable = results.copy()
        if 'unicode_analysis' in jsonable:
            ua = jsonable['unicode_analysis']
            if 'categories' in ua: ua['categories'] = dict(ua['categories'])
            if 'scripts' in ua: ua['scripts'] = dict(ua['scripts'])
        json.dump(jsonable, jf, indent=2, default=str)

# ========== MAIN ROUTINE WITH PATH DISCOVERY AUTOMATION ==========

def main():
    print("=" * 80)
    print("FORENSIC UNICODE DEEP-DIVE ANALYZER (iOS RUNTIME)")
    print("=" * 80)
    
    # Track the current folder where this script is living inside iCloud/Local storage
    current_directory = Path(__file__).resolve().parent
    script_name = Path(__file__).name
    
    # Exclude system scripts and outputs from target scanning pool
    system_files = {script_name, OUTPUT_FILE, REPORT_JSON, EXTRACTED_PAYLOAD, '.DS_Store'}
    
    # Enumerate all files in local sandbox scope
    local_files = [f for f in current_directory.iterdir() if f.is_file() and f.name not in system_files]
    
    if not local_files:
        print(f"\n[!] Target file missing. Drop your document inside this directory:")
        print(f"    Path: {current_directory}\n")
        return
        
    # Auto-target selection if folder is staged correctly
    if len(local_files) == 1:
        target_path = local_files[0]
        print(f"\n[+] Automatically targeted local document: {target_path.name}")
    else:
        print("\nMultiple files detected in directory. Select targeting index:")
        for idx, file in enumerate(local_files):
            print(f"  [{idx}] {file.name} ({file.stat().st_size:,} bytes)")
        try:
            choice = int(input("\nEnter Index Number: "))
            target_path = local_files[choice]
        except:
            print("[!] Invalid index selected.")
            return

    print(f"\nProcessing execution: {target_path.name}")
    results = analyze_file(target_path)
    
    if "error" in results:
        print(f"Error encountered: {results['error']}")
        return
    
    generate_report(results, OUTPUT_FILE)
    print(f"\n[] Analysis sequence complete.")
    print(f"    Report: {OUTPUT_FILE}")
    print(f"    Data Stream: {REPORT_JSON}")

if __name__ == "__main__":
    main()
