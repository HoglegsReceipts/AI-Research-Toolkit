#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Forensic Unicode Deep-Dive Analyzer
Detects hidden characters, extracts steganographic payloads, 
analyzes encoding anomalies, and generates comprehensive reports.
"""

import os
import sys
import json
import hashlib
import datetime
import re
import string
from pathlib import Path
from collections import Counter, defaultdict
import unicodedata
import zipfile
from io import BytesIO

# ========== CONFIGURATION ==========
OUTPUT_FILE = "output.txt"
REPORT_JSON = "forensic_report.json"
EXTRACTED_PAYLOAD = "extracted_payload.txt"
HEX_DUMP_FILE = "hex_dump.txt"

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

# ========== CORE ANALYSIS ==========

def extract_exif(raw_bytes):
    """Extract EXIF metadata from images"""
    # Look for EXIF header: bytes from 0xFFE1
    exif_start = raw_bytes.find(b'\xFF\xE1')
    if exif_start != -1:
        exif_data = raw_bytes[exif_start:exif_start+1000]
        # Analyze EXIF for hidden chars

def check_appended_data(raw_bytes):
    """Check for data appended after EOF marker"""
    # Look for common EOF markers
    markers = [b'\x00\x00\x00\x00', b'\xFF\xFF\xFF\xFF', b'EOF']
    for marker in markers:
        pos = raw_bytes.rfind(marker)
        if pos != -1:
            appended = raw_bytes[pos+len(marker):]
            if len(appended) > 10:
                # Analyze appended data
                return appended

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
    }
    
    # Try UTF-8 decode (with error handling)
    try:
        text = raw_bytes.decode('utf-8')
        results["encoding_analysis"]["utf8_valid"] = True
        results["unicode_analysis"] = analyze_unicode_text(text)
        results["hidden_characters"] = find_hidden_characters(text)
        results["strings_extracted"] = extract_readable_strings(text)
        results["suspicious_patterns"] = find_suspicious_patterns(text)
        results["embedded_files"] = find_embedded_files(text)
        
        # Build payload from hidden characters
        payload = extract_payload_from_hidden(text)
        if payload:
            results["extracted_payload"] = payload
            
    except UnicodeDecodeError:
        results["encoding_analysis"]["utf8_valid"] = False
        # Try other encodings
        for enc in ['latin-1', 'utf-16', 'utf-32', 'cp1252']:
            try:
                text = raw_bytes.decode(enc)
                results["encoding_analysis"]["successful_encoding"] = enc
                results["unicode_analysis"] = analyze_unicode_text(text)
                results["hidden_characters"] = find_hidden_characters(text)
                break
            except:
                continue
    
    # Additional binary analysis
    results["binary_analysis"] = analyze_binary(raw_bytes)
    
    return results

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
    
    # Try to detect encoding
    try:
        import chardet
        detection = chardet.detect(raw_bytes[:10000])
        results["chardet_result"] = detection
    except:
        pass
    
    return results

def analyze_unicode_text(text):
    """Deep Unicode analysis"""
    results = {
        "total_chars": len(text),
        "total_graphemes": len(list(text)),  # Rough approximation
        "categories": Counter(),
        "scripts": Counter(),
        "normalized_forms": {},
        "character_frequency": {},
        "unique_chars": len(set(text)),
    }
    
    # Character categories
    for char in text[:50000]:  # Limit for performance
        try:
            cat = unicodedata.category(char)
            results["categories"][cat] += 1
            
            # Script detection (simplified)
            if cat.startswith('L'):
                name = unicodedata.name(char, '')
                if 'CJK' in name:
                    results["scripts"]["CJK"] += 1
                elif 'CYRILLIC' in name:
                    results["scripts"]["Cyrillic"] += 1
                elif 'ARABIC' in name:
                    results["scripts"]["Arabic"] += 1
                # etc.
        except:
            pass
    
    # Normalization tests
    for form in ['NFC', 'NFD', 'NFKC', 'NFKD']:
        try:
            normalized = unicodedata.normalize(form, text[:10000])
            results["normalized_forms"][form] = len(normalized)
        except:
            pass
    
    return results

def find_hidden_characters(text):
    """Find and categorize hidden/invisible characters"""
    hidden = {}
    positions = defaultdict(list)
    
    for i, char in enumerate(text):
        code = ord(char)
        
        # Zero-width characters
        if char in ZERO_WIDTH_CHARS:
            hidden[char] = hidden.get(char, 0) + 1
            positions[char].append(i)
        
        # Control characters
        elif code < 32 or code == 127:
            name = CONTROL_CHARS.get(char, f'Control-{code:02X}')
            hidden[f'{name} (U+{code:04X})'] = hidden.get(f'{name} (U+{code:04X})', 0) + 1
            positions[char].append(i)
        
        # Suspicious Unicode
        elif char in SUSPICIOUS_UNICODE:
            hidden[char] = hidden.get(char, 0) + 1
            positions[char].append(i)
        
        # Non-printable
        elif not char.isprintable() and not char.isspace():
            hidden[f'Non-printable U+{code:04X}'] = hidden.get(f'Non-printable U+{code:04X}', 0) + 1
            positions[char].append(i)
    
    # Add position info for key hidden chars
    for char in list(hidden.keys())[:10]:  # Limit to top 10
        if char in positions:
            hidden[char + " (positions)"] = positions[char][:20]  # Show first 20 positions
    
    return hidden

def extract_office_files(raw_bytes):
    """Extract text content from Office files"""
    try:
        with zipfile.ZipFile(BytesIO(raw_bytes)) as zf:
            for name in zf.namelist():
                if name.endswith('.xml'):
                    content = zf.read(name).decode('utf-8', errors='ignore')
                    # Now run hidden character analysis on content
    except:
        pass

def extract_payload_from_hidden(text):
    """Extract bits from zero-width characters to reconstruct payload"""
    # This implements a common steganographic technique:
    # ZWSP = 0, ZWNJ = 1, and their order encodes bits
    
    payload_bits = []
    current_byte = []
    
    for char in text:
        if char == '\u200B':  # ZWSP = 0
            current_byte.append('0')
        elif char == '\u200C':  # ZWNJ = 1
            current_byte.append('1')
        elif char == '\u200D':  # ZWJ could be separator
            if len(current_byte) == 8:
                payload_bits.append(''.join(current_byte))
                current_byte = []
        elif char in '\u200E\u200F\u202A\u202B\u202C\u202D\u202E':
            # Directional markers could be used as delimiters
            if len(current_byte) >= 4:
                # Store partial byte and reset
                payload_bits.append(''.join(current_byte))
                current_byte = []
    
    # Add any remaining bits
    if current_byte:
        payload_bits.append(''.join(current_byte))
    
    # Convert bits to bytes
    payload_bytes = []
    for bits in payload_bits:
        if len(bits) >= 8:
            try:
                byte_val = int(bits[:8], 2)
                payload_bytes.append(byte_val)
            except:
                pass
    
    # Try to decode as UTF-8
    try:
        return bytes(payload_bytes).decode('utf-8', errors='ignore')
    except:
        return f"Binary payload: {bytes(payload_bytes).hex()[:200]}..."

def extract_readable_strings(text, min_length=4):
    """Extract human-readable strings"""
    strings = []
    
    # ASCII printable
    pattern = r'[A-Za-z0-9\s\.,!?;:(){}\[\]\-_=+*/\\|<>@#$%^&*~"\'`]{' + str(min_length) + r',}'
    matches = re.findall(pattern, text)
    
    # Filter and clean
    for match in matches:
        if len(match.strip()) >= min_length:
            strings.append({
                'string': match[:100] + ('...' if len(match) > 100 else ''),
                'length': len(match),
                'characters': analyze_string_characteristics(match)
            })
    
    return strings[:50]  # Limit to top 50

def analyze_string_characteristics(s):
    """Analyze a string for interesting characteristics"""
    result = {}
    
    # Check if it looks like code
    code_indicators = ['function', 'var', 'let', 'const', 'class', 'def', 'import', 'require', 'eval']
    if any(ind in s.lower() for ind in code_indicators):
        result['likely_code'] = True
    
    # Check for URLs
    if re.search(r'https?://[^\s]+', s):
        result['contains_url'] = True
    
    # Check for email
    if re.search(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', s):
        result['contains_email'] = True
    
    # Check for base64
    if re.match(r'^[A-Za-z0-9+/=]+$', s) and len(s) % 4 == 0:
        result['looks_like_base64'] = True
    
    # Check for hex
    if re.match(r'^[0-9A-Fa-f]+$', s) and len(s) > 8:
        result['looks_like_hex'] = True
    
    return result

def find_suspicious_patterns(text):
    """Find suspicious patterns that might indicate malicious content"""
    patterns = []
    
    # PHP/JS eval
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
    
    # Suspicious function names
    suspicious_funcs = ['encode', 'decode', 'encrypt', 'decrypt', 'obfuscate', 'shell', 'cmd', 'system']
    for func in suspicious_funcs:
        pattern = r'\b' + func + r'\s*\([^)]*\)'
        matches = re.finditer(pattern, text, re.IGNORECASE)
        for match in matches:
            patterns.append({
                'pattern': func,
                'match': match.group(),
                'position': match.start(),
                'context': text[max(0, match.start()-50):match.end()+50]
            })
    
    return patterns[:20]

def find_embedded_files(text):
    """Detect embedded/base64 encoded files"""
    embedded = []
    
    # Common file signatures in base64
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
            embedded.append({
                'type': filetype,
                'signature': sig,
                'location': text.index(sig),
                'preview': text[text.index(sig):text.index(sig)+100]
            })
    
    # Look for MIME boundaries
    mime_match = re.search(r'--[A-Za-z0-9]+', text)
    if mime_match:
        embedded.append({
            'type': 'MIME part',
            'boundary': mime_match.group(),
            'location': mime_match.start()
        })
    
    return embedded

def calculate_entropy(data):
    """Calculate Shannon entropy of data"""
    if not data:
        return 0
    
    frequency = Counter(data)
    length = len(data)
    
    entropy = 0
    for count in frequency.values():
        probability = count / length
        entropy -= probability * (probability.bit_length() - 1)  # log2 approximation
    
    return round(entropy, 4)

def analyze_binary(raw_bytes):
    """Basic binary analysis"""
    return {
        "null_byte_ratio": raw_bytes.count(0) / len(raw_bytes) if raw_bytes else 0,
        "printable_ratio": sum(1 for b in raw_bytes if 32 <= b <= 126) / len(raw_bytes) if raw_bytes else 0,
        "high_entropy_sections": find_high_entropy_sections(raw_bytes),
    }

def find_high_entropy_sections(data, window=256, threshold=0.8):
    """Find sections with unusually high entropy (potential encryption/compression)"""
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
    
    return sections[:10]  # Limit to first 10

# ========== OUTPUT GENERATION ==========

def generate_report(results, output_file="output.txt"):
    """Generate human-readable report"""
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write("=" * 80 + "\n")
        f.write(f"FORENSIC UNICODE DEEP-DIVE ANALYSIS\n")
        f.write(f"File: {results['filename']}\n")
        f.write(f"Analysis Time: {results['analysis_timestamp']}\n")
        f.write("=" * 80 + "\n\n")
        
        # Basic info
        f.write("=== BASIC INFORMATION ===\n")
        f.write(f"Size: {results['size_human']} bytes\n")
        f.write(f"Entropy: {results['entropy']} (0=low, 8=high)\n\n")
        
        # File stats
        if 'file_stats' in results:
            f.write("=== FILE SYSTEM STATS ===\n")
            for key, value in results['file_stats'].items():
                f.write(f"{key}: {value}\n")
            f.write("\n")
        
        # Hashes
        f.write("=== HASHES ===\n")
        for algo, hashval in results['hashes'].items():
            f.write(f"{algo.upper()}: {hashval}\n")
        f.write("\n")
        
        # Encoding analysis
        f.write("=== ENCODING ANALYSIS ===\n")
        enc = results.get('encoding_analysis', {})
        f.write(f"UTF-8 Valid: {enc.get('utf8_valid', False)}\n")
        f.write(f"Has BOM: {enc.get('has_bom', False)}\n")
        f.write(f"Null bytes: {enc.get('null_bytes', 0)}\n")
        f.write(f"High bytes (>127): {enc.get('high_bytes', 0)}\n")
        if enc.get('successful_encoding'):
            f.write(f"Successful decoding: {enc['successful_encoding']}\n")
        f.write("\n")
        
        # Unicode analysis
        if results.get('unicode_analysis'):
            ua = results['unicode_analysis']
            f.write("=== UNICODE STATISTICS ===\n")
            f.write(f"Total characters: {ua['total_chars']}\n")
            f.write(f"Unique characters: {ua['unique_chars']}\n")
            f.write(f"Unicode categories: {dict(ua['categories'].most_common(10))}\n")
            f.write("\n")
        
        # HIDDEN CHARACTERS - THE GOOD STUFF
        if results.get('hidden_characters'):
            f.write("=" * 80 + "\n")
            f.write("!!! HIDDEN/INVISIBLE CHARACTERS FOUND !!!\n")
            f.write("=" * 80 + "\n")
            for char, count in results['hidden_characters'].items():
                if 'positions' in char:
                    # Show abbreviated position list
                    f.write(f"  {char}\n")
                else:
                    f.write(f"  {char}: {count} occurrences\n")
            f.write("\n")
        
        # EXTRACTED PAYLOAD
        if results.get('extracted_payload'):
            f.write("=" * 80 + "\n")
            f.write("!!! EXTRACTED PAYLOAD FROM HIDDEN CHARACTERS !!!\n")
            f.write("=" * 80 + "\n")
            f.write(results['extracted_payload'])
            f.write("\n\n")
            
            # Also save to separate file
            with open(EXTRACTED_PAYLOAD, 'w', encoding='utf-8') as pf:
                pf.write(results['extracted_payload'])
            f.write(f"Payload also saved to: {EXTRACTED_PAYLOAD}\n\n")
        
        # Strings
        if results.get('strings_extracted'):
            f.write("=== EXTRACTED STRINGS (first 30) ===\n")
            for i, s in enumerate(results['strings_extracted'][:30]):
                f.write(f"{i+1}. {s['string']} (len:{s['length']})\n")
                if s.get('characters', {}):
                    f.write(f"   Characteristics: {s['characters']}\n")
            f.write("\n")
        
        # Suspicious patterns
        if results.get('suspicious_patterns'):
            f.write("=== SUSPICIOUS PATTERNS ===\n")
            for pattern in results['suspicious_patterns'][:10]:
                f.write(f"Pattern: {pattern['pattern']}\n")
                f.write(f"Match: {pattern['match']}\n")
                f.write(f"Context: ...{pattern['context']}...\n\n")
        
        # Embedded files
        if results.get('embedded_files'):
            f.write("=== POSSIBLE EMBEDDED FILES ===\n")
            for emb in results['embedded_files']:
                f.write(f"Type: {emb['type']}\n")
                f.write(f"Location: {emb['location']}\n")
                f.write(f"Preview: {emb['preview'][:100]}...\n\n")
        
        # Binary analysis
        if results.get('binary_analysis'):
            ba = results['binary_analysis']
            f.write("=== BINARY ANALYSIS ===\n")
            f.write(f"Null byte ratio: {ba.get('null_byte_ratio', 0):.2%}\n")
            f.write(f"Printable ASCII ratio: {ba.get('printable_ratio', 0):.2%}\n")
            if ba.get('high_entropy_sections'):
                f.write("High entropy sections (potential encryption/compression):\n")
                for section in ba['high_entropy_sections']:
                    f.write(f"  Offset {section['offset']}: entropy {section['entropy']}\n")
            f.write("\n")
        
        # Hex preview
        if results.get('hex_preview'):
            f.write("=== HEX PREVIEW (first 1024 bytes) ===\n")
            hex_str = results['hex_preview']
            # Format hex in 16-byte rows
            for i in range(0, min(len(hex_str), 1024), 48):  # 48 chars = 24 bytes in hex
                row = hex_str[i:i+48]
                f.write(f"{i//3:04X}: {row}\n")
            f.write("\n")
        
        # Byte frequency
        if results.get('byte_frequency'):
            f.write("=== BYTE FREQUENCY (top 20) ===\n")
            for byte_val, count in results['byte_frequency'].items():
                if byte_val < 32 or byte_val > 126:
                    desc = f"0x{byte_val:02X}"
                else:
                    desc = f"'{chr(byte_val)}'"
                f.write(f"  {desc}: {count}\n")
        
        f.write("\n" + "=" * 80 + "\n")
        f.write("END OF REPORT\n")
        f.write("=" * 80 + "\n")
    
    # Also save JSON for machine parsing
    with open(REPORT_JSON, 'w') as jf:
        json.dump(results, jf, indent=2, default=str)

# ========== MAIN ==========

def main():
    print("=" * 80)
    print("FORENSIC UNICODE DEEP-DIVE ANALYZER")
    print("=" * 80)
    print()
    
    # Get file path
    if len(sys.argv) > 1:
        file_path = sys.argv[1]
    else:
        file_path = input("Paste the full path to the file: ").strip().strip("'\"")
    
    if not Path(file_path).exists():
        print(f"Error: File not found: {file_path}")
        return
    
    print(f"\nAnalyzing: {file_path}")
    print("This may take a few moments...")
    print()
    
    # Run analysis
    results = analyze_file(file_path)
    
    if "error" in results:
        print(f"Error: {results['error']}")
        return
    
    # Generate report
    generate_report(results, OUTPUT_FILE)
    
    print(f"✅ Analysis complete!")
    print(f"📄 Full report: {OUTPUT_FILE}")
    print(f"📊 JSON data: {REPORT_JSON}")
    
    if results.get('extracted_payload'):
        print(f"🔓 Extracted payload: {EXTRACTED_PAYLOAD}")
    
    # Print quick summary
    print("\n=== QUICK SUMMARY ===")
    print(f"File size: {results['size_human']} bytes")
    print(f"Entropy: {results['entropy']} (higher = more random/encrypted)")
    hidden_count = sum(v for k, v in results.get('hidden_characters', {}).items() if 'positions' not in k)
    print(f"Hidden characters found: {hidden_count}")
    
    if results.get('extracted_payload'):
        payload_preview = results['extracted_payload'][:100]
        print(f"Payload extracted: {payload_preview}...")
    
    print("\n🔍 Check the full report for details!")

if __name__ == "__main__":
    main()
