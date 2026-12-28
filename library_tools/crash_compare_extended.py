
import re
import json
import plistlib
from pathlib import Path
from collections import Counter, defaultdict
from datetime import datetime

# --- CONFIG FOR PYTHONISTA ---
A1_FILE = "A1_input.txt" # dump all A1.ips/.txt here
A2_FILE = "A2_input.txt" # dump all A2.ips/.txt here
OUTPUT = "output.txt" # final report
JSON_OUT = "apple_submission.json" # machine-readable for Apple

PATTERNS = {
    # CRITICAL: Identity + Container Links
    'team_id': [
        r'\b([A-Z0-9]{10})\b',
        r'TeamIdentifier\s*=\s*([A-Z0-9]{10})',
        r'com\.apple\.developer\.team-identifier.*?([A-Z0-9]{10})'
    ],
    'app_group': [
        r'group\.[a-z0-9\.-]+',
        r'com\.apple\.security\.application-groups.*?([a-z0-9\.\-]+)'
    ],
    'keychain_group': [
        r'keychain-access-groups.*?([a-z0-9\.]+)',
        r'com\.apple\.security\.keychain-group.*?([a-z0-9\.]+)'
    ],
    'icloud_container': [
        r'iCloud\.[a-z0-9\.]+',
        r'com\.apple\.developer\.icloud-container-identifiers.*?<string>(iCloud\.[a-z0-9\.]+)</string>',
        r'com\.apple\.developer\.icloud-container-identifiers.*?([a-z0-9\.]+)'
    ],
    'privaterelay': [
        r'([a-z0-9]+@privaterelay\.appleid\.com)',
        r'privateEmailAliases.*?([a-z0-9]+@privaterelay\.appleid\.com)'
    ],

    # STRONG: Communication Paths
    'bundle_id': [
        r'\b([a-z]{2,}\.[a-z0-9\.-]+\.[a-z0-9\.-]+)\b',
        r'[A-Z0-9]{10}\.([a-z]{2,}\.[a-z0-9\.-]+)'
    ],
    'url_scheme': [
        r'<string>([a-z][a-z0-9+\-\.]*)://',
        r'CFBundleURLSchemes.*?<array>.*?<string>([a-z][a-z0-9+\-\.]*)',
        r'Scheme\s*=\s*([a-z][a-z0-9+\-\.]*)'
    ],
    'network_endpoint': [
        r'https?://([a-zA-Z0-9\.-]+\.[a-z]{2,})',
        r'"host"\s*:\s*"([a-zA-Z0-9\.-]+)"',
        r'server\.([a-zA-Z0-9\.-]+)',
        r'api\.([a-zA-Z0-9\.-]+)'
    ],
    'cert_pinning': [
        r'SSLPinning',
        r'TrustKit',
        r'AFSSLPinningMode',
        r'certificatePinning',
        r'PublicKeyHash:\s*([A-Za-z0-9+/=]{40,})' # SPKI hashes for your next tool
    ],

    # MODERATE: Shared Code + Faults
    'framework': [
        r'\.framework/([a-zA-Z0-9_]+)',
        r'Frameworks/([a-zA-Z0-9_]+)\.framework',
        r'@rpath/([a-zA-Z0-9_]+)\.framework'
    ],
    'exception_type': [
        r'Exception Type:\s*([\w\s]+)',
        r'Exception:\s*(\w+)',
        r'exc_userfault',
        r'cpu_resource_fatal',
        r'WAKEUPS'
    ],
    'ipc_artifact': [
        r'posix_shm',
        r'Mach\s+IPC',
        r'XPC\s+connection',
        r'AppGroup',
        r'NSXPC'
    ],

    #meta
    'dt_build': [
        r'DTAppStoreToolsBuild.*?([A-Z0-9]{4,})',
        r'DTPlatformBuild.*?([A-Z0-9]{5,})'
    ]
}

def load_text_content(file_path):
    p = Path(file_path)
    if not p.exists():
        raise FileNotFoundError(f"Missing: {file_path}")

    if p.suffix.lower() == '.plist':
        with open(p, 'rb') as f:
            return json.dumps(plistlib.load(f), indent=2)

    if p.suffix.lower() == '.ips':
        txt = p.read_text(errors='ignore')
        lines = txt.strip().split('\n')
        #.ips = line1 metadata, line2+ crash JSON
        return '\n'.join(lines[1:]) if len(lines) >= 2 else txt

    return p.read_text(errors='ignore')

def extract_artifacts(text, name=""):
    arts = {
        'file': name,
        'team_id': set(), 'app_group': set(), 'keychain_group': set(),
        'icloud_container': set(), 'privaterelay': set(), 'bundle_id': set(),
        'url_scheme': set(), 'network_endpoint': set(), 'cert_pinning': set(),
        'framework': Counter(), 'exception_type': Counter(), 'ipc_artifact': set(),
        'dt_build': set()
    }

    for cat, pats in PATTERNS.items():
        for pat in pats:
            for m in re.finditer(pat, text, re.IGNORECASE):
                val = m.group(1) if m.lastindex else m.group(0)
                if not val: continue
                if cat in ['framework', 'exception_type']:
                    arts[cat][val.strip()] += 1
                else:
                    arts[cat].add(val.strip().lower())
    return arts

def compare(a1, a2):
    comp = {}
    cats = ['team_id','app_group','keychain_group','icloud_container','privaterelay',
            'bundle_id','url_scheme','network_endpoint','cert_pinning','ipc_artifact','dt_build']

    for c in cats:
        comp[c] = {
            'common': a1[c] & a2[c],
            'a1_only': a1[c] - a2[c],
            'a2_only': a2[c] - a1[c]
        }

    comp['framework'] = {'common': []}
    for fw in a1['framework']:
        if fw in a2['framework']:
            comp['framework']['common'].append({'name': fw, 'a1': a1['framework'][fw], 'a2': a2['framework'][fw]})

    comp['exception_type'] = {'common': []}
    for ex in a1['exception_type']:
        if ex in a2['exception_type']:
            comp['exception_type']['common'].append({'type': ex, 'a1': a1['exception_type'][ex], 'a2': a2['exception_type'][ex]})

    return comp

def score_confidence(comp):
    score = 0
    reasons = []

    # CRITICAL = 40pts each - definitive link
    critical = ['team_id', 'app_group', 'keychain_group', 'icloud_container', 'privaterelay']
    for c in critical:
        if comp[c]['common']:
            score += 40
            reasons.append(f"CRITICAL: Shared {c}: {', '.join(list(comp[c]['common'])[:3])}")

    # STRONG = 15pts each - coordination likely
    strong = ['url_scheme', 'ipc_artifact', 'cert_pinning']
    for s in strong:
        if comp[s]['common']:
            score += 15
            reasons.append(f"STRONG: Shared {s}: {', '.join(list(comp[s]['common'])[:3])}")

    # MODERATE = 5pts each - infrastructure overlap
    if comp['network_endpoint']['common']:
        score += 5
        reasons.append(f"MODERATE: Shared endpoints: {len(comp['network_endpoint']['common'])}")
    if comp['framework']['common']:
        score += 5
        reasons.append(f"MODERATE: Shared frameworks: {len(comp['framework']['common'])}")

    # Fault correlation bonus
    exc_faults = [e for e in comp['exception_type']['common'] if 'userfault' in e['type'].lower() or 'cpu' in e['type'].lower()]
    if exc_faults:
        score += 10
        reasons.append(f"CORRELATION: Shared faults: {', '.join([e['type'] for e in exc_faults])}")

    score = min(score, 100)

    if score >= 80: verdict = "LINK CONFIRMED"
    elif score >= 50: verdict = "LIKELY LINKED"
    elif score >= 25: verdict = "POSSIBLE LINK"
    else: verdict = "INCONCLUSIVE"

    return verdict, score, reasons

def main():
    print("🔍 iOS Forensic Link Finder v2 - Pythonista")
    print(f"Loading {A1_FILE}...")
    t1 = load_text_content(A1_FILE)
    a1 = extract_artifacts(t1, A1_FILE)

    print(f"Loading {A2_FILE}...")
    t2 = load_text_content(A2_FILE)
    a2 = extract_artifacts(t2, A2_FILE)

    print("Comparing...")
    comp = compare(a1, a2)
    verdict, score, reasons = score_confidence(comp)

    # Build report
    rpt = []
    rpt.append("="*72)
    rpt.append("iOS APP FORENSIC LINK FINDER - SIGNAL REPORT")
    rpt.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    rpt.append("="*72)
    rpt.append(f"\nSource A1: {A1_FILE}")
    rpt.append(f"Source A2: {A2_FILE}")
    rpt.append("\n" + "="*72)
    rpt.append("EXECUTIVE VERDICT")
    rpt.append("="*72)
    rpt.append(f"\nCONFIDENCE: {score}/100")
    rpt.append(f"VERDICT: {verdict}\n")

    if reasons:
        rpt.append("Key Signals:")
        for rsn in reasons: rpt.append(f" • {rsn}")
    else:
        rpt.append(" • No overlapping critical artifacts found.")

    rpt.append("\n" + "="*72)
    rpt.append("CRITICAL ARTIFACTS")
    rpt.append("="*72)
    for c in ['team_id','app_group','keychain_group','icloud_container','privaterelay']:
        common = comp[c]['common']
        rpt.append(f"\n{c.upper()}:")
        rpt.append(f" Shared: {', '.join(common) if common else 'None'}")
        rpt.append(f" A1 Only: {', '.join(list(comp[c]['a1_only'])[:5]) if comp[c]['a1_only'] else 'None'}")
        rpt.append(f" A2 Only: {', '.join(list(comp[c]['a2_only'])[:5]) if comp[c]['a2_only'] else 'None'}")

    rpt.append("\n" + "="*72)
    rpt.append("NETWORK + FAULT CORRELATION")
    rpt.append("="*72)
    rpt.append(f"\nShared Endpoints: {', '.join(list(comp['network_endpoint']['common'])[:10]) if comp['network_endpoint']['common'] else 'None'}")
    rpt.append(f"Shared Cert Pinning: {', '.join(list(comp['cert_pinning']['common'])[:5]) if comp['cert_pinning']['common'] else 'None'}")
    if comp['exception_type']['common']:
        rpt.append("Shared Faults:")
        for e in comp['exception_type']['common']:
            rpt.append(f" • {e['type']} (A1:{e['a1']} A2:{e['a2']})")
    else:
        rpt.append("Shared Faults: None")

    rpt.append("\n" + "="*72)
    rpt.append("RECOMMENDATION")
    rpt.append("="*72)
    if score >= 80:
        rpt.append("Critical infrastructure overlap confirmed. Forward to Apple Product Security with this report + JSON.")
    elif score >= 50:
        rpt.append("Strong evidence of coordination. Request Apple review. Include DSAR when available.")
    elif score >= 25:
        rpt.append("Moderate overlap. Could be shared SDK. Deepen analysis with proxy/cert pinning logs.")
    else:
        rpt.append("No technical link found. Consider alternative vectors or close investigation.")

    rpt.append("\n" + "="*72)

    # Write output
    Path(OUTPUT).write_text('\n'.join(rpt))
    print(f"\n✅ Report saved to {OUTPUT}")

    # Machine output for Apple
    machine = {
        'verdict': verdict,
        'confidence_score': score,
        'shared_team_ids': list(comp['team_id']['common']),
        'shared_app_groups': list(comp['app_group']['common']),
        'shared_keychain_groups': list(comp['keychain_group']['common']),
        'shared_icloud_containers': list(comp['icloud_container']['common']),
        'shared_privaterelay': list(comp['privaterelay']['common']),
        'shared_endpoints': list(comp['network_endpoint']['common']),
        'exc_userfault_a1': a1['exception_type'].get('exc_userfault', 0),
        'exc_userfault_a2': a2['exception_type'].get('exc_userfault', 0),
        'timestamp': datetime.now().isoformat()
    }
    Path(JSON_OUT).write_text(json.dumps(machine, indent=2))
    print(f"✅ JSON saved to {JSON_OUT}")
    print(f"\nVERDICT: {verdict} | SCORE: {score}/100")

if __name__ == "__main__":
    main()
