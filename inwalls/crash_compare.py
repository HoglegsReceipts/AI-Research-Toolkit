import re
import json
import plistlib
from pathlib import Path
from collections import Counter, defaultdict
from datetime import datetime

PATTERNS = {
    # CRITICAL: Identity + Container Links
    'team_id': [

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
        r'Exception Type:\s*([\w]+)',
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
            return json.dumps(plistlib.load(f), indent=2, default=str)

    if p.suffix.lower() == '.ips':
        txt = p.read_text(encoding='utf8', errors='replace')
        lines = txt.strip().split('\n')
        #.ips = line1 metadata, line2+ crash JSON
        return txt

    return p.read_text(encoding='utf8', errors='replace')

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


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Compare artifact sets without attributing causation.")
    parser.add_argument("files", type=Path, nargs=2)
    artifacts = [extract_artifacts(load_text_content(f), f.name) for f in parser.parse_args().files]
    print(json.dumps(compare(*artifacts), default=sorted, indent=2))
