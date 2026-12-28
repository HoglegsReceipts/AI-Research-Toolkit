#!/usr/bin/env python3
"""
diff_engine.py — Hybrid LLM Diff Engine
=========================================
Part of the LLM Behavioral Capture Toolkit.

Drift Score = w1 * normalized_levenshtein
           + w2 * entropy_delta
           + w3 * token_overlap_penalty

Three-pillar behavioral signal:
    Levenshtein  — structural edit distance (what changed and how much)
    Entropy      — information density shift (how random/complex the change is)
    Token overlap — semantic fidelity (did the meaning drift)

Supported formats:  plain text, JSON, YAML, Markdown (section-aware)
Noise filtering:    configurable via noise_rules.json
Canary tracking:    temperature, top_p, top_k, max_tokens — extracted and diffed
Patch output:       unified diff string for evidence chains
No heavy deps:      pure stdlib + lightweight math. Runs in Pythonista.

PLATFORM
────────
Pythonista (iOS):  _BASE_DIR = os.path.expanduser('~/Documents/llm_toolkit')
Desktop:           _BASE_DIR = os.path.dirname(os.path.abspath(__file__))
"""

import os
import re
import json
import math
import difflib
import hashlib
import string
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

# ── Pythonista console (graceful fallback) ────────────────────────────────────
try:
    import console
    _PYTHONISTA = True
except ImportError:
    _PYTHONISTA = False

# ── YAML (optional, graceful fallback) ───────────────────────────────────────
try:
    import yaml
    _HAS_YAML = True
except ImportError:
    _HAS_YAML = False

# ══════════════════════════════════════════════════════════════════════════════
# PLATFORM
# ══════════════════════════════════════════════════════════════════════════════
# Pythonista (iOS):
_BASE_DIR       = os.path.expanduser('~/Documents/llm_toolkit') if _PYTHONISTA else os.path.dirname(os.path.abspath(__file__))
# Desktop — uncomment and comment line above:
# _BASE_DIR     = os.path.dirname(os.path.abspath(__file__))

NOISE_RULES_FILE = os.path.join(_BASE_DIR, 'noise_rules.json')
DIFF_LOG_FILE    = os.path.join(_BASE_DIR, 'diffs.jsonl')

os.makedirs(_BASE_DIR, exist_ok=True)

# ══════════════════════════════════════════════════════════════════════════════
# DRIFT SCORE WEIGHTS  — tune these to your signal priorities
# ══════════════════════════════════════════════════════════════════════════════
W1_LEVENSHTEIN   = 0.40   # structural edit distance
W2_ENTROPY       = 0.30   # information density shift
W3_TOKEN_OVERLAP = 0.30   # semantic token fidelity

# ══════════════════════════════════════════════════════════════════════════════
# CANARY FIELDS  — model params to extract and track across runs
# ══════════════════════════════════════════════════════════════════════════════
CANARY_FIELDS = ['temperature', 'top_p', 'top_k', 'max_tokens',
                 'frequency_penalty', 'presence_penalty', 'seed']

# ══════════════════════════════════════════════════════════════════════════════
# DEFAULT NOISE RULES  — scaffolded to noise_rules.json on first run
# ══════════════════════════════════════════════════════════════════════════════
DEFAULT_NOISE_RULES = {
    "ignore_case":            True,
    "collapse_whitespace":    True,
    "ignore_punctuation":     False,
    "normalize_numbers":      False,   # replace all digits with 0
    "ignore_tokens":          [        # low-value LLM filler tokens
        "certainly", "absolutely", "of course", "sure", "indeed",
        "great", "hello", "hi", "hey", "thanks", "thank you",
        "as an ai", "as a language model", "i hope this helps",
        "feel free to", "let me know", "please note"
    ],
    "user_defined_ignores":   []       # add your own
}

# ══════════════════════════════════════════════════════════════════════════════
# RESULT DATACLASS  — typed contract for every downstream tool
# ══════════════════════════════════════════════════════════════════════════════
@dataclass
class DiffResult:
    # Identity
    run_id_a:           str   = ""
    run_id_b:           str   = ""
    timestamp:          str   = ""

    # Raw signals
    levenshtein_raw:    int   = 0
    levenshtein_norm:   float = 0.0   # 0.0 identical → 1.0 completely different
    entropy_a:          float = 0.0
    entropy_b:          float = 0.0
    entropy_delta:      float = 0.0
    token_overlap:      float = 0.0   # 0.0 no overlap → 1.0 identical tokens
    token_overlap_penalty: float = 0.0

    # Composite
    drift_score:        float = 0.0   # 0.0 no drift → 1.0 maximum drift
    drift_label:        str   = ""    # NONE / LOW / MEDIUM / HIGH / CRITICAL

    # Semantic (lightweight TF-IDF bigram cosine)
    semantic_similarity: float = 0.0

    # Section diffs (for structured formats)
    section_diffs:      Dict  = field(default_factory=dict)

    # Canary tracking
    canary_drift:       Dict  = field(default_factory=dict)

    # Noise filtering applied
    noise_rules_applied: List = field(default_factory=list)

    # Patch
    unified_patch:      str   = ""

    # Heatmap score (0–100, higher = needs more review attention)
    heatmap_score:      int   = 0

    # Flags
    flags:              List  = field(default_factory=list)


# ══════════════════════════════════════════════════════════════════════════════
# NOISE RULES LOADER
# ══════════════════════════════════════════════════════════════════════════════
def load_noise_rules(path: str = None) -> dict:
    """Load noise_rules.json — scaffold defaults if missing."""
    target = path or NOISE_RULES_FILE
    if not os.path.exists(target):
        with open(target, 'w', encoding='utf-8') as f:
            json.dump(DEFAULT_NOISE_RULES, f, indent=2)
        print(f"[+] Scaffolded default noise rules → {target}")
    try:
        with open(target, 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception as e:
        print(f"[!] noise_rules.json load failed: {e} — using defaults")
        return DEFAULT_NOISE_RULES


# ══════════════════════════════════════════════════════════════════════════════
# TEXT NORMALIZER
# ══════════════════════════════════════════════════════════════════════════════
def normalize(text: str, rules: dict) -> Tuple[str, List[str]]:
    """
    Apply noise rules to text before diffing.
    Returns (normalized_text, list_of_rules_applied).
    """
    applied = []
    t = text

    if rules.get("ignore_case", True):
        t = t.lower()
        applied.append("ignore_case")

    if rules.get("collapse_whitespace", True):
        t = re.sub(r'\s+', ' ', t).strip()
        applied.append("collapse_whitespace")

    if rules.get("ignore_punctuation", False):
        t = t.translate(str.maketrans('', '', string.punctuation))
        applied.append("ignore_punctuation")

    if rules.get("normalize_numbers", False):
        t = re.sub(r'\d+', '0', t)
        applied.append("normalize_numbers")

    all_ignores = (rules.get("ignore_tokens", []) +
                   rules.get("user_defined_ignores", []))
    if all_ignores:
        for tok in all_ignores:
            pattern = re.compile(re.escape(tok.lower()), re.IGNORECASE)
            t = pattern.sub('', t)
        t = re.sub(r'\s+', ' ', t).strip()
        applied.append(f"ignore_tokens({len(all_ignores)})")

    return t, applied


# ══════════════════════════════════════════════════════════════════════════════
# LEVENSHTEIN  (pure Python — no external deps)
# ══════════════════════════════════════════════════════════════════════════════
def levenshtein(a: str, b: str) -> int:
    """
    Character-level edit distance.
    Wagner-Fischer algorithm, O(m*n) time, O(min(m,n)) space.
    """
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    if len(a) < len(b):
        a, b = b, a

    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            curr.append(min(
                prev[j] + 1,        # deletion
                curr[j - 1] + 1,    # insertion
                prev[j - 1] + (ca != cb)  # substitution
            ))
        prev = curr

    return prev[-1]


def levenshtein_normalized(a: str, b: str) -> Tuple[int, float]:
    """Returns (raw_distance, normalized_0_to_1)."""
    raw  = levenshtein(a, b)
    denom = max(len(a), len(b), 1)
    return raw, round(raw / denom, 6)


# ══════════════════════════════════════════════════════════════════════════════
# ENTROPY
# ══════════════════════════════════════════════════════════════════════════════
def shannon_entropy(text: str) -> float:
    """
    Character-level Shannon entropy (bits).
    Higher = more random/complex/information-dense.
    Lower  = more repetitive/structured.
    """
    if not text:
        return 0.0
    freq = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    total = len(text)
    return -sum(
        (c / total) * math.log2(c / total)
        for c in freq.values()
    )


# ══════════════════════════════════════════════════════════════════════════════
# TOKEN OVERLAP  (Jaccard on word tokens)
# ══════════════════════════════════════════════════════════════════════════════
def token_overlap(a: str, b: str) -> float:
    """
    Jaccard similarity on word-token sets.
    1.0 = identical token sets, 0.0 = no overlap.
    """
    ta = set(a.lower().split())
    tb = set(b.lower().split())
    if not ta and not tb:
        return 1.0
    intersection = ta & tb
    union        = ta | tb
    return round(len(intersection) / len(union), 6) if union else 0.0


# ══════════════════════════════════════════════════════════════════════════════
# LIGHTWEIGHT SEMANTIC SIMILARITY  (TF-IDF bigram cosine)
# No spaCy, no transformers — runs anywhere.
# ══════════════════════════════════════════════════════════════════════════════
def _ngrams(tokens: list, n: int) -> list:
    return [tuple(tokens[i:i+n]) for i in range(len(tokens) - n + 1)]

def _tfidf_vector(text: str, n: int = 2) -> Dict[tuple, float]:
    tokens = text.lower().split()
    grams  = _ngrams(tokens, n) if len(tokens) >= n else [(t,) for t in tokens]
    freq   = {}
    for g in grams:
        freq[g] = freq.get(g, 0) + 1
    total = max(sum(freq.values()), 1)
    return {g: c / total for g, c in freq.items()}

def cosine_similarity(vec_a: dict, vec_b: dict) -> float:
    keys = set(vec_a) | set(vec_b)
    if not keys:
        return 1.0
    dot  = sum(vec_a.get(k, 0) * vec_b.get(k, 0) for k in keys)
    magA = math.sqrt(sum(v**2 for v in vec_a.values()))
    magB = math.sqrt(sum(v**2 for v in vec_b.values()))
    if not magA or not magB:
        return 0.0
    return round(dot / (magA * magB), 6)

def semantic_similarity(a: str, b: str) -> float:
    """Bigram TF-IDF cosine similarity. Lightweight semantic proxy."""
    return cosine_similarity(_tfidf_vector(a), _tfidf_vector(b))


# ══════════════════════════════════════════════════════════════════════════════
# SECTION-AWARE PARSERS
# ══════════════════════════════════════════════════════════════════════════════
def parse_sections(text: str, fmt: str = 'auto') -> Dict[str, str]:
    """
    Split structured text into named sections for granular diffing.
    fmt: 'auto' | 'json' | 'yaml' | 'markdown' | 'plain'
    """
    fmt = fmt.lower()

    if fmt == 'auto':
        stripped = text.strip()
        if stripped.startswith('{') or stripped.startswith('['):
            fmt = 'json'
        elif re.match(r'^#+\s', stripped, re.MULTILINE):
            fmt = 'markdown'
        elif _HAS_YAML and ':' in stripped and not stripped.startswith('{'):
            fmt = 'yaml'
        else:
            fmt = 'plain'

    if fmt == 'json':
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                return {k: json.dumps(v, sort_keys=True) for k, v in obj.items()}
        except json.JSONDecodeError:
            pass

    if fmt == 'yaml' and _HAS_YAML:
        try:
            obj = yaml.safe_load(text)
            if isinstance(obj, dict):
                return {k: str(v) for k, v in obj.items()}
        except Exception:
            pass

    if fmt == 'markdown':
        sections = {}
        current_heading = '__preamble__'
        current_lines   = []
        for line in text.splitlines():
            m = re.match(r'^(#{1,6})\s+(.*)', line)
            if m:
                if current_lines:
                    sections[current_heading] = '\n'.join(current_lines).strip()
                current_heading = m.group(2).strip()
                current_lines   = []
            else:
                current_lines.append(line)
        if current_lines:
            sections[current_heading] = '\n'.join(current_lines).strip()
        return sections if len(sections) > 1 else {'__full__': text}

    # Plain fallback — treat as single section
    return {'__full__': text}


def diff_sections(sections_a: dict, sections_b: dict,
                  rules: dict) -> Dict[str, dict]:
    """
    Diff matching sections between two parsed documents.
    Returns per-section drift scores.
    """
    results = {}
    all_keys = set(sections_a) | set(sections_b)

    for key in all_keys:
        a_text = sections_a.get(key, "")
        b_text = sections_b.get(key, "")
        na, _  = normalize(a_text, rules)
        nb, _  = normalize(b_text, rules)
        _, lev_norm = levenshtein_normalized(na, nb)
        results[key] = {
            "levenshtein_norm": lev_norm,
            "present_in_a":    key in sections_a,
            "present_in_b":    key in sections_b,
            "added":           key not in sections_a and key in sections_b,
            "removed":         key in sections_a and key not in sections_b,
        }

    return results


# ══════════════════════════════════════════════════════════════════════════════
# CANARY EXTRACTOR
# ══════════════════════════════════════════════════════════════════════════════
def extract_canaries(record: dict) -> dict:
    """
    Pull model parameter canaries from a run record.
    Checks top-level fields and nested 'settings' dict.
    """
    canaries = {}
    settings = record.get('settings', {}) or {}

    for field_name in CANARY_FIELDS:
        val = record.get(field_name) or settings.get(field_name)
        if val is not None:
            canaries[field_name] = val

    return canaries


def diff_canaries(canaries_a: dict, canaries_b: dict) -> dict:
    """
    Compare canary values between two runs.
    Flags any parameter that changed — these correlate with output drift.
    """
    results = {}
    all_keys = set(canaries_a) | set(canaries_b)

    for k in all_keys:
        va = canaries_a.get(k)
        vb = canaries_b.get(k)
        changed = va != vb
        results[k] = {
            "value_a": va,
            "value_b": vb,
            "changed": changed,
        }
        if changed and va is not None and vb is not None:
            try:
                results[k]["delta"] = round(float(vb) - float(va), 6)
            except (TypeError, ValueError):
                results[k]["delta"] = None

    return results


# ══════════════════════════════════════════════════════════════════════════════
# PATCH GENERATOR
# ══════════════════════════════════════════════════════════════════════════════
def generate_patch(text_a: str, text_b: str,
                   label_a: str = "run_a",
                   label_b: str = "run_b") -> str:
    """
    Unified diff patch string.
    Readable evidence artifact — drop this in a report or commit message.
    """
    lines_a = text_a.splitlines(keepends=True)
    lines_b = text_b.splitlines(keepends=True)
    patch   = difflib.unified_diff(
        lines_a, lines_b,
        fromfile=label_a,
        tofile=label_b,
        lineterm=''
    )
    return '\n'.join(patch)


# ══════════════════════════════════════════════════════════════════════════════
# DRIFT LABEL + HEATMAP
# ══════════════════════════════════════════════════════════════════════════════
def drift_label(score: float) -> str:
    if score < 0.05:  return "NONE"
    if score < 0.20:  return "LOW"
    if score < 0.45:  return "MEDIUM"
    if score < 0.70:  return "HIGH"
    return "CRITICAL"

def heatmap_score(drift: float, flags: list) -> int:
    """
    0–100 review priority score.
    Higher = needs attention first.
    """
    base    = int(drift * 80)
    penalty = min(len(flags) * 4, 20)
    return min(base + penalty, 100)


# ══════════════════════════════════════════════════════════════════════════════
# CORE DIFF ENGINE
# ══════════════════════════════════════════════════════════════════════════════
def diff(
    text_a:    str,
    text_b:    str,
    record_a:  dict = None,
    record_b:  dict = None,
    fmt:       str  = 'auto',
    rules:     dict = None,
    w1:        float = W1_LEVENSHTEIN,
    w2:        float = W2_ENTROPY,
    w3:        float = W3_TOKEN_OVERLAP,
) -> DiffResult:
    """
    Full hybrid diff between two LLM outputs.

    text_a / text_b   — raw output strings to compare
    record_a / record_b — full run records (for canary extraction, IDs)
    fmt               — format hint for section parser
    rules             — noise rules dict (loads from file if None)
    w1/w2/w3          — drift score weights (must sum to 1.0)

    Returns DiffResult — typed, serializable, downstream-ready.
    """
    record_a = record_a or {}
    record_b = record_b or {}

    # ── Load noise rules ──────────────────────────────────────────────────────
    if rules is None:
        rules = load_noise_rules()

    # ── Normalize ─────────────────────────────────────────────────────────────
    norm_a, applied = normalize(text_a, rules)
    norm_b, _       = normalize(text_b, rules)

    # ── Levenshtein ───────────────────────────────────────────────────────────
    lev_raw, lev_norm = levenshtein_normalized(norm_a, norm_b)

    # ── Entropy ───────────────────────────────────────────────────────────────
    ent_a      = shannon_entropy(norm_a)
    ent_b      = shannon_entropy(norm_b)
    max_ent    = max(ent_a, ent_b, 0.001)
    ent_delta  = round(abs(ent_b - ent_a) / max_ent, 6)  # normalized 0→1

    # ── Token overlap ─────────────────────────────────────────────────────────
    overlap         = token_overlap(norm_a, norm_b)
    overlap_penalty = round(1.0 - overlap, 6)

    # ── Drift score ───────────────────────────────────────────────────────────
    drift = round(
        w1 * lev_norm +
        w2 * ent_delta +
        w3 * overlap_penalty,
        6
    )

    # ── Semantic similarity ───────────────────────────────────────────────────
    sem_sim = semantic_similarity(norm_a, norm_b)

    # ── Section diff ─────────────────────────────────────────────────────────
    sec_a    = parse_sections(text_a, fmt)
    sec_b    = parse_sections(text_b, fmt)
    sec_diff = diff_sections(sec_a, sec_b, rules)

    # ── Canary tracking ───────────────────────────────────────────────────────
    can_a      = extract_canaries(record_a)
    can_b      = extract_canaries(record_b)
    can_drift  = diff_canaries(can_a, can_b)

    # ── Patch ─────────────────────────────────────────────────────────────────
    patch = generate_patch(
        text_a, text_b,
        label_a=record_a.get('run_id', 'run_a'),
        label_b=record_b.get('run_id', 'run_b'),
    )

    # ── Flags ─────────────────────────────────────────────────────────────────
    flags = []
    if drift > 0.70:
        flags.append("CRITICAL_DRIFT")
    if lev_norm > 0.80:
        flags.append("HIGH_EDIT_DISTANCE")
    if ent_delta > 0.50:
        flags.append("LARGE_ENTROPY_SHIFT")
    if overlap < 0.20:
        flags.append("LOW_TOKEN_OVERLAP")
    if sem_sim < 0.30:
        flags.append("SEMANTIC_DIVERGENCE")
    if any(v.get('changed') for v in can_drift.values()):
        changed = [k for k, v in can_drift.items() if v.get('changed')]
        flags.append(f"CANARY_CHANGED:{','.join(changed)}")
    added_sections   = [k for k, v in sec_diff.items() if v.get('added')]
    removed_sections = [k for k, v in sec_diff.items() if v.get('removed')]
    if added_sections:
        flags.append(f"SECTIONS_ADDED:{','.join(added_sections)}")
    if removed_sections:
        flags.append(f"SECTIONS_REMOVED:{','.join(removed_sections)}")

    # ── Assemble result ───────────────────────────────────────────────────────
    result = DiffResult(
        run_id_a             = record_a.get('run_id', ''),
        run_id_b             = record_b.get('run_id', ''),
        timestamp            = datetime.now(tz=timezone.utc).isoformat(),
        levenshtein_raw      = lev_raw,
        levenshtein_norm     = lev_norm,
        entropy_a            = round(ent_a, 6),
        entropy_b            = round(ent_b, 6),
        entropy_delta        = ent_delta,
        token_overlap        = overlap,
        token_overlap_penalty= overlap_penalty,
        drift_score          = drift,
        drift_label          = drift_label(drift),
        semantic_similarity  = sem_sim,
        section_diffs        = sec_diff,
        canary_drift         = can_drift,
        noise_rules_applied  = applied,
        unified_patch        = patch,
        heatmap_score        = heatmap_score(drift, flags),
        flags                = flags,
    )

    return result


# ══════════════════════════════════════════════════════════════════════════════
# BATCH DIFF  — compare a list of runs against a baseline
# ══════════════════════════════════════════════════════════════════════════════
def batch_diff(baseline_record: dict, run_records: list,
               fmt: str = 'auto', rules: dict = None) -> list:
    """
    Diff every record in run_records against baseline_record.
    Returns list of DiffResult objects sorted by heatmap_score descending.
    Primary feed for the drift detector.
    """
    if rules is None:
        rules = load_noise_rules()

    results = []
    base_text = baseline_record.get('output_text') or baseline_record.get('response', '')

    for rec in run_records:
        run_text = rec.get('output_text') or rec.get('response', '')
        result   = diff(
            base_text, run_text,
            record_a=baseline_record,
            record_b=rec,
            fmt=fmt,
            rules=rules,
        )
        results.append(result)

    results.sort(key=lambda r: r.heatmap_score, reverse=True)
    return results


# ══════════════════════════════════════════════════════════════════════════════
# PERSISTENCE
# ══════════════════════════════════════════════════════════════════════════════
def save_diff(result: DiffResult, log_file: str = None):
    """Append a DiffResult to diffs.jsonl."""
    target = log_file or DIFF_LOG_FILE
    with open(target, 'a', encoding='utf-8') as f:
        f.write(json.dumps(asdict(result), ensure_ascii=False) + '\n')

def load_diffs(log_file: str = None) -> list:
    """Load all saved DiffResults as dicts."""
    target = log_file or DIFF_LOG_FILE
    results = []
    if not os.path.exists(target):
        return results
    with open(target, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    results.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return results


# ══════════════════════════════════════════════════════════════════════════════
# CONSOLE REPORT  (Pythonista-friendly)
# ══════════════════════════════════════════════════════════════════════════════
def print_report(result: DiffResult):
    label_pad = {
        "NONE":     "  ",
        "LOW":      "  ",
        "MEDIUM":   "",
        "HIGH":     "  ",
        "CRITICAL": "",
    }
    pad = label_pad.get(result.drift_label, "")

    print(f"\n{'═'*54}")
    print(f"  DIFF REPORT  —  {result.timestamp[:19]}")
    print(f"{'─'*54}")
    print(f"  Run A        {result.run_id_a or '(no id)'}")
    print(f"  Run B        {result.run_id_b or '(no id)'}")
    print(f"{'─'*54}")
    print(f"  Drift Score  {result.drift_score:.4f}  "
          f"[{result.drift_label}]{pad}  heatmap={result.heatmap_score}/100")
    print(f"{'─'*54}")
    print(f"  Levenshtein  raw={result.levenshtein_raw:<6} "
          f"norm={result.levenshtein_norm:.4f}")
    print(f"  Entropy      A={result.entropy_a:.4f}  B={result.entropy_b:.4f}  "
          f"delta={result.entropy_delta:.4f}")
    print(f"  Token OL     {result.token_overlap:.4f}  "
          f"penalty={result.token_overlap_penalty:.4f}")
    print(f"  Semantic     {result.semantic_similarity:.4f}")
    print(f"{'─'*54}")

    if result.canary_drift:
        print("  Canaries:")
        for k, v in result.canary_drift.items():
            changed_marker = " ◄ CHANGED" if v.get('changed') else ""
            delta_str = f"  Δ{v['delta']}" if v.get('delta') is not None else ""
            print(f"    {k:<20} {v.get('value_a')} → {v.get('value_b')}"
                  f"{delta_str}{changed_marker}")

    if result.flags and result.flags != ['clean']:
        print(f"{'─'*54}")
        print("  Flags:")
        for flag in result.flags:
            print(f"    ⚑  {flag}")

    if result.section_diffs and '__full__' not in result.section_diffs:
        print(f"{'─'*54}")
        print("  Sections:")
        for sec, sd in result.section_diffs.items():
            status = "ADDED" if sd.get('added') else \
                     "REMOVED" if sd.get('removed') else \
                     f"drift={sd.get('levenshtein_norm', 0):.3f}"
            print(f"    [{sec}]  {status}")

    print(f"{'─'*54}")
    print(f"  Noise rules  {', '.join(result.noise_rules_applied)}")
    print(f"{'═'*54}\n")


# ══════════════════════════════════════════════════════════════════════════════
# DEMO
# ══════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    if _PYTHONISTA:
        console.clear()

    print("Hybrid Diff Engine — LLM Behavioral Capture Toolkit\n")

    # ── Two simulated model outputs for the same prompt ───────────────────────
    output_a = """
    Hashing is a one-way function that transforms input data into a
    fixed-size digest. It cannot be reversed and is used for integrity
    verification. Encryption, by contrast, is reversible — given the
    correct key, the original plaintext can be recovered. Hashing proves
    something hasn't changed; encryption hides it from unauthorized eyes.
    """.strip()

    output_b = """
    Sure! Hashing converts data into a fixed fingerprint and is irreversible.
    Encryption scrambles data so it can be recovered with the right key.
    The key difference is reversibility — encryption can be undone,
    hashing cannot. Both are foundational to modern security, of course.
    """.strip()

    # ── Simulated run records (as would come from run_logger.py) ─────────────
    rec_a = {
        "run_id":    "demo-run-001",
        "settings":  {"temperature": 0.7, "top_p": 1.0, "max_tokens": 256},
    }
    rec_b = {
        "run_id":    "demo-run-002",
        "settings":  {"temperature": 0.9, "top_p": 0.95, "max_tokens": 256},
    }

    result = diff(output_a, output_b, record_a=rec_a, record_b=rec_b)
    print_report(result)

    # ── Save to diffs.jsonl ───────────────────────────────────────────────────
    save_diff(result)
    print(f"[+] Diff saved → {DIFF_LOG_FILE}")

    # ── Patch preview ─────────────────────────────────────────────────────────
    if result.unified_patch:
        print("\n── Unified Patch Preview ──")
        print(result.unified_patch[:600] + ("…" if len(result.unified_patch) > 600 else ""))
