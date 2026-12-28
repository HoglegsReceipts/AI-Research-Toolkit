"""
LLM Run Logger — Behavioral Capture Toolkit v2
================================================
Pythonista (iOS) optimized. Drop in ~/Documents/.
For other platforms: swap _BASE_DIR (see PLATFORM block).

What this captures:
    prompt, system instructions, model, temperature, timestamp,
    full response, token usage, response ID, latency, tool calls,
    input hash, output hash, whole-record tamper seal.

What this detects:
    Output mutation (same input → different output)
    Record tampering (hash verification)
    Behavioral drift over time (via stats)

What this exports:
    runs.jsonl   — one record per line, full fidelity
    stats.csv    — aggregate stats, spreadsheet-ready
    plots        — token usage pie, latency histogram (matplotlib)
"""

import json
import hashlib
import os
import time
import math
from datetime import datetime, timezone

# ── Pythonista-only imports (graceful fallback for desktop) ──────────────────
try:
    import console
    import ui
    _PYTHONISTA = True
except ImportError:
    _PYTHONISTA = False

try:
    import matplotlib.pyplot as plt
    _HAS_MPL = True
except ImportError:
    _HAS_MPL = False

try:
    import csv
    _HAS_CSV = True
except ImportError:
    _HAS_CSV = False

# ══════════════════════════════════════════════════════════════════════════════
# PLATFORM — edit one block, comment the other
# ══════════════════════════════════════════════════════════════════════════════
# Pythonista (iOS):
_BASE_DIR = os.path.expanduser('~/Documents') if _PYTHONISTA else os.path.dirname(os.path.abspath(__file__))

# Desktop / Linux / Mac — uncomment these two, comment the line above:
# _BASE_DIR = os.path.dirname(os.path.abspath(__file__))

LOG_FILE   = os.path.join(_BASE_DIR, 'runs.jsonl')
INPUT_FILE = os.path.join(_BASE_DIR, 'fileinput.txt')   # batch prompt source
STATS_CSV  = os.path.join(_BASE_DIR, 'stats.csv')
HASH_ALGO  = 'sha256'

# ══════════════════════════════════════════════════════════════════════════════
# HASHING
# ══════════════════════════════════════════════════════════════════════════════
def _hash(data: str) -> str:
    return hashlib.sha256(data.encode('utf-8')).hexdigest()

def _hash_record(record: dict) -> str:
    """
    Canonical whole-record fingerprint.
    Sorted keys = insertion order never changes the hash.
    Excludes record_hash itself so the seal doesn't chase its own tail.
    """
    clean     = {k: v for k, v in record.items() if k != 'record_hash'}
    canonical = json.dumps(clean, sort_keys=True, ensure_ascii=False)
    return _hash(canonical)

# ══════════════════════════════════════════════════════════════════════════════
# CORE LOGGER
# ══════════════════════════════════════════════════════════════════════════════
def log_run(
    prompt:              str,
    response:            str,
    system_instructions: str   = None,
    model:               str   = None,
    temperature:         float = None,
    token_usage:         dict  = None,
    response_id:         str   = None,
    latency_ms:          float = None,
    tool_calls:          list  = None,
    run_label:           str   = None,
    log_file:            str   = None,
    verbose:             bool  = True,
) -> dict:
    """
    Capture one LLM run to JSONL.
    All fields optional except prompt + response.
    Returns the full record — chain it into diff/drift tools downstream.

    token_usage shape: {"prompt_tokens": N, "completion_tokens": N, "total_tokens": N}
    """

    # ── Fingerprints ──────────────────────────────────────────────────────────
    input_blob  = (prompt or "") + "||" + (system_instructions or "")
    input_hash  = _hash(input_blob)
    output_hash = _hash(response or "")

    # ── Record ────────────────────────────────────────────────────────────────
    record = {
        "timestamp":           datetime.now(tz=timezone.utc).isoformat(),
        "run_label":           run_label,
        "model":               model,
        "temperature":         temperature,
        "system_instructions": system_instructions,
        "prompt":              prompt,
        "response":            response,
        "response_id":         response_id,
        "token_usage":         token_usage or {},
        "latency_ms":          latency_ms,
        "tool_calls":          tool_calls or [],
        "input_hash":          input_hash,
        "output_hash":         output_hash,
        "hash_algo":           HASH_ALGO,
    }
    record["record_hash"] = _hash_record(record)

    # ── Write ─────────────────────────────────────────────────────────────────
    target = log_file or LOG_FILE
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, 'a', encoding='utf-8') as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")

    # ── Verbose console output ────────────────────────────────────────────────
    if verbose:
        tokens = (token_usage or {}).get("total_tokens", "?")
        print(f"[+] {run_label or 'run':<20} | model={model or '?':<24} "
              f"| latency={str(latency_ms or '?')+'ms':<10} | tokens={tokens}")

    return record

# ══════════════════════════════════════════════════════════════════════════════
# LATENCY CONTEXT MANAGER
# ══════════════════════════════════════════════════════════════════════════════
class TimedRun:
    """
    with TimedRun() as t:
        response = your_model_call(prompt)
    log_run(..., latency_ms=t.elapsed_ms)
    """
    def __enter__(self):
        self._start = time.perf_counter()
        return self

    def __exit__(self, *_):
        self.elapsed_ms = round((time.perf_counter() - self._start) * 1000, 2)

# ══════════════════════════════════════════════════════════════════════════════
# READERS
# ══════════════════════════════════════════════════════════════════════════════
def load_runs(log_file: str = None) -> list:
    """Return all valid records as a list of dicts."""
    target = log_file or LOG_FILE
    runs   = []
    if not os.path.exists(target):
        return runs
    with open(target, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                runs.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return runs

def filter_runs(runs: list, **kwargs) -> list:
    """
    Filter by any field.
    filter_runs(runs, model="gpt-4o", run_label="baseline")
    """
    results = runs
    for key, val in kwargs.items():
        results = [r for r in results if r.get(key) == val]
    return results

def load_prompts_from_file(input_file: str = None) -> list:
    """
    Read fileinput.txt — one prompt per line, blank lines skipped.
    Use for batch test runs.
    """
    target  = input_file or INPUT_FILE
    prompts = []
    if not os.path.exists(target):
        print(f"[!] Input file not found: {target}")
        return prompts
    with open(target, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line:
                prompts.append(line)
    print(f"[+] Loaded {len(prompts)} prompt(s) from {os.path.basename(target)}")
    return prompts

# ══════════════════════════════════════════════════════════════════════════════
# INTEGRITY VERIFIER
# ══════════════════════════════════════════════════════════════════════════════
def verify_log(log_file: str = None) -> dict:
    """
    Recompute record_hash for every line. Flag anything that doesn't match.
    Run before trusting any downstream analysis.
    """
    target  = log_file or LOG_FILE
    results = {
        "file":        target,
        "total":       0,
        "ok":          0,
        "tampered":    [],
        "malformed":   [],
        "verified_at": datetime.now(tz=timezone.utc).isoformat(),
    }

    if not os.path.exists(target):
        results["error"] = "Log file not found"
        return results

    with open(target, 'r', encoding='utf-8') as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            results["total"] += 1
            try:
                record   = json.loads(line)
                stored   = record.get("record_hash")
                expected = _hash_record(record)
                if stored == expected:
                    results["ok"] += 1
                else:
                    results["tampered"].append({
                        "line":    line_num,
                        "stored":  stored,
                        "expected": expected,
                        "snippet": line[:80] + "…"
                    })
            except json.JSONDecodeError as e:
                results["malformed"].append({"line": line_num, "error": str(e)})

    results["integrity"] = (
        "CLEAN" if not results["tampered"] and not results["malformed"]
        else "COMPROMISED"
    )
    return results

# ══════════════════════════════════════════════════════════════════════════════
# MUTATION DETECTOR
# ══════════════════════════════════════════════════════════════════════════════
def find_mutations(runs: list) -> list:
    """
    Same input hash → different output hash = mutation.
    Returns list of diffs with timestamps on both ends.
    This is your reproducible evidence chain.
    """
    groups    = {}
    mutations = []
    for r in runs:
        ih = r.get("input_hash")
        if not ih:
            continue
        if ih not in groups:
            groups[ih] = r
        elif r.get("output_hash") != groups[ih].get("output_hash"):
            baseline = groups[ih]
            mutations.append({
                "input_hash":     ih,
                "baseline_ts":    baseline.get("timestamp"),
                "baseline_hash":  baseline.get("output_hash"),
                "mutation_ts":    r.get("timestamp"),
                "mutation_hash":  r.get("output_hash"),
                "model":          r.get("model"),
                "prompt_snippet": (r.get("prompt") or "")[:120] + "…",
            })
    return mutations

# ══════════════════════════════════════════════════════════════════════════════
# STATISTICS + CSV EXPORT
# ══════════════════════════════════════════════════════════════════════════════
def _mean(values):
    return sum(values) / len(values) if values else 0.0

def _stddev(values):
    if len(values) < 2:
        return 0.0
    m = _mean(values)
    variance = sum((x - m) ** 2 for x in values) / (len(values) - 1)
    return math.sqrt(variance)

def _sem(values):
    """Standard error of the mean."""
    return _stddev(values) / math.sqrt(len(values)) if len(values) > 1 else 0.0

def _percentile(values, p):
    if not values:
        return 0.0
    sorted_v = sorted(values)
    idx = int(math.ceil(p / 100.0 * len(sorted_v))) - 1
    return sorted_v[max(0, idx)]

def analyze_stats(runs: list, export_csv: bool = True) -> dict:
    """
    Aggregate stats across all runs.
    Means, std dev, SEM, p50/p95 latency, token totals, per-model breakdown.
    Exports stats.csv if export_csv=True.
    """
    if not runs:
        print("[!] No runs to analyze")
        return {}

    latencies     = [r['latency_ms'] for r in runs if r.get('latency_ms') is not None]
    prompt_tokens = [r['token_usage'].get('prompt_tokens', 0)
                     for r in runs if r.get('token_usage')]
    comp_tokens   = [r['token_usage'].get('completion_tokens', 0)
                     for r in runs if r.get('token_usage')]
    total_tokens  = [r['token_usage'].get('total_tokens', 0)
                     for r in runs if r.get('token_usage')]

    # ── Per-model breakdown ───────────────────────────────────────────────────
    model_groups = {}
    for r in runs:
        m = r.get("model") or "unknown"
        model_groups.setdefault(m, []).append(r)

    model_stats = {}
    for m, group in model_groups.items():
        lats = [r['latency_ms'] for r in group if r.get('latency_ms') is not None]
        toks = [r['token_usage'].get('total_tokens', 0)
                for r in group if r.get('token_usage')]
        model_stats[m] = {
            "runs":         len(group),
            "avg_latency":  round(_mean(lats), 2),
            "avg_tokens":   round(_mean(toks), 2),
        }

    stats = {
        "total_runs":     len(runs),
        "latency_ms": {
            "mean":  round(_mean(latencies), 2),
            "stddev": round(_stddev(latencies), 2),
            "sem":   round(_sem(latencies), 2),
            "p50":   round(_percentile(latencies, 50), 2),
            "p95":   round(_percentile(latencies, 95), 2),
            "min":   round(min(latencies), 2) if latencies else 0,
            "max":   round(max(latencies), 2) if latencies else 0,
        },
        "tokens": {
            "total_prompt":     sum(prompt_tokens),
            "total_completion": sum(comp_tokens),
            "total_all":        sum(total_tokens),
            "avg_per_run":      round(_mean(total_tokens), 2),
        },
        "mutations":   len(find_mutations(runs)),
        "per_model":   model_stats,
        "analyzed_at": datetime.now(tz=timezone.utc).isoformat(),
    }

    # ── Print summary ─────────────────────────────────────────────────────────
    print(f"\n{'═'*52}")
    print(f"  STATS  —  {stats['total_runs']} runs")
    print(f"{'─'*52}")
    print(f"  Latency   avg={stats['latency_ms']['mean']}ms "
          f"±{stats['latency_ms']['sem']}ms (SEM) "
          f"p95={stats['latency_ms']['p95']}ms")
    print(f"  Tokens    avg={stats['tokens']['avg_per_run']}/run  "
          f"total={stats['tokens']['total_all']}")
    print(f"  Mutations {stats['mutations']} detected")
    print(f"{'─'*52}")
    for m, ms in model_stats.items():
        print(f"  {m:<30} runs={ms['runs']}  "
              f"avg_lat={ms['avg_latency']}ms")
    print(f"{'═'*52}\n")

    # ── CSV export ────────────────────────────────────────────────────────────
    if export_csv and _HAS_CSV:
        flat_rows = []
        for r in runs:
            tu = r.get("token_usage") or {}
            flat_rows.append({
                "timestamp":         r.get("timestamp"),
                "run_label":         r.get("run_label"),
                "model":             r.get("model"),
                "temperature":       r.get("temperature"),
                "latency_ms":        r.get("latency_ms"),
                "prompt_tokens":     tu.get("prompt_tokens"),
                "completion_tokens": tu.get("completion_tokens"),
                "total_tokens":      tu.get("total_tokens"),
                "input_hash":        r.get("input_hash"),
                "output_hash":       r.get("output_hash"),
                "response_id":       r.get("response_id"),
            })

        if flat_rows:
            with open(STATS_CSV, 'w', newline='', encoding='utf-8') as f:
                writer = csv.DictWriter(f, fieldnames=flat_rows[0].keys())
                writer.writeheader()
                writer.writerows(flat_rows)
            print(f"[+] CSV exported → {STATS_CSV}")

    return stats

# ══════════════════════════════════════════════════════════════════════════════
# VISUALIZATION  (matplotlib — available in Pythonista)
# ══════════════════════════════════════════════════════════════════════════════
def plot_token_usage(runs: list):
    """Pie chart: total prompt vs completion tokens across all runs."""
    if not _HAS_MPL:
        print("[!] matplotlib not available")
        return

    prompt_total = sum(
        r['token_usage'].get('prompt_tokens', 0)
        for r in runs if r.get('token_usage')
    )
    comp_total = sum(
        r['token_usage'].get('completion_tokens', 0)
        for r in runs if r.get('token_usage')
    )

    if not prompt_total and not comp_total:
        print("[!] No token data to plot")
        return

    fig, ax = plt.subplots(figsize=(5, 5))
    ax.pie(
        [prompt_total, comp_total],
        labels=[f"Prompt\n{prompt_total:,}", f"Completion\n{comp_total:,}"],
        autopct='%1.1f%%',
        colors=['#4A90D9', '#E87040'],
        startangle=90,
        wedgeprops={"edgecolor": "white", "linewidth": 1.5}
    )
    ax.set_title("Token Usage — All Runs", fontsize=13, fontweight='bold', pad=14)
    plt.tight_layout()
    plt.show()

def plot_latency(runs: list):
    """Histogram of latency distribution across all runs."""
    if not _HAS_MPL:
        print("[!] matplotlib not available")
        return

    lats = [r['latency_ms'] for r in runs if r.get('latency_ms') is not None]
    if not lats:
        print("[!] No latency data to plot")
        return

    fig, ax = plt.subplots(figsize=(6, 4))
    ax.hist(lats, bins=max(5, len(lats) // 3), color='#4A90D9',
            edgecolor='white', linewidth=0.8)
    ax.axvline(_mean(lats), color='#E87040', linewidth=1.5,
               linestyle='--', label=f"mean={_mean(lats):.0f}ms")
    ax.set_xlabel("Latency (ms)")
    ax.set_ylabel("Run count")
    ax.set_title("Latency Distribution", fontsize=13, fontweight='bold')
    ax.legend()
    plt.tight_layout()
    plt.show()

# ══════════════════════════════════════════════════════════════════════════════
# PYTHONISTA UI  — TableView for browsing runs
# ══════════════════════════════════════════════════════════════════════════════
class RunTableDelegate(ui.ListDataSource if _PYTHONISTA else object):
    """
    Feeds runs into a Pythonista TableView.
    Each row: timestamp | model | verdict snippet.
    Tap a row to print the full record to console.
    """
    def __init__(self, runs):
        self.runs  = runs
        self.items = [
            f"{r.get('timestamp','?')[:19]}  {(r.get('model') or 'unknown'):<20}  "
            f"{(r.get('run_label') or '')}"
            for r in runs
        ]

    def tableview_did_select(self, tableview, section, row):
        tableview.selected_row = -1
        record = self.runs[row]
        print(f"\n{'─'*50}")
        print(json.dumps(record, indent=2, ensure_ascii=False))
        print(f"{'─'*50}\n")


def show_runs_ui(runs: list):
    """
    Open a Pythonista native TableView listing all runs.
    Tap any row to dump its full JSON to the console.
    Only available in Pythonista.
    """
    if not _PYTHONISTA:
        print("[!] ui module only available in Pythonista")
        return
    if not runs:
        print("[!] No runs to display")
        return

    v              = ui.TableView()
    v.name         = f"Run Log — {len(runs)} records"
    v.data_source  = RunTableDelegate(runs)
    v.delegate     = v.data_source
    v.present('sheet')

# ══════════════════════════════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":
    if _PYTHONISTA:
        console.clear()

    print("LLM Run Logger — Behavioral Capture Toolkit\n")

    # ── Demo run ──────────────────────────────────────────────────────────────
    with TimedRun() as t:
        fake_response = "The capital of France is Paris."
        time.sleep(0.04)

    log_run(
        prompt              = "What is the capital of France?",
        response            = fake_response,
        system_instructions = "Answer concisely.",
        model               = "claude-sonnet-4-20250514",
        temperature         = 0.7,
        token_usage         = {"prompt_tokens": 18, "completion_tokens": 9, "total_tokens": 27},
        response_id         = "msg_demo_001",
        latency_ms          = t.elapsed_ms,
        run_label           = "demo-baseline",
        verbose             = True,
    )

    # ── Integrity check ───────────────────────────────────────────────────────
    report = verify_log()
    print(f"\n[+] Integrity: {report['integrity']}  "
          f"(total={report['total']} ok={report['ok']} "
          f"tampered={len(report['tampered'])})")

    # ── Load + analyze ────────────────────────────────────────────────────────
    runs = load_runs()
    stats = analyze_stats(runs, export_csv=True)

    # ── Mutation scan ─────────────────────────────────────────────────────────
    mutations = find_mutations(runs)
    if mutations:
        print(f"[!] {len(mutations)} mutation(s) detected:")
        for m in mutations:
            print(f"    {m['input_hash'][:12]}…  "
                  f"{m['baseline_ts'][:19]} → {m['mutation_ts'][:19]}")
    else:
        print("[+] No mutations detected")

    # ── Plots (comment out if running headless) ───────────────────────────────
    plot_token_usage(runs)
    plot_latency(runs)

    # ── Pythonista UI browser (comment out if not needed) ─────────────────────
    # show_runs_ui(runs)
