import json
import hashlib
import os
import time
from datetime import datetime, timezone

# ══════════════════════════════════════════════════════════════════════════════
# CONFIG
# ══════════════════════════════════════════════════════════════════════════════
_DIR      = os.path.dirname(os.path.abspath(__file__))
LOG_FILE  = os.path.join(_DIR, 'runs.jsonl')
HASH_ALGO = 'sha256'

# ══════════════════════════════════════════════════════════════════════════════
# HASHING
# ══════════════════════════════════════════════════════════════════════════════
def _hash(data: str) -> str:
    """SHA-256 of a UTF-8 string."""
    return hashlib.sha256(data.encode('utf-8')).hexdigest()

def _hash_record(record: dict) -> str:
    """
    Canonical hash of the entire record — minus the record_hash field itself.
    Sorted keys so insertion order never changes the fingerprint.
    This is your tamper-evidence seal.
    """
    clean = {k: v for k, v in record.items() if k != 'record_hash'}
    canonical = json.dumps(clean, sort_keys=True, ensure_ascii=False)
    return _hash(canonical)

# ══════════════════════════════════════════════════════════════════════════════
# CORE LOGGER
# ══════════════════════════════════════════════════════════════════════════════
def log_run(
    prompt:              str,
    response:            str,
    system_instructions: str  = None,
    model:               str  = None,
    temperature:         float = None,
    token_usage:         dict  = None,   # {"prompt_tokens": N, "completion_tokens": N, "total_tokens": N}
    response_id:         str  = None,
    latency_ms:          float = None,   # milliseconds
    tool_calls:          list  = None,   # raw tool call objects if any
    run_label:           str  = None,    # optional human tag e.g. "baseline", "test-v2"
    log_file:            str  = None,
) -> dict:
    """
    Write one structured run record to runs.jsonl.
    Every field is optional except prompt + response.
    Returns the full record dict so callers can inspect or chain it.
    """

    # ── Build input fingerprint ───────────────────────────────────────────────
    # Hash covers prompt + system instructions so any change to either is detectable.
    input_blob = (prompt or "") + "||" + (system_instructions or "")
    input_hash  = _hash(input_blob)
    output_hash = _hash(response or "")

    # ── Assemble record ───────────────────────────────────────────────────────
    record = {
        # ── Identity & timing ────────────────────────────────────────────────
        "timestamp":            datetime.now(tz=timezone.utc).isoformat(),
        "run_label":            run_label,

        # ── Model config ─────────────────────────────────────────────────────
        "model":                model,
        "temperature":          temperature,

        # ── Content ──────────────────────────────────────────────────────────
        "system_instructions":  system_instructions,
        "prompt":               prompt,
        "response":             response,

        # ── API metadata ─────────────────────────────────────────────────────
        "response_id":          response_id,
        "token_usage":          token_usage or {},
        "latency_ms":           latency_ms,
        "tool_calls":           tool_calls or [],

        # ── Integrity fingerprints ────────────────────────────────────────────
        "input_hash":           input_hash,    # detects prompt/system drift
        "output_hash":          output_hash,   # detects output mutation
        "hash_algo":            HASH_ALGO,
    }

    # Whole-record seal — added last so it covers everything above
    record["record_hash"] = _hash_record(record)

    # ── Write ─────────────────────────────────────────────────────────────────
    target = log_file or LOG_FILE
    with open(target, 'a', encoding='utf-8') as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")

    return record


# ══════════════════════════════════════════════════════════════════════════════
# INTEGRITY VERIFIER
# ══════════════════════════════════════════════════════════════════════════════
def verify_log(log_file: str = None) -> dict:
    """
    Read every record in runs.jsonl and verify its record_hash.
    Returns a summary dict with any tampered or malformed lines flagged.

    Use this to prove a log hasn't been touched since it was written.
    """
    target  = log_file or LOG_FILE
    results = {
        "file":         target,
        "total":        0,
        "ok":           0,
        "tampered":     [],
        "malformed":    [],
        "verified_at":  datetime.now(tz=timezone.utc).isoformat(),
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
                        "line":     line_num,
                        "stored":   stored,
                        "expected": expected,
                        "snippet":  line[:80] + "…"
                    })
            except json.JSONDecodeError as e:
                results["malformed"].append({
                    "line":  line_num,
                    "error": str(e)
                })

    results["integrity"] = "CLEAN" if not results["tampered"] and not results["malformed"] else "COMPROMISED"
    return results


# ══════════════════════════════════════════════════════════════════════════════
# READER HELPERS  (feed into diff engine, drift detector, etc. later)
# ══════════════════════════════════════════════════════════════════════════════
def load_runs(log_file: str = None) -> list:
    """Return all valid records as a list of dicts. Skips malformed lines."""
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
    Filter a run list by any field value.
    Examples:
        filter_runs(runs, model="gpt-4o")
        filter_runs(runs, run_label="baseline")
        filter_runs(runs, temperature=0.0)
    """
    results = runs
    for key, val in kwargs.items():
        results = [r for r in results if r.get(key) == val]
    return results


def find_mutations(runs: list) -> list:
    """
    Group runs by input_hash. Within each group, flag any output_hash
    that differs from the first recorded response to that input.
    These are your output mutations — same input, different output.
    """
    groups    = {}
    mutations = []

    for r in runs:
        ih = r.get("input_hash")
        if not ih:
            continue
        if ih not in groups:
            groups[ih] = r   # first seen = baseline
        else:
            baseline = groups[ih]
            if r.get("output_hash") != baseline.get("output_hash"):
                mutations.append({
                    "input_hash":       ih,
                    "baseline_ts":      baseline.get("timestamp"),
                    "baseline_out":     baseline.get("output_hash"),
                    "mutation_ts":      r.get("timestamp"),
                    "mutation_out":     r.get("output_hash"),
                    "model":            r.get("model"),
                    "prompt_snippet":   (r.get("prompt") or "")[:120] + "…",
                })

    return mutations


# ══════════════════════════════════════════════════════════════════════════════
# LATENCY CONTEXT MANAGER  (convenience wrapper for timed runs)
# ══════════════════════════════════════════════════════════════════════════════
class TimedRun:
    """
    Usage:
        with TimedRun() as t:
            response = call_your_model(prompt)
        log_run(prompt, response, latency_ms=t.elapsed_ms)
    """
    def __enter__(self):
        self._start = time.perf_counter()
        return self

    def __exit__(self, *_):
        self.elapsed_ms = round((time.perf_counter() - self._start) * 1000, 2)


# ══════════════════════════════════════════════════════════════════════════════
# DEMO  (remove or gate behind __main__ in production)
# ══════════════════════════════════════════════════════════════════════════════
if __name__ == "__main__":

    # ── Simulate a run ────────────────────────────────────────────────────────
    with TimedRun() as t:
        # Replace this block with your actual model call
        fake_response = "The capital of France is Paris."
        time.sleep(0.05)   # simulate network

    record = log_run(
        prompt              = "What is the capital of France?",
        response            = fake_response,
        system_instructions = "You are a helpful assistant. Answer concisely.",
        model               = "claude-sonnet-4-20250514",
        temperature         = 0.7,
        token_usage         = {"prompt_tokens": 18, "completion_tokens": 9, "total_tokens": 27},
        response_id         = "msg_demo_001",
        latency_ms          = t.elapsed_ms,
        tool_calls          = [],
        run_label           = "demo-baseline",
    )

    print("[+] Run logged")
    print(f"    input_hash:   {record['input_hash'][:16]}…")
    print(f"    output_hash:  {record['output_hash'][:16]}…")
    print(f"    record_hash:  {record['record_hash'][:16]}…")
    print(f"    latency_ms:   {record['latency_ms']}")

    # ── Verify log integrity ──────────────────────────────────────────────────
    report = verify_log()
    print(f"\n[+] Integrity check: {report['integrity']}")
    print(f"    total={report['total']}  ok={report['ok']}  "
          f"tampered={len(report['tampered'])}  malformed={len(report['malformed'])}")

    # ── Mutation scan ─────────────────────────────────────────────────────────
    runs      = load_runs()
    mutations = find_mutations(runs)
    if mutations:
        print(f"\n[!] {len(mutations)} output mutation(s) detected:")
        for m in mutations:
            print(f"    input_hash={m['input_hash'][:12]}…  "
                  f"baseline={m['baseline_ts']}  mutation={m['mutation_ts']}")
    else:
        print("\n[+] No output mutations detected")
