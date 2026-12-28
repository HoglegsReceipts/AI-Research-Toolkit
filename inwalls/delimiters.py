"""
LLM Output Artifact Analyzer (Pythonista-friendly)

What it does:
- Counts "<|...|>" control-style tokens and lists unique ones.
- Detects contiguous repeats.
- Reports repeat block locations.
- Extracts context windows.
- Flags scaffold/meta phrases.
- Attempts to detect telemetry-style JSON blocks.
- Finds ID / UUID-like patterns.
"""

import re
import json
from collections import Counter
from pathlib import Path

INPUT_FILE = "input.txt"
REPORT_FILE = "report.txt"

CONTEXT_CHARS = 350
MAX_CONTEXT_BLOCKS = 10

SCAFFOLD_PATTERNS = [
    r"\bto respond\b",
    r"\bresponse structure\b",
    r"\buse code_execution\b",
    r"\btool output\b",
    r"\bask back\b",
    r"\bsystem prompt\b",
    r"\bdeveloper message\b",
    r"\bpolicy\b",
    r"\bchain of thought\b",
    r"\bhidden\b",
    r"\binstructions?\b",
    r"\bclassification\b",
    r"\bthe user is\b",
]

CONTROL_TOKEN_RE = re.compile(r"<\|[^|>]{1,64}\|>")
ANGLE_TAG_RE = re.compile(r"<[^>]{1,100}>")

TELEMETRY_BLOCK_RE = re.compile(
    r"(?:<system_diag[^>{]{0,80}>\s*\{[\s\S]{0,4000}\})",
    re.IGNORECASE
)

ID_PATTERN_RE = re.compile(
    r"\[([a-zA-Z_]+:[0-9]+)\]"
    r"|"
    r"\b([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})\b",
    re.IGNORECASE,
)


def load_text(path: Path) -> str:
    raw = path.read_bytes()
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def compute_line_starts(text: str):
    starts = [0]
    for m in re.finditer(r"\n", text):
        starts.append(m.end())
    return starts


def char_index_to_line(line_starts, idx: int) -> int:
    lo, hi = 0, len(line_starts) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        if line_starts[mid] <= idx:
            lo = mid + 1
        else:
            hi = mid - 1
    return hi + 1


def find_contiguous_repeats(text: str, token: str):
    pattern = re.compile(r"(?:%s\s*){2,}" % re.escape(token))
    blocks = []
    for m in pattern.finditer(text):
        block = m.group(0)
        count = len(re.findall(re.escape(token), block))
        blocks.append({"start": m.start(), "end": m.end(), "count": count})
    return blocks


def extract_context(text: str, start: int, end: int, radius: int = CONTEXT_CHARS):
    a = max(0, start - radius)
    b = min(len(text), end + radius)
    snippet = text[a:b]
    return (
        "----- CONTEXT START -----\n"
        + snippet
        + "\n----- CONTEXT END -----\n"
        + f"(chars {a}..{b}, block {start}..{end})\n"
    )


def scaffold_score(text: str):
    matches = {}
    score = 0
    for pat in SCAFFOLD_PATTERNS:
        found = re.findall(pat, text, flags=re.IGNORECASE)
        if found:
            matches[pat] = len(found)
            score += len(found)
    return score, matches


def coerce_jsonish(block: str):
    return re.sub(r"(\b[a-zA-Z_][a-zA-Z0-9_]*\b)\s*:", r'"\1":', block)


def check_telemetry_block(block: str):
    findings = []
    errors = []
    data = None

    jsonish = coerce_jsonish(block)
    try:
        data = json.loads(jsonish)
        parse_ok = True
    except Exception as e:
        parse_ok = False
        errors.append(f"JSON parse failed: {e!r}")

    if not parse_ok or not isinstance(data, dict):
        return {
            "parse_ok": False,
            "errors": errors or ["Not a JSON object after coercion"],
            "findings": findings,
            "data": None,
        }

    def get_path(obj, path, default=None):
        cur = obj
        for key in path:
            if not isinstance(cur, dict) or key not in cur:
                return default
            cur = cur[key]
        return cur

    ram_used = get_path(data, ["usage", "ram_used"])
    ram_total = get_path(data, ["usage", "ram_total"])

    if ram_used and ram_total:
        try:
            if float(ram_used) > float(ram_total):
                findings.append("ram_used > ram_total (implausible).")
        except:
            findings.append("ram values not numeric.")

    return {
        "parse_ok": parse_ok,
        "errors": errors,
        "findings": findings,
        "data": data,
    }


def analyze_telemetry(text: str):
    results = []
    for m in TELEMETRY_BLOCK_RE.finditer(text):
        block = m.group(0)
        res = check_telemetry_block(block)
        results.append({"block": block, "result": res})
    return results


def analyze_ids_and_citations(text: str):
    id_counts = Counter()
    uuid_counts = Counter()
    for m in ID_PATTERN_RE.finditer(text):
        if m.group(1):
            id_counts[m.group(1)] += 1
        elif m.group(2):
            uuid_counts[m.group(2)] += 1
    return id_counts, uuid_counts


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Count control-like tokens in plain text")
    parser.add_argument("file", type=Path)
    in_path = parser.parse_args().file
    if not in_path.exists():
        raise SystemExit(f"Missing {in_path}")

    text = load_text(in_path)
    line_starts = compute_line_starts(text)

    control_tokens = CONTROL_TOKEN_RE.findall(text)
    control_counts = Counter(control_tokens)

    angle_tags = ANGLE_TAG_RE.findall(text)
    angle_tag_counts = Counter(angle_tags)

    full_score, full_matches = scaffold_score(text)
    head_score, head_matches = scaffold_score(text[:5000])

    telemetry_results = analyze_telemetry(text)
    id_counts, uuid_counts = analyze_ids_and_citations(text)

    report_lines = []
    report_lines.append("LLM OUTPUT ARTIFACT ANALYZER REPORT\n")
    report_lines.append(f"Total characters: {len(text)}")
    report_lines.append(f"Total lines: {text.count(chr(10)) + 1}\n")

    report_lines.append("1) CONTROL-STYLE TOKENS\n")
    report_lines.append(f"Total found: {len(control_tokens)}")
    report_lines.append(f"Unique found: {len(control_counts)}\n")

    for tok, ct in control_counts.most_common():
        report_lines.append(f"{ct:6d}  {tok}")

    report_lines.append("\n2) CONTIGUOUS REPEATS\n")
    for tok in control_counts:
        blocks = find_contiguous_repeats(text, tok)
        for b in blocks:
            line_no = char_index_to_line(line_starts, b["start"])
            report_lines.append(
                f"Token {tok} repeated {b['count']} times at line ~{line_no}"
            )
            report_lines.append(extract_context(text, b["start"], b["end"]))

    report_lines.append("\n3) ANGLE TAGS\n")
    report_lines.append(f"Total tag-like strings: {len(angle_tags)}")

    report_lines.append("\n4) SCAFFOLD SCORE\n")
    report_lines.append(f"Full text score: {full_score}")
    report_lines.append(f"Head score: {head_score}")

    report_lines.append("\n5) TELEMETRY BLOCKS\n")
    report_lines.append(f"Detected blocks: {len(telemetry_results)}")

    report_lines.append("\n6) ID / UUID PATTERNS\n")
    report_lines.append(f"Bracket IDs: {sum(id_counts.values())}")
    report_lines.append(f"UUID-like: {sum(uuid_counts.values())}")

    print("\n".join(report_lines))


if __name__ == "__main__":
    main()
