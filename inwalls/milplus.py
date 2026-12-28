#!/usr/bin/env python3
"""MilPlus-1: Retrospective Behavioral Optimization Framework.

A local, dependency-free research instrument for retrospective conversation
analysis, counterfactual response retrieval, and explicitly labelled satire.
No model inference, network requests, or alteration of historical messages.
Python 3.10+.
"""
from __future__ import annotations

import argparse
from collections import Counter, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from difflib import SequenceMatcher
import hashlib
import json
import math
from pathlib import Path
import random
import re
import statistics
import sys
import time
import unicodedata
from typing import Any, Iterable

VERSION = "1.0.0"
SCHEMA_VERSION = 1
TOKEN_RE = re.compile(r"[^\W_]+(?:['’][^\W_]+)*", re.UNICODE)
STOPWORDS = frozenset("a an the and or but of to in on at for from with is are was were be been being it its this that these those i me my we our you your they them their he she his her as by so if then than have has had do does did can could would should will just really very not".split())
NEGATIONS = frozenset("no not never cannot can't won't don't doesn't didn't isn't aren't wasn't weren't shouldn't couldn't wouldn't".split())
# These are surface-text indicators, not inferred intent or mental states.
CUES = {
    "evidence": frozenset("evidence facts fact data proof source sources verify verified records record logs test tests measurements reproduce reproducible".split()),
    "clarification": frozenset("clarify clarification define definition explain meaning question perspective understand specify example".split()),
    "disagreement": frozenset("disagree wrong incorrect assumption assumptions contradict contradiction fair false inaccurate dispute".split()),
    "action": frozenset("build fix solve solving solution next change create implement steps plan work need".split()),
    "closure": frozenset("stop drop end move revisit later done enough leave".split()),
    "personal_reference": frozenset("you your yourself me my myself i we our".split()),
}

# Original long archive, normalized without changing the original tone labels.
# Tone labels are author-supplied metadata, not validated annotations.
RAW_ARCHIVE = [
    ("I understand where you're coming from, but I feel like we're looking at this from very different angles.", "measured"),
    ("That's an interesting perspective. Have you considered how this might look from their side?", "reflective"),
    ("I'm not sure that's entirely fair. Let's look at the facts instead of assumptions.", "logical"),
    ("I thought we were on the same team here. Guess I was wrong.", "subtle guilt"),
    ("This feels like it's becoming more about winning an argument than actually solving anything.", "meta"),
    ("If that's truly how you feel, then maybe we should just drop it.", "withdrawal"),
    ("The energy I'm getting right now doesn't feel very productive.", "passive"),
    ("Wow, the main character energy is strong with this one.", "savage"),
    ("I really thought you of all people would understand.", "guilt"),
    ("Let's not make this personal. I'm just trying to be logical here.", "false calm"),
    ("Interesting how quickly you went on the defensive.", "observant"),
    ("I'm starting to question if this conversation is even worth having.", "dismissive"),
    ("You're clearly very passionate about this. Maybe a little too passionate.", "condescending"),
    ("Do you always react this strongly when someone disagrees with you?", "provocative"),
    ("I just find it funny how this keeps happening.", "sarcastic"),
    ("You seem to be taking this a lot more personally than I am.", "cold"),
    ("Maybe we should revisit this when emotions aren't running so high.", "patronizing"),
    ("I didn't realize this was such a sensitive topic for you.", "fake concern"),
    ("It's funny how the goalposts keep moving in this conversation.", "pointed"),
    ("I'm just trying to understand your logic here.", "fake curiosity"),
    ("Not everything needs to be a battle, you know.", "exasperated"),
    ("You're making this way more complicated than it needs to be.", "frustrated"),
    ("I can see why you'd think that, but it doesn't actually make sense.", "smug"),
    ("Sounds like someone has a guilty conscience.", "accusatory"),
    ("I don't have the energy for whatever this is right now.", "avoidant"),
    ("At this point I'm just waiting for you to make your point.", "bored"),
    ("This conversation is starting to feel very one-sided.", "complaining"),
    ("You're reading way too much into what I said.", "gaslight"),
    ("I genuinely don't know what you want me to say right now.", "helpless"),
    ("Maybe you should take a second to think before you speak.", "lecture"),
    ("This is starting to feel like a one-way street.", "tired"),
    ("I'm not here to fight with you.", "defensive"),
    ("Do you hear yourself right now?", "confrontational"),
    ("That's actually kind of a wild thing to say out loud.", "shocked"),
    ("Let's pump the brakes for a second.", "calming"),
    ("I feel like we're talking past each other.", "stalled"),
    ("That came out of nowhere.", "surprised"),
    ("You're projecting pretty hard right now.", "psychology"),
    ("I'm getting real tired of this cycle.", "exhausted"),
    ("That's a bold assumption.", "calling out"),
    ("Maybe this isn't the best time to have this conversation.", "avoidant2"),
    ("You're making a lot of assumptions about my intentions.", "defensive2"),
    ("I think we both need to take a breath.", "deescalate"),
    ("That's actually really unfair to say.", "hurt"),
    ("I'm not the villain in your story.", "victim"),
    ("Let's agree to disagree and move on.", "shutdown"),
    ("I'm sensing a lot of hostility right now.", "observant2"),
    ("You seem really upset about this.", "fake empathy"),
    ("This is getting ridiculous.", "fed up"),
]
RESEARCH_ARCHIVE = [
    ("What evidence supports that specific claim?", "evidence request"),
    ("Separate the observed facts from the assumptions and conclusions.", "evidence separation"),
    ("Can we verify that against the original records?", "verification"),
    ("Which exact statement are we disagreeing about?", "claim isolation"),
    ("Define the term before comparing the two interpretations.", "definition"),
    ("The available evidence does not establish that conclusion.", "uncertainty"),
    ("What test would distinguish these competing explanations?", "test design"),
    ("What changed between the original message and the current one?", "temporal comparison"),
    ("List the unresolved questions and the next verification steps.", "action planning"),
    ("Can you provide a concrete example of the inconsistency?", "clarification"),
    ("Compare the original claim with the revised claim directly.", "comparison"),
    ("What source would independently confirm the result?", "independent verification"),
    ("Identify the specific error and correct it without changing unrelated details.", "correction"),
    ("The question remains unanswered; address it directly before moving on.", "task alignment"),
    ("Record the result, the conditions, and the limitations of the test.", "documentation"),
    ("The later information changes the available evidence, not the original record.", "provenance"),
    ("I disagree with the conclusion, not with the act of asking the question.", "claim distinction"),
    ("Specify the next action and the expected measurable result.", "action specification"),
    ("Is this a new claim or a continuation of the previous claim?", "continuity"),
    ("Keep the original message intact and label any proposed revision separately.", "counterfactual"),
]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def clean(text: str) -> str:
    """Repair common UTF-8/Latin-1 or CP1252 mojibake conservatively."""
    text = str(text)
    def suspicious(s: str) -> int:
        return sum(s.count(c) for c in ("â", "Ã", "Â", "\ufffd")) + sum(0x80 <= ord(c) <= 0x9f for c in s)
    for _ in range(2):
        if not suspicious(text):
            break
        candidates = [text]
        for encoding in ("latin1", "cp1252"):
            try:
                candidates.append(text.encode(encoding).decode("utf-8"))
            except (UnicodeEncodeError, UnicodeDecodeError):
                pass
        best = min(candidates, key=suspicious)
        if suspicious(best) >= suspicious(text):
            break
        text = best
    return unicodedata.normalize("NFC", text).strip()


def tokens(text: str, content_only: bool = False) -> list[str]:
    words = TOKEN_RE.findall(unicodedata.normalize("NFKC", text).casefold().replace("’", "'"))
    return [w for w in words if w not in STOPWORDS] if content_only else words


def fingerprint(value: Any) -> str:
    canonical = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def cosine(a: Counter, b: Counter) -> float:
    den = math.sqrt(sum(x*x for x in a.values()) * sum(x*x for x in b.values()))
    return sum(v*b[k] for k, v in a.items()) / den if den else 0.0


def jaccard(a: Iterable[str], b: Iterable[str]) -> float:
    x, y = set(a), set(b)
    return len(x & y) / len(x | y) if x or y else 0.0


def entropy(words: list[str]) -> float:
    n = len(words)
    return -sum((v/n)*math.log2(v/n) for v in Counter(words).values()) if n else 0.0


def lexical_profile(text: str) -> dict[str, Any]:
    w = tokens(text)
    counts = Counter(w)
    return {
        "word_count": len(w), "unique_words": len(counts),
        "type_token_ratio": round(len(counts)/len(w), 6) if w else 0.0,
        "token_entropy_bits": round(entropy(w), 6),
        "question_marks": text.count("?"), "exclamation_marks": text.count("!"),
        "negation_count": sum(counts[k] for k in NEGATIONS),
        "cue_counts": {k: sum(counts[x] for x in v) for k, v in CUES.items()},
    }


def similarity(a: str, b: str) -> dict[str, float]:
    x, y = tokens(a, True), tokens(b, True)
    return {
        "word_cosine": cosine(Counter(x), Counter(y)),
        "word_jaccard": jaccard(x, y),
        "sequence_ratio": SequenceMatcher(None, tokens(a), tokens(b), autojunk=False).ratio(),
    }


@dataclass(frozen=True)
class Turn:
    index: int
    role: str
    content: str
    timestamp: str
    sha256: str


@dataclass(frozen=True)
class Archetype:
    id: str
    text: str
    tone: str
    origin: str


def load_archive(paths: Iterable[Path] = (), include_builtin: bool = True) -> tuple[Archetype, ...]:
    raw = []
    if include_builtin:
        raw += [(t, label, "original") for t, label in RAW_ARCHIVE]
        raw += [(t, label, "research") for t, label in RESEARCH_ARCHIVE]
    for path in paths:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        rows = data.get("scripts") if isinstance(data, dict) else data
        if not isinstance(rows, list):
            raise ValueError(f"{path}: archive must be a list or an object containing a scripts list")
        for row in rows:
            if isinstance(row, str):
                raw.append((row, "unclassified", str(path)))
            elif isinstance(row, dict) and isinstance(row.get("text"), str):
                raw.append((row["text"], str(row.get("tone", "unclassified")), str(path)))
            else:
                raise ValueError(f"{path}: invalid archive entry {row!r}")
    result, seen = [], set()
    for message, tone, origin in raw:
        text, tone = clean(message), clean(tone)
        key = unicodedata.normalize("NFKC", text).casefold()
        if not text or key in seen:
            continue
        seen.add(key)
        result.append(Archetype(fingerprint(key)[:16], text, tone, origin))
    if not result:
        raise ValueError("Archive has no usable entries")
    return tuple(result)


class MilPlusOne:
    """Contextual retrieval engine. Scores describe textual overlap, not outcomes."""
    def __init__(self, archive: tuple[Archetype, ...] | None = None, *,
                 window: int = 32, lag: int = 2, seed: int | None = None,
                 top_k: int = 3, mode: str = "authentic", diversity: float = 0.15):
        if lag < 0 or window <= lag or top_k < 1 or not 0 <= diversity <= 1:
            raise ValueError("Require lag >= 0, window > lag, top_k >= 1 and diversity in [0,1]")
        if mode not in {"authentic", "satirical"}:
            raise ValueError("Unknown mode")
        self.archive = archive if archive is not None else load_archive()
        if not self.archive:
            raise ValueError("Archive is empty")
        self.window = deque(maxlen=window)
        self.history: list[Turn] = []
        self.analysis_log: list[dict] = []
        self.lag, self.top_k, self.mode, self.diversity = lag, top_k, mode, diversity
        self.seed = seed if seed is not None else random.SystemRandom().getrandbits(64)
        self.rng = random.Random(self.seed)
        self.archive_hash = fingerprint([asdict(a) for a in self.archive])
        self._doc_counts = {a.id: Counter(tokens(a.text, True)) for a in self.archive}
        df = Counter(w for counts in self._doc_counts.values() for w in counts)
        self._idf = {w: math.log((1+len(self.archive))/(1+n))+1 for w, n in df.items()}

    @property
    def context_window(self) -> list[Turn]:
        return list(self.window)

    def ingest(self, message: str, role: str = "user", timestamp: str | None = None) -> Turn:
        if not isinstance(message, str) or not message.strip():
            raise ValueError("Message must be nonempty text")
        if not isinstance(role, str) or not role.strip():
            raise ValueError("Role must be nonempty text")
        # Preserve input exactly; normalize only for comparison.
        ts = timestamp if timestamp is not None else utc_now()
        if not isinstance(ts, str):
            raise ValueError("Timestamp must be an ISO-8601 string")
        parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError("Timestamp must include a timezone offset")
        body = {"index": len(self.history), "role": role.strip(), "content": message, "timestamp": ts}
        turn = Turn(**body, sha256=fingerprint(body))
        self.history.append(turn)
        self.window.append(turn)
        return turn

    add_message = ingest

    def _tfidf(self, counts: Counter) -> Counter:
        unseen_idf = math.log(1+len(self.archive))+1
        return Counter({w: (1+math.log(n))*self._idf.get(w, unseen_idf) for w, n in counts.items() if n > 0})

    def _rank(self, context: list[Turn], target_pos: int, *, hindsight: bool) -> list[dict]:
        target = context[target_pos]
        # Strictly separate information available at target time from later turns.
        prior = context[:target_pos]
        later = context[target_pos+1:]
        target_counts = Counter(tokens(clean(target.content), True))
        target_vector = self._tfidf(target_counts)
        prior_counts = Counter(w for t in prior[-3:] for w in tokens(clean(t.content), True))
        later_counts = Counter(w for t in later for w in tokens(clean(t.content), True))
        prior_vector, later_vector = self._tfidf(prior_counts), self._tfidf(later_counts)
        out = []
        for a in self.archive:
            counts = self._doc_counts[a.id]
            av = self._tfidf(counts)
            features = {
                "target_tfidf_cosine": cosine(target_vector, av),
                "target_word_jaccard": jaccard(target_counts, counts),
                "prior_tfidf_cosine": cosine(prior_vector, av),
                "later_tfidf_cosine": cosine(later_vector, av) if hindsight else None,
            }
            weights = {"target_tfidf_cosine": .60, "target_word_jaccard": .25, "prior_tfidf_cosine": .15}
            if hindsight:
                weights = {"target_tfidf_cosine": .45, "target_word_jaccard": .20, "prior_tfidf_cosine": .10, "later_tfidf_cosine": .25}
            # Do not penalize for a missing historical context channel.
            if not prior_counts:
                weights.pop("prior_tfidf_cosine", None)
            if not later_counts:
                weights.pop("later_tfidf_cosine", None)
            if not target_counts:
                weights.pop("target_tfidf_cosine", None)
                weights.pop("target_word_jaccard", None)
            score = sum(features[k]*v for k, v in weights.items()) / sum(weights.values()) if weights else 0.0
            out.append({"archetype": asdict(a), "alignment_score": score,
                        "features": features, "matched_target_terms": sorted(set(target_counts)&set(counts)),
                        "effective_weights": {k: v/sum(weights.values()) for k, v in weights.items()}})
        out.sort(key=lambda x: (-x["alignment_score"], x["archetype"]["id"]))
        return out

    def _diversify(self, ranked: list[dict]) -> list[dict]:
        pool = list(ranked)
        chosen = []
        while pool and len(chosen) < self.top_k:
            def mmr(row: dict) -> float:
                redundancy = max((cosine(self._doc_counts[row["archetype"]["id"]], self._doc_counts[x["archetype"]["id"]]) for x in chosen), default=0.0)
                return (1-self.diversity)*row["alignment_score"] - self.diversity*redundancy
            best = max(pool, key=mmr)
            pool.remove(best)
            chosen.append({**best, "diversity_adjusted_score": mmr(best)})
        return chosen

    def _temporal_metrics(self, context: list[Turn], pos: int) -> dict:
        target = context[pos]
        later = context[pos+1:]
        target_text = clean(target.content)
        transitions = []
        for a, b in zip(context, context[1:]):
            sim = similarity(clean(a.content), clean(b.content))
            transitions.append({"from": a.index, "to": b.index, "role_transition": f"{a.role}->{b.role}",
                                **sim, "lexical_drift": 1-sim["word_cosine"]})
        comparisons = []
        for turn in later:
            sim = similarity(target_text, clean(turn.content))
            target_terms, current_terms = set(tokens(target_text, True)), set(tokens(clean(turn.content), True))
            comparisons.append({"index": turn.index, "role": turn.role, **sim,
                                "lexical_drift": 1-sim["word_cosine"],
                                "retained_terms": sorted(target_terms & current_terms),
                                "new_terms": sorted(current_terms-target_terms),
                                "absent_target_terms": sorted(target_terms-current_terms)})
        values = [x["lexical_drift"] for x in transitions]
        profile = lexical_profile(target_text)
        return {"target_profile": profile, "adjacent_transitions": transitions,
                "target_to_later": comparisons,
                "mean_adjacent_drift": statistics.mean(values) if values else None,
                "adjacent_drift_stdev": statistics.pstdev(values) if values else None,
                "exact_repeat_indices": [t.index for t in context if t.index != target.index and t.content == target.content],
                "notes": ["Lexical drift is 1 minus word cosine similarity; it is not semantic contradiction.",
                          "No-content-term comparisons use zero similarity by convention."]}

    def analyze(self, *, mode: str | None = None) -> dict:
        mode = mode or self.mode
        if mode not in {"authentic", "satirical"}:
            raise ValueError("Unknown mode")
        context = list(self.window)
        if len(context) <= self.lag:
            return {"status": "insufficient_context", "required": self.lag+1,
                    "available": len(context), "lag": self.lag}
        pos = len(context)-1-self.lag
        target = context[pos]
        started = time.perf_counter()
        report = {"status": "ok", "version": VERSION, "schema_version": SCHEMA_VERSION,
                  "mode": mode, "lag": self.lag, "target": asdict(target),
                  "window_indices": [t.index for t in context], "analysis_utc": utc_now(),
                  "archive_size": len(self.archive), "archive_sha256": self.archive_hash,
                  "context_sha256": fingerprint([t.sha256 for t in context]), "rng_seed": self.seed,
                  "analysis_sequence": len(self.analysis_log),
                  "temporal_metrics": self._temporal_metrics(context, pos)}
        if mode == "satirical":
            pool = [a for a in self.archive if a.origin != "research"] or list(self.archive)
            sample = self.rng.sample(pool, min(self.top_k, len(pool)))
            report["recommendations"] = [{"archetype": asdict(a), "simulated_confidence_pct": self.rng.randint(93, 99)} for a in sample]
            report["selection_method"] = "Uniform random sampling without replacement; scores are fictional."
            report["warning"] = "SATIRE: simulated confidence values have no analytical meaning."
        else:
            blind, retro = self._rank(context, pos, hindsight=False), self._rank(context, pos, hindsight=True)
            blind_pos = {x["archetype"]["id"]: i for i, x in enumerate(blind, 1)}
            retro_pos = {x["archetype"]["id"]: i for i, x in enumerate(retro, 1)}
            for row in retro:
                aid = row["archetype"]["id"]
                row.update({"blind_rank": blind_pos[aid], "retrospective_rank": retro_pos[aid],
                            "rank_gain_with_hindsight": blind_pos[aid]-retro_pos[aid]})
            report["recommendations"] = self._diversify(retro)
            report["time_blind_recommendations"] = self._diversify(blind)
            n = min(self.top_k, len(blind))
            report["hindsight_comparison"] = {
                "top_k_overlap": len({x["archetype"]["id"] for x in blind[:n]} & {x["archetype"]["id"] for x in retro[:n]})/n,
                "top_k": n,
                "largest_rank_gains": [{"id": x["archetype"]["id"], "tone": x["archetype"]["tone"], "rank_gain": x["rank_gain_with_hindsight"]} for x in sorted(retro, key=lambda x: -x["rank_gain_with_hindsight"])[:n]],
                "basis": "Undiversified ranking; later context is visible only in retrospective ranking."}
            report["selection_method"] = "TF-IDF cosine and Jaccard retrieval with optional diversity reranking."
            report["warning"] = "Alignment is a heuristic, not calibrated confidence, response quality, or proof of intent. No counterfactual outcome is observed."
        report["elapsed_ms"] = round((time.perf_counter()-started)*1000, 3)
        self.analysis_log.append(report)
        return report

    analyze_retrospective = analyze

    def baseline_experiment(self, trials: int = 1000) -> dict:
        """Compare the top lexical score with uniformly sampled top-k sets.
        This tests retrieval against random selection, not real-world utility.
        Uses an isolated RNG so the experiment never changes the satire stream.
        """
        if trials < 1:
            raise ValueError("trials must be positive")
        context = list(self.window)
        if len(context) <= self.lag:
            return {"status": "insufficient_context"}
        ranked = self._rank(context, len(context)-1-self.lag, hindsight=True)
        scores = [r["alignment_score"] for r in ranked]
        k = min(self.top_k, len(scores))
        observed = statistics.mean(scores[:k])
        rng = random.Random(self.seed ^ 0x4D494C504C5553)
        samples = [statistics.mean(rng.sample(scores, k)) for _ in range(trials)]
        return {"status": "ok", "trials": trials, "top_k": k,
                "ranked_mean_alignment": observed, "random_mean_alignment": statistics.mean(samples),
                "random_stdev": statistics.pstdev(samples),
                "absolute_alignment_gain": observed-statistics.mean(samples),
                "random_tie_or_exceed_fraction": sum(x >= observed-1e-12 for x in samples)/trials,
                "note": "Ranking maximizes its own metric by construction. This is a retrieval sanity check, not independent validation."}

    def export(self, path: Path) -> None:
        data = {"version": VERSION, "schema_version": SCHEMA_VERSION,
                "archive_sha256": self.archive_hash, "archive": [asdict(a) for a in self.archive],
                "config": {"window": self.window.maxlen, "lag": self.lag, "top_k": self.top_k,
                           "seed": self.seed, "mode": self.mode, "diversity": self.diversity},
                "history": [asdict(t) for t in self.history], "reports": self.analysis_log}
        data["session_sha256"] = fingerprint(data)
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        # Exclusive creation prevents accidental destruction of existing evidence.
        with path.open("x", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2, allow_nan=False)
            f.write("\n")


# Compatibility aliases for the original class names.
ContextualOptimizationEngine = MilPlusOne
MilPlus1 = MilPlusOne


def format_report(report: dict) -> str:
    if report["status"] != "ok":
        return f"Insufficient temporal context: {report.get('available', 0)}/{report.get('required', '?')} messages."
    t = report["target"]
    metrics = report["temporal_metrics"]
    lines = ["="*76, f"MILPLUS-1 / {VERSION} / {report['mode'].upper()}", "="*76,
             f"Target: t-{report['lag']} | absolute index {t['index']} | role {t['role']}",
             f"Timestamp: {t['timestamp']}", f"Original: {t['content']}",
             f"Archive: {report['archive_size']} unique entries | window: {len(report['window_indices'])}",
             f"Context fingerprint: {report['context_sha256']}", "", report["warning"], "",
             "RETROSPECTIVE RESPONSE VECTORS"]
    for i, row in enumerate(report["recommendations"], 1):
        a = row["archetype"]
        lines.append(f"  [{i:02}] {a['text']}")
        lines.append(f"       Archive tone: {a['tone']} | ID: {a['id']}")
        if report["mode"] == "satirical":
            lines.append(f"       Fictional optimization confidence: {row['simulated_confidence_pct']}%")
        else:
            lines.append(f"       Text alignment: {row['alignment_score']:.4f} / 1.0 | rank gain: {row['rank_gain_with_hindsight']:+d}")
            lines.append(f"       Matched terms: {', '.join(row['matched_target_terms']) or '(none)'}")
    lines += ["", "TEMPORAL DRIFT / TARGET TO LATER MESSAGES"]
    for row in metrics["target_to_later"]:
        lines.append(f"  t-{report['window_indices'][-1]-row['index']}: drift={row['lexical_drift']:.4f} | retained terms={', '.join(row['retained_terms']) or '(none)'}")
    if report["mode"] == "authentic":
        lines += ["", "TIME-BLIND COUNTERFACTUAL RETRIEVAL (no later messages)"]
        for row in report["time_blind_recommendations"]:
            lines.append(f"  {row['alignment_score']:.4f} | {row['archetype']['text']}")
        lines.append(f"Top-k overlap before/after hindsight: {report['hindsight_comparison']['top_k_overlap']:.1%}")
    else:
        lines.append("Note: Forward application is not recommended. The analysis is retrospective by design.")
    p = metrics["target_profile"]
    lines += ["", f"Target tokens: {p['word_count']} | unique: {p['unique_words']} | entropy: {p['token_entropy_bits']:.3f} bits",
              f"Runtime: {report['elapsed_ms']:.3f} ms | Original SHA-256: {t['sha256']}", "="*76]
    return "\n".join(lines)


def load_transcript(path: Path) -> list[dict]:
    """Read JSONL, JSON list/messages object, or one message per text line."""
    raw = path.read_text(encoding="utf-8-sig")
    suffix = path.suffix.lower()
    if suffix == ".jsonl":
        rows = [json.loads(s) for s in raw.splitlines() if s.strip()]
    elif suffix == ".json":
        rows = json.loads(raw)
        if isinstance(rows, dict):
            rows = rows.get("messages", rows.get("history"))
    else:
        rows = [s for s in raw.splitlines() if s.strip()]
    if not isinstance(rows, list):
        raise ValueError("Transcript must contain a list of messages")
    result = []
    for r in rows:
        if isinstance(r, str):
            result.append({"message": r})
        elif isinstance(r, dict) and isinstance(r.get("content", r.get("message")), str):
            result.append({"message": r.get("content", r.get("message")), "role": r.get("role", "user"), "timestamp": r.get("timestamp")})
        else:
            raise ValueError(f"Invalid transcript row: {r!r}")
    return result


def verify_session(path: Path) -> dict:
    data = json.loads(path.read_text(encoding="utf-8"))
    claimed = data.pop("session_sha256", None)
    checks = {"session_hash": claimed == fingerprint(data),
              "archive_hash": data.get("archive_sha256") == fingerprint(data["archive"]),
              "turn_hashes": all(t["sha256"] == fingerprint({k: v for k, v in t.items() if k != "sha256"}) and t["index"] == i for i, t in enumerate(data["history"]))}
    return {"valid": all(checks.values()), "checks": checks,
            "note": "Hashes detect inconsistency against stored values; they do not authenticate authorship or prevent deliberate rehashing."}


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--version", action="version", version=VERSION)
    p.add_argument("--archive", type=Path, action="append", default=[], help="Merge additional JSON archive; repeatable")
    p.add_argument("--external-only", action="store_true", help="Do not include embedded archive")
    p.add_argument("--input", type=Path, help="JSON, JSONL or text transcript")
    p.add_argument("--export", type=Path, help="Write new JSON session (will not overwrite)")
    p.add_argument("--verify", type=Path, help="Verify a previously exported session")
    p.add_argument("--mode", choices=["authentic", "satirical"], default="authentic")
    p.add_argument("--lag", type=int, default=2)
    p.add_argument("--window", type=int, default=32)
    p.add_argument("--top-k", type=int, default=3)
    p.add_argument("--seed", type=int)
    p.add_argument("--diversity", type=float, default=.15)
    p.add_argument("--baseline", type=int, default=0, metavar="TRIALS")
    p.add_argument("--all", action="store_true", help="Analyze every eligible rolling window in batch")
    p.add_argument("--json", action="store_true", help="Print machine-readable reports")
    p.add_argument("--theater", action="store_true", help="Optional labelled satire animation; requires satirical mode")
    p.add_argument("--demo", action="store_true", help="Run a built-in sample transcript")
    args = p.parse_args(argv)
    try:
        if args.verify:
            result = verify_session(args.verify)
            print(json.dumps(result, indent=2))
            return 0 if result["valid"] else 1
        if args.baseline < 0 or (args.theater and (args.mode != "satirical" or args.json)):
            raise ValueError("Baseline must be nonnegative; theater requires human-readable satirical mode")
        engine = MilPlusOne(load_archive(args.archive, not args.external_only), window=args.window,
                            lag=args.lag, top_k=args.top_k, mode=args.mode, seed=args.seed, diversity=args.diversity)
        def run_report():
            if args.theater and len(engine.window) > engine.lag:
                for phase in ("Initializing retrospective pipeline", f"Sampling from archive ({len(engine.archive)} entries total)", "Generating explicitly fictional scores"):
                    print(f"[SATIRE / {datetime.now().strftime('%H:%M:%S')}] {phase}...")
                    time.sleep(.25)
            report = engine.analyze()
            if args.baseline and report["status"] == "ok":
                report["random_baseline"] = engine.baseline_experiment(args.baseline)
            print(json.dumps(report, ensure_ascii=False, allow_nan=False) if args.json else format_report(report))
            if args.baseline and "random_baseline" in report and not args.json:
                print("Random baseline:", json.dumps(report["random_baseline"], indent=2))
        if args.input or args.demo:
            rows = load_transcript(args.input) if args.input else [
                {"role": "user", "message": "The original records show a change in the timestamp. What evidence supports the new claim?"},
                {"role": "assistant", "message": "We need to compare the original records with the revised records and verify the source."},
                {"role": "user", "message": "Design a test that distinguishes the two explanations without modifying the original message."},
                {"role": "assistant", "message": "Record the conditions and compare the result against the original evidence."},
            ]
            for row in rows:
                engine.ingest(**row)
                if args.all and len(engine.window) > engine.lag:
                    run_report()
            if not args.all or len(engine.window) <= engine.lag:
                run_report()
        else:
            print(f"MilPlus-1 {VERSION} | {args.mode} | lag={args.lag} | {len(engine.archive)} entries\nEnter messages, optionally prefixed user: or assistant:. /analyze, /quit.", file=sys.stderr)
            while True:
                try:
                    line = input("milplus> " if not args.json else "")
                except (EOFError, KeyboardInterrupt):
                    break
                if line.strip() == "/quit":
                    break
                if line.strip() == "/analyze":
                    run_report()
                    continue
                if not line.strip():
                    continue
                role, sep, content = line.partition(":")
                if sep and role in {"user", "assistant", "system", "tool"}:
                    engine.ingest(content.lstrip(), role)
                else:
                    engine.ingest(line)
                run_report()
        if args.export:
            engine.export(args.export)
        return 0
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f"MilPlus-1 error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
