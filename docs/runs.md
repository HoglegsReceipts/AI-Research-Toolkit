[All tools](../SCRIPT_INDEX.md) · T01 · Starter · [Source](../inwalls/runs.py)

# Run ledger

**Can I detect an accidental edit after recording a response?**

Appends the full prompt and response plus sorted JSON checksums, then reads back each record.

## Reproduce

Use Python 3.11+ with [requirements](../requirements.txt). From the checkout root run

```sh
python -m inwalls.runs results/runs.jsonl --append examples/prompt.txt examples/a.txt
```

On a fresh log, ok is 1. Run python -m inwalls.runs results/runs.jsonl to check it again.

## Interpretation

Plaintext logs contain the original text. An editor can recompute a checksum. Earlier input hashes used a different field separator.

## Change one thing

Change a word in a disposable copy and verify that its line number appears.
