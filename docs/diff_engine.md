[All tools](../SCRIPT_INDEX.md) · T02 · Intermediate · [Source](../inwalls/diff_engine.py)

# Response comparison

**How much can a one-word edit change an answer?**

Compares characters, token sets, entropy and sections. Preserves a unified patch alongside normalized metrics.

## Reproduce

Use Python 3.11+ with [requirements](../requirements.txt). From the checkout root run

```sh
python -m inwalls.diff_engine examples/a.txt examples/b.txt
```

The raw distance is 5 and the drift score is 0.165772. Read the patch for the factual change.

## Interpretation

The semantic_similarity field is a lexical proxy. A small edit can reverse the meaning. CLI inputs are capped at 6000 characters each.

## Change one thing

Change four to thirty and compare the patch and score.
