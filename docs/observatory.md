[All tools](../SCRIPT_INDEX.md) · T03 · Intermediate · [Source](../inwalls/observatory.py)

# LLM Observatory

**Which turns should I inspect before reading a long transcript?**

Profiles surface features and exports a Markdown report, structured data and a heatline SVG. Run --help for the other modes.

## Reproduce

Use Python 3.11+ with [requirements](../requirements.txt). From the checkout root run

```sh
python -m inwalls.observatory heatline --input examples/turns.jsonl --out results/observatory
```

Look for heatline.svg in the new run directory. Compare the peaks to the original turns.

## Interpretation

Fingerprints cannot identify a model or explain routing. Reports can include excerpts. Desktop clipboard support varies.

## Change one thing

Run workbench on the same input and compare the vocabulary statistics.
