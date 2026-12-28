[All tools](../SCRIPT_INDEX.md) · T05 · Starter · [Source](../inwalls/delimiters.py)

# Delimiter audit

**Did a token-like string repeat, and where?**

Searches literal control-shaped strings, repeated spans, IDs and scaffold phrases with line context.

## Reproduce

Use Python 3.11+ with [requirements](../requirements.txt). From the checkout root run

```sh
python -m inwalls.delimiters examples/artifact.txt
```

The example reports two occurrences of one distinct string on line 1.

## Interpretation

A printed delimiter can be ordinary text. Context snippets may contain private material.

## Change one thing

Insert a space between the markers to separate count from adjacency.
