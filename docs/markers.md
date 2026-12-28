[All tools](../SCRIPT_INDEX.md) · T12 · Starter · [Source](../inwalls/markers.py)

# Manual event markers

**How do I record an observation without a mobile UI?**

Appends a UTC time, epoch milliseconds and a label to a local JSONL file.

## Reproduce

Use Python 3.11+ with [requirements](../requirements.txt). From the checkout root run

```sh
python -m inwalls.markers results/events.jsonl --label MARKER
```

Each invocation prints one record and appends it once.

## Interpretation

Manual timing includes reaction delay. This desktop edition has no access to iOS lifecycle notifications.

## Change one thing

Record two markers and calculate the gap in milliseconds.
