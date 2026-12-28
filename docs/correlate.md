[All tools](../SCRIPT_INDEX.md) · T13 · Intermediate · [Source](../inwalls/correlate.py)

# Event window comparison

**Which recorded requests fell just before a marker?**

Sorts existing traffic by time and counts server errors and delays over two seconds in an inclusive lookback window.

## Reproduce

Use Python 3.11+ with [requirements](../requirements.txt). From the checkout root run

```sh
python -m inwalls.correlate examples/events.jsonl examples/traffic.jsonl
```

The five-second example contains one request, one server error and one slow response. These describe the same row.

## Interpretation

Clocks must agree. Association in time cannot determine the cause of an event.

## Change one thing

Use --ms 6000 to include the earlier success. The later response remains excluded.
