[All tools](../SCRIPT_INDEX.md) · T16 · Advanced · [Source](../inwalls/trace/self_test.py)

# Streaming trace lab

**Can the receiver and the sender disagree about the same stream?**

Starts a local mock and proxy. The runner varies delay and temperature, then the analyzer joins byte digests by request ID.

## Reproduce

Use Python 3.11+ with [requirements](../requirements.txt). From the checkout root run

```sh
python -m inwalls.trace.self_test
```

Eight synthetic requests cover four conditions. The first comparison is clean. One altered digest triggers one mismatch.

## Interpretation

Requires loopback sockets. The fixture has no live inference service. Scheduling and timing are machine dependent.

## Change one thing

Read trace_runner.py, trace_proxy.py and trace_analyze.py to follow one trace ID across the three boundaries.
