[All tools](../SCRIPT_INDEX.md) · T09 · Advanced · [Source](../inwalls/triage.py)

# File triage

**How do I inspect a file that might contain several layers of data?**

Examines bounded nested structures, file signatures and optional image channels. Recovery requires an explicit flag.

## Reproduce

Use Python 3.11+ with [requirements](../requirements.txt). From the checkout root run

```sh
python -m inwalls.triage --self-test
```

The built-in suite reports 13 synthetic cases passed. For a file run python -m inwalls.triage examples/blob.txt -o results after creating results.

## Interpretation

Use an isolated environment for unknown inputs. A signature match alone cannot establish file origin or intent.

## Change one thing

Compare the encoded sample with a plain text file and review skipped nodes.
