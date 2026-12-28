[All tools](../SCRIPT_INDEX.md) · T14 · Intermediate · [Source](../inwalls/crash_compare.py)

# Crash artifact comparison

**Which identifiers and exception labels occur in both reports?**

Reads text, IPS or plist files and compares pattern matches and counts by category.

## Reproduce

Use Python 3.11+ with [requirements](../requirements.txt). From the checkout root run

```sh
python -m inwalls.crash_compare examples/crash_a.txt examples/crash_b.txt
```

The sample shares EXC_BAD_ACCESS. The two bundle identifiers differ.

## Interpretation

Pattern matches can be incidental. Shared framework names cannot establish shared ownership or a common root cause.

## Change one thing

Add a labeled TeamIdentifier to only one copy and inspect a1_only.
