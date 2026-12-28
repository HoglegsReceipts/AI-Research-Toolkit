[All tools](../SCRIPT_INDEX.md) · T10 · Starter · [Source](../inwalls/inspect_text.py)

# Encoded sample inspector

**Can I describe an encoded sample without copying the values into a report?**

Reads JSON field names from compact token-shaped input or measures decoded base64 bytes locally.

## Reproduce

Use Python 3.11+ with [requirements](../requirements.txt). From the checkout root run

```sh
python -m inwalls.inspect_text examples/claims.txt
```

The synthetic token has a sub field and no signature. With examples/blob.txt the decoded length is 5.

## Interpretation

No signature verification. Never use this output for authorization. Field names can themselves be sensitive.

## Change one thing

Compare a malformed sample with an empty one and examine the validation errors.
