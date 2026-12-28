[All tools](../SCRIPT_INDEX.md) · T07 · Intermediate · [Source](../inwalls/file_profile.py)

# Small file profile

**Which findings survive a change in how a file is decoded?**

Collects byte digests and frequency, attempts text decoding and separates Office-derived observations from raw offsets.

## Reproduce

Use Python 3.11+ with [requirements](../requirements.txt). From the checkout root run

```sh
python -m inwalls.file_profile examples/excerpt.txt
```

Inspect hashes.sha256 and hidden_characters in the JSON. Positions are character offsets in a decoded view.

## Interpretation

The CLI accepts up to 1 MB. Guessed encodings and embedded patterns require review. Reports may include source text.

## Change one thing

Compare the byte length before and after NFC normalization.
