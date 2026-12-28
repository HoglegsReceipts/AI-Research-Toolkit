[All tools](../SCRIPT_INDEX.md) · T11 · Advanced · [Source](../inwalls/transcripts.py)

# Word transcript inventory

**Which documents repeat, and where did a candidate identifier appear?**

Walks a working folder, hashes documents and scans supported DOCX XML parts. Produces CSV indexes and paragraph extracts.

## Reproduce

Use Python 3.11+ with [requirements](../requirements.txt). From the checkout root run

```sh
python -m inwalls.transcripts examples
```

The examples folder contains no Word files, so the new TranscriptAudit directory starts with headers. The test creates a one-paragraph DOCX.

## Interpretation

Use copies. The output goes inside the chosen folder. Convert older DOC or RTF files separately. Time interpretations are candidates.

## Change one thing

Place two copies of a test document in a scratch folder and inspect DuplicateOf.
