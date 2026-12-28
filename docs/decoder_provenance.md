[All tools](../SCRIPT_INDEX.md) · T15 · Advanced · [Source](../inwalls/decoder_provenance.py)

# Decoder receipt lab

**Can a local experiment distinguish an altered fixture from an intact receipt?**

Uses throwaway keys and authenticated synthetic fixtures to test signed stage receipts and run binding.

## Reproduce

Use Python 3.11+ with [requirements](../requirements.txt). From the checkout root run

```sh
python -m inwalls.decoder_provenance --self-test
```

Eight checks pass. Try --demo to inspect a fresh receipt with random identifiers.

## Interpretation

Keys are local to a demonstration. The receipts make no claims about a remote provider or the truth of its output.

## Change one thing

Group the unit tests by the field each one checks.
