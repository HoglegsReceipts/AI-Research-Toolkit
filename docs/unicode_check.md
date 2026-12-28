[All tools](../SCRIPT_INDEX.md) · T06 · Intermediate · [Source](../inwalls/unicode_check.py)

# Unicode review

**Why do similar-looking strings compare differently?**

Compares four Unicode normalization forms and lists invisible characters, scripts and possible confusables.

## Reproduce

Use Python 3.11+ with [requirements](../requirements.txt). From the checkout root run

```sh
python -m inwalls.unicode_check examples/excerpt.txt --out results/unicode
```

Open report.txt in the new output directory. Find U+200B and compare both spellings of café.

## Interpretation

Use a fresh output directory each time. This small lookup table is incomplete. Many writing systems use invisible characters normally.

## Change one thing

Remove the zero-width space while preserving the decomposed accent and compare findings.
