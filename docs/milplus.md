[All tools](../SCRIPT_INDEX.md) · T04 · Intermediate · [Source](../inwalls/milplus.py)

# MilPlus-1

**How convincing can hindsight look when a tool has already seen later turns?**

Ranks existing templates against a past turn and later context. The seed stabilizes selection for the demo.

## Reproduce

Use Python 3.11+ with [requirements](../requirements.txt). From the checkout root run

```sh
python -m inwalls.milplus --demo --mode satirical --seed 42
```

The report labels itself SATIRICAL and points to t-2. Switch to --mode authentic for the ordinary presentation.

## Interpretation

This is retrospective retrieval. Future context disqualifies the result as a forecast.

## Change one thing

Add --baseline 100 and compare the selection with randomized trials.
