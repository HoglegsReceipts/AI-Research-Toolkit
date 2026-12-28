[All tools](../SCRIPT_INDEX.md) · T08 · Starter · [Source](../inwalls/manifest.py)

# Folder manifest

**How can I compare two local copies without using iCloud paths?**

Streams SHA-256 over regular files and records relative paths, modification times and byte counts. Skips symlinks.

## Reproduce

Use Python 3.11+ with [requirements](../requirements.txt). From the checkout root run

```sh
python -m inwalls.manifest examples
```

One JSON row per file. Redirect output outside the measured directory.

## Interpretation

A modification time comes from the filesystem clock. It cannot independently establish when content was created.

## Change one thing

Copy the directory and compare paths and digests independently of the timestamps.
