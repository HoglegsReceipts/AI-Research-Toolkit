# Data boundaries

All entry points run independently from the checkout with `python -m inwalls.NAME`. No shared database or daemon is required. See [the index](SCRIPT_INDEX.md) for the exact parameters.

| Boundary | Input | Output |
|---|---|---|
| Capture | UTF-8 prompt and response files | Append-only usage of a local JSONL file, one object per pair |
| Comparison | Two text files | JSON including metrics and a unified patch |
| Observation | Text or a transcript | Run directory with Markdown, JSON and applicable SVG plots |
| Timeline | Event JSONL plus existing traffic metadata | One aggregate JSON object per marker |
| File review | A file or a directory of copies | JSON, per-case folders or extracted paragraphs |
| Local trace | Synthetic streamed responses | Matched request and response digests plus experiment conditions |

## Trace lab

[self_test.py](inwalls/trace/self_test.py) starts a temporary mock and coordinates three components. [trace_runner.py](inwalls/trace/trace_runner.py) randomizes a seeded schedule and records client observations. [trace_proxy.py](inwalls/trace/trace_proxy.py) forwards to a loopback origin and records byte counts and digests. [trace_analyze.py](inwalls/trace/trace_analyze.py) joins by request identifier and reports missing pairs or conflicting observations. The fixture deletes its temporary directory after the test.

## Formats and clocks

Timeline input accepts epoch_ms, ts_epoch_ms or an ISO ts with an explicit UTC offset. A status code and latency_ms are optional traffic fields. The sample pairs [events](examples/events.jsonl) with [traffic](examples/traffic.jsonl). Missing latency contributes no slow event. Hashes identify exact bytes or a documented serialization. Word offsets, character positions and byte offsets cannot be used interchangeably.
