# Tool index

Run from the repository root. Each guide links directly to its source.

| ID | Guide | Level | Research question |
|---|---|---|---|
| T01 | [Run ledger](docs/runs.md) | Starter | Can I detect an accidental edit after recording a response? |
| T02 | [Response comparison](docs/diff_engine.md) | Intermediate | How much can a one-word edit change an answer? |
| T03 | [LLM Observatory](docs/observatory.md) | Intermediate | Which turns should I inspect before reading a long transcript? |
| T04 | [MilPlus-1](docs/milplus.md) | Intermediate | How convincing can hindsight look when a tool has already seen later turns? |
| T05 | [Delimiter audit](docs/delimiters.md) | Starter | Did a token-like string repeat, and where? |
| T06 | [Unicode review](docs/unicode_check.md) | Intermediate | Why do similar-looking strings compare differently? |
| T07 | [Small file profile](docs/file_profile.md) | Intermediate | Which findings survive a change in how a file is decoded? |
| T08 | [Folder manifest](docs/manifest.md) | Starter | How can I compare two local copies without using iCloud paths? |
| T09 | [File triage](docs/triage.md) | Advanced | How do I inspect a file that might contain several layers of data? |
| T10 | [Encoded sample inspector](docs/inspect_text.md) | Starter | Can I describe an encoded sample without copying the values into a report? |
| T11 | [Word transcript inventory](docs/transcripts.md) | Advanced | Which documents repeat, and where did a candidate identifier appear? |
| T12 | [Manual event markers](docs/markers.md) | Starter | How do I record an observation without a mobile UI? |
| T13 | [Event window comparison](docs/correlate.md) | Intermediate | Which recorded requests fell just before a marker? |
| T14 | [Crash artifact comparison](docs/crash_compare.md) | Intermediate | Which identifiers and exception labels occur in both reports? |
| T15 | [Decoder receipt lab](docs/decoder_provenance.md) | Advanced | Can a local experiment distinguish an altered fixture from an intact receipt? |
| T16 | [Streaming trace lab](docs/trace.self_test.md) | Advanced | Can the receiver and the sender disagree about the same stream? |


## Recovered Library research tools

See the [Library-derived tool guide](library_tools/README.md) and [publication crosswalk](LIBRARY_IMPORT.md) for additional scripts, historical variants, dependencies, and provenance.
