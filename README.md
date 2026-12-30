# AI Research Toolkit

**Inwalls Research · Steven Townley · Desktop preview 0.1.0**

Sixteen local tools for comparing model responses, keeping research records and inspecting the files behind an observation.

[Tool index](SCRIPT_INDEX.md) · [Methods](METHODOLOGY.md) · [Architecture](ARCHITECTURE.md) · [Source history](docs/provenance.md) · [Citation](CITATION.cff)

New to text analysis? Try the [AI Newcomer Welcome Kit](https://github.com/HoglegsReceipts/AI-Newcomer-Welcome-Kit) for an offline visual experiment and guided exercises.

## One word changes the result

From the checkout root, use Python 3.11 or newer. This first command uses the standard library.

```sh
python -m inwalls.diff_engine examples/a.txt examples/b.txt
```

| Record | Text |
|---|---|
| A | The instrument recorded **three** samples. |
| B | The instrument recorded **four** samples. |

The comparator reports **0.165772** drift and labels it **LOW**. The sample count still changed. Read the unified patch alongside the score. This is why the toolkit keeps the underlying difference available.

## Choose a question

| I want to… | Start with | Check next |
|---|---|---|
| Compare two responses | [Run ledger](docs/runs.md) | [Diff engine](docs/diff_engine.md) |
| Locate an unusual turn | [Observatory](docs/observatory.md) | [Delimiter audit](docs/delimiters.md) |
| Inspect text that looks identical | [Unicode review](docs/unicode_check.md) | [File profile](docs/file_profile.md) |
| Compare local evidence | [Manifest](docs/manifest.md) | [Word inventory](docs/transcripts.md) |
| Relate a crash to a recorded event | [Markers](docs/markers.md) | [Time windows](docs/correlate.md) |
| Reproduce a known mismatch | [Streaming trace lab](docs/trace.self_test.md) | [Receipt lab](docs/decoder_provenance.md) |

## Install and verify

Create a virtual environment with `python -m venv .venv`. Activate with `source .venv/bin/activate` on macOS or Linux, or `.\\.venv\\Scripts\\Activate.ps1` in Windows PowerShell.

```sh
python -m pip install .
python -m unittest discover -s tests
python -m inwalls.trace.self_test
```

Keep the checkout for examples and tests. The trace lab runs eight synthetic local requests in four conditions, checks a clean join, changes one stored digest and checks that the analyzer flags the exact mismatch. It needs loopback sockets. No API key or paid inference is involved.

## Keep the evidence separate

Use working copies. The run ledger stores the full prompt and response. File and transcript reports can contain identifying text. The examples are synthetic. Keep private material outside the checkout and read [handling guidance](SECURITY.md) before inspecting documents.

Built from Steven Townley’s Python and Pythonista collection with ChatGPT (OpenAI) assistance in refactoring, reconstruction, implementation, documentation and testing. [Changes](CHANGELOG.md) · [Contribute](CONTRIBUTING.md) · [MIT](LICENSE)

For an experiment in hindsight, try `python -m inwalls.milplus --demo --mode satirical --seed 42`.


## Recovered Library research tools

See the [Library-derived tool guide](library_tools/README.md) and [publication crosswalk](LIBRARY_IMPORT.md) for additional scripts, historical variants, dependencies, and provenance.

---

> “Some of the tools that helped us discover the limitations of artificial intelligence also helped us discover the extent of our own potential.”
>
> — Inwalls Research
