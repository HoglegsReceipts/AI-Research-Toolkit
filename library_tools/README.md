# Library-derived research collection

These scripts are recovered research tools and historical variants, not replacements for the core repository tools. Some are experimental and have fixed-file workflows; use a disposable working copy. Python 3.11+ is recommended. Install only the optional dependencies required for the chosen script. Do not publish inputs, logs, report outputs, recovered artifacts, tokens, personal data or credentials. Use authorized local test material. Results are observational; heuristic flags, scores, and common identifiers do not establish causality or unauthorized access.

Each source was syntax-checked. The documented self-tests and recovery regression tests passed where dependencies were available. Optional dependencies and iOS-only interfaces were not exhaustively tested. Reconstructed sources are labeled, rather than presented as exact historical code.

| Script | Purpose | Provenance / changes |
|---|---|---|
| [`inwalls_behavior.py`](inwalls_behavior.py) | Response behavior metrics with optional local embeddings, sentiment, log probabilities and heat maps | inwalls_behavior.py. Source retained; syntax checked only. |
| [`word_audit.py`](word_audit.py) | Word transcript inventory and evidence hashes, without full TranscriptAudit rebuild | WordAudit.py. Source retained; syntax checked only. |
| [`last_hop_attestation.py`](last_hop_attestation.py) | Local signed last-hop attestation checks and regression cases | last_hop_attestation.py. Source retained; syntax checked only. |
| [`span_trace.py`](span_trace.py) | Boundary-level content provenance and HMAC trace verification | span_trace.py. Source retained; syntax checked only. |
| [`unicode_deep_dive.py`](unicode_deep_dive.py) | Forensic file, encoding, Unicode, entropy and embedded-data analysis | text 3.txt. Source retained; syntax checked only. |
| [`unicode_decoding_analyzer.py`](unicode_decoding_analyzer.py) | Alternative Unicode and artifact analyzer with decoded-text processing | Double check the names. .txt. Source retained; syntax checked only. |
| [`crash_compare_extended.py`](crash_compare_extended.py) | Alternate crash-log comparison with confidence heuristic and JSON report | Crash log comparison .txt. Source retained; heuristic scores are not probabilities; syntax checked only. |
| [`blob_decoder.py`](blob_decoder.py) | Recursive encoding inspection, file carving, entropy images and decode reports | blob_decoder.py. Source retained; process only bounded copies of authorized data; syntax checked only. |
| [`run_logger_v1.py`](run_logger_v1.py) | Standalone lightweight JSONL logging, integrity verification, filters and timing | run_logger.py. Source retained as a smaller standalone alternative to inwalls/runs.py. |
| [`run_logger_v2.py`](run_logger_v2.py) | Extended run logging and figures plus optional Pythonista TableView browser | run_logger_v2.py. Fixed desktop import when Pythonista UI module is absent; original mobile UI retained. |
| [`jwt_analyzer_v1.py`](jwt_analyzer_v1.py) | JWT metadata inspection with simple scoring | Import jet.txt. Requires PyJWT; verification requires operator-selected expected algorithm; no credentials included. |
| [`jwt_analyzer_v2.py`](jwt_analyzer_v2.py) | JWT metadata inspection with expanded flag scoring, cached JWKS and clipboard fallback | jwt_analyzer.py. Requires PyJWT; verification requires operator-selected expected algorithm; no credentials included. |
| [`observatory_mobile/observatory.py`](observatory_mobile/observatory.py) | Original mobile clipboard-enabled Observatory variant | LLM-Observatory.py. Requires Pythonista for clipboard only; use desktop edition for desktop clipboard. |
| [`observatory_mobile/test_observatory.py`](observatory_mobile/test_observatory.py) | Original Observatory regression tests | LLM-Observatory-v1.0.zip/test_observatory.py. Source retained; syntax checked only. |
| [`trace_api_proxy.py`](trace_api_proxy.py) | Loopback streaming capture against a mock or authorized official OpenAI API | trace_proxy.py. Explicit upstream, restricted credential destination, experimental headers allowed on loopback only; execution not tested. |
| [`delimiter_file_report.py`](delimiter_file_report.py) | File-based delimiter and telemetry-like token report | Delimiter analyzer.txt. Removed prose title; retained report-file workflow. |
| [`diff_engine_mobile.py`](diff_engine_mobile.py) | Mobile-friendly hybrid diff with editable noise rules and demo | diff_engine.py. Retained Pythonista-specific console and portable path fallback; existing desktop CLI remains. |
| [`hash_timestamp_inventory.py`](hash_timestamp_inventory.py) | Hash a selected directory and write timestamped file inventory in a selected destination | hash_time_stamp.py. Replaced iCloud-specific fixed paths with command-line directories; output not overwritten. |
| [`named_event_stamp.py`](named_event_stamp.py) | Named event identity and timestamp receipt, not a file-content hash | Hashlob .txt. Portable reconstruction: explicit output, no fixed personal iCloud path or device hostname. |
| [`ollama_text_analyzer.py`](ollama_text_analyzer.py) | Local Ollama-based summary and possible-cause analysis of provided text | Complete but in completed .txt. Extracted local analyzer; removed needless auto-elevation; model hypotheses require verification. |
| [`device_event_monitor.py`](device_event_monitor.py) | Local process heartbeat, manual markers, optional Pythonista lifecycle events | text 2.txt; monitor.pdf. Portable reconstruction of indentation-damaged source; does not observe other apps; iOS hooks untested. |
| [`traffic_metadata_addon.py`](traffic_metadata_addon.py) | Metadata-only lab HTTP observation, host allowlist, volume and rate flags | Addons.txt; addon.pdf. Reconstructed damaged source; excludes raw bodies, headers and query strings; explicit authorized lab use only. |
| [`crash_traffic_correlate.py`](crash_traffic_correlate.py) | Anchor-event time-window traffic and tag comparison | correlate.py..txt; correlate.pdf. Reconstructed malformed source; descriptive temporal correlation only. |

## Usage

Run from a disposable copy or a working directory containing only synthetic or authorized inputs. The legacy fixed-file tools document their expected filenames near the top of the source. Use `--help` for CLI tools. Install individual dependencies as required rather than installing the entire optional list by default.

- `python library_tools/inwalls_behavior.py responses.json --light --offline` — optional VADER package required; full mode also needs model packages and local/downloaded model weights. Its self-test could not run in the publication workspace because VADER was not installed.
- `python library_tools/last_hop_attestation.py --self-test` and `python library_tools/span_trace.py --self-test` — synthetic provenance regression suites.
- `python library_tools/word_audit.py /path/to/documents` — local Word transcript inventory.
- `python library_tools/hash_timestamp_inventory.py source_dir output_dir name.txt` — portable inventory, name.txt contains a report filename.
- `python library_tools/named_event_stamp.py input.txt stamp.json` — named event and note receipt (not a content hash or signed timestamp).
- `python library_tools/device_event_monitor.py events.jsonl` — heartbeat/manual markers for this process. Optional `--ios` requires Pythonista and observes its own host-app notifications only.
- `python library_tools/crash_traffic_correlate.py --traffic traffic_metadata.jsonl --monitor events.jsonl --output correlation.json` — time-window comparison.
- `traffic_metadata_addon.py` — optional mitmproxy addon for your authorized lab; observe metadata only, no installation or bypass procedure is included.
- `trace_api_proxy.py` — optional HTTPX-based loopback streaming proxy. The authenticated upstream is limited to the official API origin; use a local mock for tests and experimental headers. Use the existing core trace package for synthetic-only research. Do not run against an account without authorization.
- `jwt_analyzer_v1.py` and `jwt_analyzer_v2.py` — inspect token metadata locally using PyJWT; not authentication middleware. Keep tokens and reports private. Set the trusted expected algorithm independently of the token.
- `python library_tools/ollama_text_analyzer.py < sample.txt` — requires a local Ollama installation/model, whose output is not factual verification.
- `python library_tools/observatory_mobile/test_observatory.py` — standalone regression suite.

Run recovery regression tests with `python -m unittest discover -s tests -p test_library_imports.py -v`.
