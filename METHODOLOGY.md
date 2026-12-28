# A reproducible comparison

## 1 · Capture

Write one question before collecting examples. Record the displayed model label, timestamp, client version, input, output and any known settings. Use “unknown” for missing settings. Separate the text shown in the interface from any exported record.

```sh
python -m inwalls.runs results/runs.jsonl --append examples/prompt.txt examples/a.txt
python -m inwalls.runs results/runs.jsonl --append examples/prompt.txt examples/b.txt
python -m inwalls.runs results/runs.jsonl
```

A new log should have two matching records. Reruns append. Checksums can expose accidental edits, but an editor with write access can also recompute checksums or remove a complete line. Keep an independent original.

## 2 · Compare

The default drift score adds 40% normalized character edit distance, 30% relative entropy change and 30% token-set overlap penalty. Normalization can suppress differences in case and spacing. Review the original files and patch. The field named semantic_similarity is a lexical n-gram measure. It cannot validate meaning.

For the example pair, the three inputs are 0.131579, 0.043803 and 0.333333. The composite is about 0.166. The label is a heuristic. Verify the actual quantity that changed.

## 3 · Test the explanation

Run a matching pair first, then a pair with one edited detail. Repeat under recorded conditions. Identify the sampling unit before calculating rates. Repeated windows on one transcript do not provide independent replications. Preserve inconclusive trials and failures.

| Evidence | Supported statement | Unresolved question |
|---|---|---|
| Literal token match | The string appears twice | Which layer generated it? |
| Two recorded timestamps | One event preceded the other | Were the clocks synchronized? |
| Different byte digests | The compared bytes differ | Which boundary introduced the difference? |
| Synthetic mismatch recovered | The fixture detects this edit | Does it generalize to another transport? |

## 4 · Report

Include the research question, collection method, sample size, comparison rule, negative control, observed result, known confounders and a reproduction command. Provide a synthetic fixture whenever the source is private.
