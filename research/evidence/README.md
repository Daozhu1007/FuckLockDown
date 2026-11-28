# Selected runtime evidence

These files are curated from the original `rewrite/lab/*.jsonl` traces. The publication copies:

- replace absolute timestamps with elapsed milliseconds;
- redact PIDs, thread IDs, window handles, runtime module/stub addresses, heap pointers, and stack pointers;
- omit raw stack dumps and hook-entry byte sequences;
- preserve static RVAs, API names, event order, exit codes, and the fields needed to understand each result.

`manifest.json` records the source and published SHA-256 values, event counts, and the exact transformations.

| File | What it supports |
|---|---|
| `textprobe-tp2.jsonl` | A write to `.text` RVA `0x22cf69` followed by exit code 1 after about 4.7 seconds. |
| `hook-probe3.jsonl` | The intercepted `ExitProcess(1)` path and the stale return address at RVA `0x38040c`. |
| `decap1.jsonl` | The combined `.text` probe and handler-entry `ret` experiment ending in `0xC0000005`. |
| `datadprobe1.jsonl` | The IAT-area and `.data` latch probe window, approximately 238 seconds before the close experiment. |
| `hook-ctrl2.jsonl` | An exit-hook control that remained alive until launcher cleanup; it is not a clean natural-exit record. |
| `hunt1.jsonl` | The bounded in-image needle search, including the heap copy of `Sticky Keys`. |
| `fbverify1.jsonl` | FullBypass installation followed by the shutdown race and cleanup error. |
| `fbverify2.jsonl` | FullBypass installation; the trace ends without a stop or exit record. |
| `fbverify3.jsonl` | A second record of the shutdown race. |
| `fbverify4.jsonl` | FullBypass installation and `--stop` followed by `child_exit` code 0, with one tolerated policy-watch error during shutdown. |
| `registry-summary.json` | The three registry/service snapshots, limited to the values they actually contain. |

The 91-item coverage matrix is not derived from these files alone. It combines static reachability analysis, selected runtime traces, and separately recorded live checks.
