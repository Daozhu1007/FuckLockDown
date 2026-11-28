# Launcher implementation

This directory contains the version-pinned launcher for LockDown Browser 2.1.6.03 x64. The repository-level [README](../README.md) covers scope, usage, and evidence. This page describes the implementation.

## Build targets

`build.py` uses the x64 .NET Framework compiler already present on Windows. It produces:

| Output | Purpose |
|---|---|
| `dist/LockDownBrowser.NoProcessGate.exe` | Heap rule-table clearing and periodic-scan suppression. |
| `dist/LockDownBrowser.FullBypass.exe` | NoProcessGate behavior plus the FullBypass neutralization set. |
| `dist/VerifyVersion.exe` | Read-only target identity and byte-fingerprint check. |
| `test-artifacts/ExperimentLauncher.exe` | Experiment-only flags; not a production build. |
| `test-artifacts/native fixture with spaces/*` | Self-built harmless fixtures used by the tests. |

The production browser manifest requests administrator privileges. Compilation does not require the browser or MSI; runtime use requires the exact supported installation.

## Source map

| File | Responsibility |
|---|---|
| `src/ProcessPolicyLauncher.cs` | Process creation, preflight, activation, supervision, `--stop`, and cleanup. |
| `src/TargetDiscovery.cs` | Installation discovery, architecture/version checks, and exact SHA-256 gate. |
| `src/BrowserReadiness.cs` | Readiness and timeout handling. |
| `src/PolicyData.cs` | Rule-table discovery, match-string clearing, periodic gate, FullBypass activation, and upkeep. |
| `src/ImageDataNeutralizer.cs` | General remote data-neutering machinery; the production plan currently ships an empty neutre set. |
| `src/Neutralization.cs` | FullBypass IAT redirects, hook-DLL write, close latch, flag matrix, close filter, and exit-pass fingerprints. |
| `src/Tracer.cs` | JSONL event logging. |
| `plans/lockdown-2.1.6.03-core.json` | Version-pinned byte fingerprints and the embedded patch plan. |

## Activation sequence

1. Resolve the installed browser and verify its filename, architecture, version, and SHA-256.
2. Create the browser process suspended.
3. Apply the heap rule-table policy after the table is located and verified.
4. For FullBypass, install the EXE IAT redirects, hook-DLL redirect, and `.data` close latch.
5. Resume the browser.
6. Install the main-window `DestroyWindow` filter when the `CEFCLIENT` window appears.
7. Continue supervision: maintain the periodic gate, clear the detection matrix, and record exit-pass fingerprints.
8. On browser exit, record the exit code and release launcher resources.

The 15 executable patch sites in `dist/patch-plan.json` are retained as byte fingerprints and static references. They are not written by the production launcher.

## FullBypass surfaces

`Neutralization.cs` deliberately avoids the guarded executable regions described in [research/guard-network.md](../research/guard-network.md). It writes:

- nine EXE IAT slots;
- one `LockDownBrowser.dll` IAT slot;
- the `.data` close latch at RVA `0xcff1b8`;
- a separate `DestroyWindow` filter for the main window;
- selected private-heap state every 250 ms.

Runtime API stubs are placed on a private RWX page. The installed browser files and driver are not changed on disk.

Exit-pass values are not logged in clear text. The launcher records only their lengths and SHA-256 fingerprints.

## Shutdown

A second invocation with `--stop` signals the resident launcher. The resident process restores the original `DestroyWindow` IAT value and posts `WM_CLOSE`. The browser then follows its own shutdown path; the resident launcher records the child exit.

`--stop` does not itself wait for or prove termination. The acceptance evidence is the resident launcher's `child_exit` event. `fbverify4.jsonl` records code 0; earlier runs document the shutdown race that was fixed.

## Build and test

From this directory:

```powershell
python build.py
python -m unittest discover -s tests -p "test_*.py" -v
```

Requirements:

- 64-bit Windows;
- Python 3 with `pefile`;
- the stock x64 .NET Framework compiler and framework assemblies;
- write access to `dist` and `test-artifacts`.

The 17 tests use harmless self-built fixtures. They do not start LockDown Browser and do not directly exercise `Neutralization`. Rebuilt binaries are not guaranteed to be byte-identical because the compiler command does not request deterministic output.

## Evidence and limits

- [FullBypass coverage matrix](FULLBYPASS-REPORT.md)
- [Final status and reproduction notes](RESUME-STATUS-2026-11-26.md)
- [Selected runtime evidence](../research/evidence/)
- [Historical v2/v2.1 implementation notes](README.v2.md)
- [Earlier v3 findings](V3-FINDINGS.md)

Neutralization failures are logged but are not uniformly fatal. A missing hook module, a failed flag write, or a failed gate write can leave the browser running with reduced coverage. The 91-item matrix is a design-and-reachability classification, not a substitute for a fresh runtime acceptance pass.
