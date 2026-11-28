# FuckLockDown

Version-pinned runtime research for **Respondus LockDown Browser 2.1.6.03 (x64)**.

The repository contains two companion launchers, their C# sources, build and fixture tests, and the analysis behind the November 2026 FullBypass work. The launchers create the original browser process and modify selected state in memory. They do not replace the installed executable, DLL, or driver on disk.

**[简体中文版 / Chinese README](README.zh-CN.md)**

## Supported build

| Component | SHA-256 |
|---|---|
| `LockDownBrowser.exe` | `635ea16e065539f2169121c8666be4095d7c7ab1eeeaad5e21ba73a84aab0582` |
| `LockDownBrowser.dll` | `2a5c1090286f7085ce1d3227ce44479db27520e529bd8f8e35011b0d5a4c9700` |

The executable reports file and product version `2.1.6.03`. Other releases and architectures are rejected before process creation. The addresses in this repository are not portable across builds.

## Launchers

| Build | Scope |
|---|---|
| [`LockDownBrowser.NoProcessGate.exe`](rewrite/dist/LockDownBrowser.NoProcessGate.exe) | Clears the decrypted process-rule table and prevents the periodic process sweep from arming. This is the earlier, narrower v2 behavior. |
| [`LockDownBrowser.FullBypass.exe`](rewrite/dist/LockDownBrowser.FullBypass.exe) | Adds IAT redirection, hook-DLL neutralization, close-latch control, detection-state clearing, and launcher-mediated shutdown. |

Both launchers require an elevated Windows session and an existing installation of the supported browser build. Hashes for the checked-in executables are in [`rewrite/dist/SHA256SUMS`](rewrite/dist/SHA256SUMS).

## FullBypass design

The target contains a self-checking guard network distributed across obfuscated `.text` islands. Failed guards converge on a shared handler at RVA `0x380340`, which prints the “corrupted, reinstall” error and calls `_exit(1)`. Runtime probes showed that writes to selected executable regions are detected within roughly 2.5–5 seconds. Replacing the handler with `ret` also failed because its callers treat it as non-returning.

FullBypass therefore leaves guarded image bytes untouched and redirects enforcement through surfaces that survived the probe window:

| Layer | Implementation |
|---|---|
| Process policy | Clears 1,166 decrypted rules and 2,830 match strings; suppresses the periodic-scan arming flag. |
| EXE imports | Redirects nine APIs: `TerminateProcess`, `SetWindowDisplayAffinity`, `GetWindowDisplayAffinity`, `EmptyClipboard`, `AddClipboardFormatListener`, `RegisterRawInputDevices`, `ControlService`, `ChangeServiceConfigW`, and `RegSetValueExA`. |
| Main-window close | Installs a `DestroyWindow` filter for the browser's `CEFCLIENT` window. Other windows pass through. |
| Hook DLL | Redirects `SetWindowsHookExA` at DLL RVA `0xf260` to the DLL's own `xor eax, eax; ret` gadget at RVA `0x29cd`. |
| Close latch | Writes the browser's own `0x67932` value to the zero-initialized `.data` slot at RVA `0xcff1b8`. |
| Detection state | Clears the pinned `rldbdetect`/PTC byte matrix every 250 ms and records length/SHA-256 fingerprints for configured exit-pass strings. |
| Shutdown | A second invocation with `--stop` restores the original `DestroyWindow` slot, posts `WM_CLOSE`, and lets the browser follow its normal shutdown path. |

The pinned slots and their expected bytes are defined in [`rewrite/src/Neutralization.cs`](rewrite/src/Neutralization.cs) and validated by the launcher's target-hash gate.

## Verification

### Automated

On Windows x64 with the stock .NET Framework compiler and Python `pefile`:

```powershell
python rewrite/build.py
python -m unittest discover -s rewrite/tests -p "test_*.py" -v
```

The current suite runs **17 tests** against self-built harmless fixtures. It covers remote memory changes, disk-image preservation, argument forwarding, stale-target rejection, startup timing, cleanup, and target discovery. It does not launch LockDown Browser or directly exercise `Neutralization`; the FullBypass runtime evidence comes from the selected traces below.

For an isolated rebuild:

```powershell
python rewrite/build.py --output-root .build-check
$env:NPG_TEST_BUILD_MANIFEST = (Resolve-Path .build-check/test-artifacts/build.json)
python -m unittest discover -s rewrite/tests -p "test_*.py" -v
```

Rebuilt executables can differ from the checked-in files. Validate a rebuild with the manifest checks and fixture suite rather than expecting an identical binary hash.

### Runtime evidence

The November 25–26 traces record the following sequence:

- `textprobe-tp2.jsonl`: a write at EXE RVA `0x22cf69` was followed by child exit code 1 after about 4.7 seconds.
- `hook-probe3.jsonl`: an exit hook captured `ExitProcess(1)`, the CRT return chain, and a stale return address at RVA `0x38040c` inside the shared corruption handler.
- `decap1.jsonl`: a combined `.text` probe and handler-entry `ret` replacement produced access-violation exit code `0xC0000005`. This rejects the tested combination but does not isolate the `ret` replacement as the sole cause.
- `datadprobe1.jsonl`: the IAT-area and `.data` close-latch probes remained alive through the 240-second observation window.
- `fbverify4.jsonl`: all nine redirects, the DLL hook write, the close latch, and the main-window filter were installed; `--stop` produced `released_and_closed` followed by `child_exit` with code 0. One policy-watch error was tolerated during shutdown.

Earlier `fbverify` runs are retained because they document the shutdown race and its fix. They are not all clean acceptance runs. Live clipboard, service, and registry checks are described in the session report; they are not separate events in every JSONL trace.

### Control coverage

The 91-item review classifies the current build as:

- **52 neutralized**, including avoidance of the guard network;
- **19 partially neutralized**, where detection or enumeration remains but enforcement is absorbed;
- **8 unchanged or not applicable**;
- **12 open**.

This matrix is an analytical review, not 91 independent automated tests. The open items include browser-navigation controls, Monitor camera handling, overlay windows, taskbar behavior, and foreground-focus enforcement. See the [coverage report](rewrite/FULLBYPASS-REPORT.md) for the item-by-item basis.

## Usage

From an elevated PowerShell prompt:

```powershell
# Read-only target verification
.\rewrite\dist\VerifyVersion.exe

# Start FullBypass and keep the launcher resident
.\rewrite\dist\LockDownBrowser.FullBypass.exe --log .\fullbypass.jsonl

# End the session through the browser's own close path
.\rewrite\dist\LockDownBrowser.FullBypass.exe --stop
```

Launcher events are written to JSONL files. Browser URLs and forwarded arguments are not logged. Exit-pass values, when present, are reduced to length and SHA-256 fingerprints. The launcher must remain running while the browser is active; `--stop` requests the close, and the resident launcher records the resulting child exit.

## Research notes

- [FullBypass coverage report](rewrite/FULLBYPASS-REPORT.md) — the 91-item matrix and guard-network summary.
- [Final status and reproduction notes](rewrite/RESUME-STATUS-2026-11-26.md) — experiment sequence, live checks, and rerun procedure.
- [Guard-network analysis](research/guard-network.md) — English summary of the protected and unprotected surfaces.
- [Static analysis overview](research/static-analysis.md) — MSI, PE, CEF, hook, driver, and updater findings with evidence limits.
- [Hook-DLL analysis](research/dll-hook-neutralization.md) — import layout, hook paths, and the single-slot neutralization choice.
- [Executable patch map](research/text-patch-map.md) — static call-site and integrity-range mapping.
- [Selected runtime traces](research/evidence/) — the small set of JSONL files cited above.

## Repository layout

```text
rewrite/
  dist/                 checked-in launchers, verifier, plan, protocol helper
  src/                  C# implementation
  plans/                version-pinned fingerprints and generated data
  tests/                harmless fixture and discovery tests
  lab/                  historical experiment tooling and receipts
  FULLBYPASS-REPORT.md  91-item coverage matrix
  RESUME-STATUS-*.md    dated implementation and experiment records
research/
  evidence/             selected sanitized runtime traces
  *.md                  focused reverse-engineering notes
```

The original installer, vendor payload dumps, virtual-machine images, credentials, and generated lab screenshots are not part of the publication set.
