# Guard-network analysis

## Scope

This note covers the x64 `LockDownBrowser.exe` with SHA-256:

```text
635ea16e065539f2169121c8666be4095d7c7ab1eeeaad5e21ba73a84aab0582
```

The static image base is `0x140000000`. Addresses below are RVAs unless a full virtual address is shown.

## Finding

The executable contains a distributed self-checking guard network. Approximately 120 obfuscated guard sites converge on a shared thunk at `0x1401432f0`. The thunk reaches `FUN_140380340` at RVA `0x380340`, which formats the “Authorization Error / corrupted, reinstall” message and calls `_exit(1)`.

The exit path observed at runtime was:

```text
guard -> 0x1401432f0 -> FUN_140380340 -> _exit thunk -> CRT exit -> ExitProcess(1)
```

`hook-probe3.jsonl` captured `ExitProcess(1)` and a stale stack value at RVA `0x38040c`, the return address immediately after the `_exit` call inside `FUN_140380340`.

## Probe results

| Probe | Recorded result | What it establishes |
|---|---|---|
| Write to `.text` RVA `0x22cf69` | Exit code 1 after about 4.75 s (`textprobe-tp2.jsonl`). | At least this executable region is checked. |
| Exit-hook-only control | Browser remained alive until launcher cleanup about 172 s later (`hook-ctrl2.jsonl`). | Non-image exit hooks and a private RWX stub page were not by themselves rejected during that window. |
| Exit hook plus `.text` write | `ExitProcess(1)` captured after about 2.2 s; wide stack scan exposed RVA `0x38040c` (`hook-probe3.jsonl`). | The failure reaches the user-mode exit path and the shared handler. |
| `.text` write plus handler-entry `ret` | Access-violation exit code `0xC0000005` after about 10 s (`decap1.jsonl`). | The tested combination fails. The trace does not isolate the `ret` replacement as the sole cause. |
| Same-value IAT-area write plus `.data` latch write | About 238 s of survival before the close experiment (`datadprobe1.jsonl`). | The tested IAT slot area and zero-initialized `.data` latch were not rejected during that window. |
| Bounded in-image needle search | No second pristine in-image mirror; one heap copy of `Sticky Keys` was found (`hunt1.jsonl`). | The evidence does not support a simple whole-image mirror model. |

A debugger-attachment control was also reported to terminate after roughly five seconds. That observation is retained in the session notes but is not presented here as a clean standalone trace.

## Surface map

### Guarded or observed to react

- EXE `.text`, including the tested call site at RVA `0x22cf69`.
- Two `.rdata` needle clusters:
  - `0x140b40b48`–`0x140b44060`
  - `0x140b451c8`–`0x140b45488`
- The shared corruption handler at RVA `0x380340`.

The exact full set of guarded ranges is not claimed. The table above records the regions actually exercised.

### Not rejected during the measured windows

- EXE IAT slot area in `.rdata`, approximately `0xb1a000`–`0xb1b000`.
- The zero-initialized `.data` tail containing the close latch at RVA `0xcff1b8`.
- Private heap state used by the process-rule table and detection flags.
- `ntdll` and `kernel32` pages used by the exit-hook experiment.
- `LockDownBrowser.dll` module pages.
- The launcher's private RWX stub page.

“Not rejected” means no termination was observed in the stated probe window. It is not a proof that every byte in each area is unprotected.

## Design consequence

Direct patching of guarded executable bytes is brittle. A failed guard does not merely restore the original value; it converges on the shared non-returning handler. The tested handler-entry replacement also ended in an access violation.

FullBypass therefore avoids guarded bytes and redirects enforcement through the measured unguarded surfaces:

1. EXE IAT slots for process termination, display affinity, clipboard, raw input, registry, and service APIs.
2. The hook DLL's `SetWindowsHookExA` slot.
3. The `.data` close latch.
4. Private heap rule and detection state.
5. A filtered `DestroyWindow` slot for the browser's main window.

The goal is to leave the guard network without a reason to run, not to defeat each guard individually.

## Implementation anchors

| Purpose | RVA |
|---|---:|
| Shared guard thunk | `0x1401432f0` |
| Corruption handler | `0x380340` |
| Handler `_exit` return address | `0x38040c` |
| Tested `.text` call site | `0x22cf69` |
| EXE IAT area | `0xb1a000`–`0xb1b000` |
| WM_CLOSE latch | `0xcff1b8` |
| Hook DLL `SetWindowsHookExA` slot | DLL + `0xf260` |
| Hook DLL zero-return gadget | DLL + `0x29cd` |

The executable slot constants are in [`rewrite/src/Neutralization.cs`](../rewrite/src/Neutralization.cs).

## Remaining uncertainty

- The guard inventory is approximate and based on static patterns plus runtime attribution.
- The full protected-range set has not been enumerated.
- Anti-debug behavior was observed but not reduced to a single verified component.
- The 91-item coverage matrix includes static and live-check classifications beyond these guard probes.
- Navigation controls, Monitor camera handling, CEF-internal close paths, and telemetry filtering remain outside this note.
