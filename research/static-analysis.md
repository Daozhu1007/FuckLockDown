# Static analysis overview

## Target and method

The analysis covers the LockDown Browser 2.1.6.03 x64 package. It combines MSI table and resource parsing, PE inspection, Capstone disassembly, Ghidra projects, and retained REA evidence. The installer and target binaries were read as data; they were not executed for the static findings.

| Component | Bytes | SHA-256 |
|---|---:|---|
| `LockDownBrowser.exe` | 20,977,592 | `635ea16e065539f2169121c8666be4095d7c7ab1eeeaad5e21ba73a84aab0582` |
| `LockDownBrowser.dll` | 118,720 | `2a5c1090286f7085ce1d3227ce44479db27520e529bd8f8e35011b0d5a4c9700` |
| `LockDownUpdater.exe` | 242,112 | `6ab991c8d1eaaf22616eac843c6c42fffe08ee91bb6446ccfb646523da8cd361` |
| `LockDownService215.sys` | 72,496 | `aca3e2d2ec551925bdfe5b64f3cec492636cb5514b10fa78c7374e7b3aca051a` |
| `libcef.dll` | 278,110,720 | `1e51d389cc557a5bc4ecdb4b819ee377846d9ec71bd51342c01d465cef5ae464` |

The main executable is a native PE32+ CEF host, not a managed .NET browser. It imports CEF entry points including `cef_execute_process` and `cef_initialize`.

## Package structure

The MSI contains 44 tables, 20 Binary streams, one CAB, and 265 recovered payload files totaling 429,738,749 bytes. Installation uses an InstallShield CLR wrapper, two managed helpers, and six embedded PowerShell script resources.

The scripts use SetupAPI to deploy the driver, start the service, save a deployment identifier, and remove older product/driver packages. These are statements about the script text, not proof of successful execution on a live host.

## Main executable

Verified static findings include:

- x64 PE with image base `0x140000000` and no CLI directory.
- CEF initialization and process-execution wrappers.
- `.mfrt` and `.fptable` sections plus PACE-related names and exports.
- Policy code that can set, zero, or delete registry values.
- A `SetWindowDisplayAffinity` wrapper and the `Affinity - %d %u` log string.
- A real hook-configuration path at `FUN_14023cdb0` that constructs mode flags and calls `CLDBDoSomeOtherStuff`.
- Filter Manager client wrappers for `FilterGetMessage` and `FilterSendMessage`.

The `.fptable` sections are UCRT downlevel API caches. They are not hook callback tables and should not be modified as part of hook neutralization.

The executable also contains substantial obfuscation and virtualized regions. Decompiler output is treated as local evidence, not as recovered original source.

## Hook DLL

The DLL exports four hook-management functions and installs `WH_KEYBOARD_LL`, `WH_SHELL`, and `WH_MOUSE` filters. Keyboard behavior is selected by flags; the DLL has multiple filter implementations rather than one universal callback.

Important corrections from the later review:

- The EXE's raw-input call uses `RIDEV_REMOVE` (`dwFlags=1`), not `RIDEV_INPUTSINK`.
- The DLL's `.fptable` is a 32-entry UCRT function-pointer cache.
- The three `.cldb` hook-handle slots initialize to `1`, not `0`.
- `CLDBDoSomeStuff` has no visible static IAT call site in the ordinary code inventory; a virtualized path remains a working hypothesis.

All hook installation calls converge on the DLL IAT slot at RVA `0xf260`. Redirecting that slot to the DLL's own `xor eax, eax; ret` gadget at RVA `0x29cd` covers every static installation path while leaving unhook, pass-through, and status-query functions intact. See [dll-hook-neutralization.md](dll-hook-neutralization.md).

## Driver

The driver:

- calls `FltRegisterFilter`, creates `\ApDriverPort` with `MaxConnections=2`, and starts filtering;
- registers process, image, and thread notification callbacks;
- checks browser path, signature, PID, and related state on the inspected connection path;
- contains RSA/AES CNG calls in the message path.

The inspected `FLT_REGISTRATION.OperationRegistration` is null, so that path does not register file I/O pre/post callbacks. Process and thread observations are monitoring/reporting evidence; they are not by themselves proof of process blocking or thread termination.

The complete protocol, every message field, and the full key-agreement chain remain unresolved.

## Updater

Static evidence shows HTTPS request paths, ZIP CRC32 checking, download-size thresholds, `ShellExecuteA`, and file-copy/restart branches. CRC32 consistency is not publisher authentication. An independent publisher-signature check was not established by the bounded analysis.

## Security-audit boundaries

The broader audit identified candidate weaknesses in input bounds, TLS flags, local exit handling, logging, configuration power, and driver identity checks. These findings have different evidence levels:

- short-input checks, unbounded recursion, an empty enforcement function, and TLS retry flags have direct code support;
- runtime impact was not demonstrated for most of them;
- port identity spoofing, offline exit forgery, plaintext log upload, and timing-data forgery remain inferred or only partially traced;
- actual DACL behavior, the complete driver protocol, and several virtualized decision functions remain open.

The public summary intentionally does not repeat severity rankings that would imply demonstrated exploitation.

## Reproduction outline

A fresh static pass needs the exact binaries plus:

- Python 3 with `pefile` and Capstone;
- Node.js for the JavaScript/string helpers where used;
- Ghidra 12.1.4 and a full JDK;
- REA for the retained evidence workflows.

Local tool roots should be supplied as parameters. The historical reports use placeholders such as `<workspace>` and `<REA>` rather than machine-specific paths.

Raw vendor payloads, decompiler databases, large evidence dumps, and generated string indexes are not included in this repository.
