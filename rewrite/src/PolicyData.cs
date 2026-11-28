using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace ProcessPolicyRewrite
{
    // Process-rule activation by emptying the match strings of the rule table
    // in the new browser's private heap. The launcher never modifies an
    // executable page, so the original's code-integrity checks observe an
    // untouched image, and the process scan finds nothing to complain about.
    //
    // The layout constants are pinned to the exact supported build, the same
    // way the code-patch plan is: the state pointer at 0xcff1e8 leads to the
    // decrypted table (count 1166, 64 bytes per rule) and four known display
    // names anchor the record indices before anything is changed.
    internal static class PolicyData
    {
        const long StatePointerRva = 0xcff1e8;
        const long TableOffset = 0x23408;
        const long CountOffset = 0x23410;
        const int ExpectedRules = 1166;
        const int InitialTimeoutMilliseconds = 90000;
        static readonly int[] MatchFields = { 8, 16, 32, 40 };
        static readonly Dictionary<int, string> Anchors = new Dictionary<int, string> {
            { 6, "Messenger" }, { 9, "DeskPins" }, { 17, "Synergy" }, { 22, "Windows Sidebar" }
        };

        static long Pointer(IntPtr process, long address)
        {
            return BitConverter.ToInt64(Program.Read(process, address, 8), 0);
        }

        static string CString(IntPtr process, long pointer)
        {
            byte[] text = Program.Read(process, pointer, 128);
            int end = Array.IndexOf(text, (byte)0);
            if (end < 0) throw new InvalidDataException("Missing string terminator in policy anchor");
            return Encoding.ASCII.GetString(text, 0, end);
        }

        static void RequireWritableHeap(IntPtr process, long address, int count)
        {
            Native.MemoryBasicInformation info;
            if (Native.VirtualQueryEx(process, new IntPtr(address), out info,
                    (UIntPtr)Marshal.SizeOf(typeof(Native.MemoryBasicInformation))) == IntPtr.Zero)
                throw new Win32Exception(Marshal.GetLastWin32Error());
            uint protection = info.Protect & 0xff;
            PeImage.Require(info.State == 0x1000 && info.Type == 0x20000 &&
                (info.Protect & 0x100) == 0 && (protection == 4 || protection == 8) &&
                address >= info.BaseAddress.ToInt64() &&
                address + count <= info.BaseAddress.ToInt64() + info.RegionSize.ToInt64(),
                "Policy data is not in a writable private heap region");
        }

        static bool Observe(IntPtr process, long imageBase, out long state, out long table, out int count)
        {
            state = Pointer(process, imageBase + StatePointerRva);
            table = 0;
            count = 0;
            if (state < 0x10000) return false;
            table = Pointer(process, state + TableOffset);
            count = BitConverter.ToInt32(Program.Read(process, state + CountOffset, 4), 0);
            if (count != ExpectedRules || table < 0x10000) return false;
            RequireWritableHeap(process, table, count * 64);
            foreach (KeyValuePair<int, string> anchor in Anchors)
                if (CString(process, Pointer(process, table + anchor.Key * 64)) != anchor.Value) return false;
            return true;
        }

        // Lab-only .text probe, applied inside the activation suspend window.
        // The write follows the same discipline as the launcher's code patches:
        // verify remote bytes, flip the page writable, write, verify readback,
        // restore protection, flush the instruction cache.
        static void ApplyTrial(IntPtr process, long imageBase, TextTrial trial, TraceLog log)
        {
            long address = imageBase + trial.Rva;
            byte[] before = Program.Read(process, address, trial.Bytes.Length);
            if (trial.Expected.Length > 0)
                PeImage.Require(EqualBytes(before, trial.Expected),
                    "Text trial RVA does not hold the expected original bytes");
            uint previous;
            if (!Native.VirtualProtectEx(process, new IntPtr(address), new UIntPtr((uint)trial.Bytes.Length), 0x40, out previous))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot make text-trial page writable");
            try
            {
                UIntPtr written;
                if (!Native.WriteProcessMemory(process, new IntPtr(address), trial.Bytes, new UIntPtr((uint)trial.Bytes.Length), out written))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "WriteProcessMemory failed for text trial");
                PeImage.Require(written.ToUInt64() == (ulong)trial.Bytes.Length, "Partial text-trial write");
                PeImage.Require(EqualBytes(Program.Read(process, address, trial.Bytes.Length), trial.Bytes),
                    "Text-trial readback mismatch");
            }
            finally
            {
                uint ignored;
                if (!Native.VirtualProtectEx(process, new IntPtr(address), new UIntPtr((uint)trial.Bytes.Length), previous, out ignored))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot restore text-trial page protection");
            }
            if (!Native.FlushInstructionCache(process, new IntPtr(address), new UIntPtr((uint)trial.Bytes.Length)))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "FlushInstructionCache failed for text trial");
            log.Event("text_trial_written", new {
                rva = "0x" + trial.Rva.ToString("x"),
                before = HexDump(before), after = HexDump(trial.Bytes) });
        }

        // Lab-only: walk every committed readable region of the child and report
        // every occurrence of the needle strings. The live .rdata copy is expected;
        // any second copy is the region self-check's pristine mirror.
        static void MirrorHunt(IntPtr process, long imageBase, TextTrial trial, TraceLog log)
        {
            List<byte[]> needles = new List<byte[]>();
            List<string> names = new List<string>();
            foreach (string name in trial.MirrorHuntNeedles)
            {
                needles.Add(Encoding.ASCII.GetBytes(name));
                names.Add(name);
            }
            // Auto needle: the untouched 16-byte window around the process-close
            // call site (RVA 0x22cf60), to locate any mirrored copy of that .text
            // region as well.
            try
            {
                needles.Add(Program.Read(process, imageBase + 0x22cf60, 16));
                names.Add("text-window@0x22cf60");
            }
            catch (Win32Exception) { }
            int hits = 0;
            long address = 0x10000;
            const long maximum = 0x7FFFFFFFFFFFL;
            while (address < maximum)
            {
                Native.MemoryBasicInformation info;
                if (Native.VirtualQueryEx(process, new IntPtr(address), out info,
                        (UIntPtr)Marshal.SizeOf(typeof(Native.MemoryBasicInformation))) == IntPtr.Zero)
                    break;
                long size = info.RegionSize.ToInt64();
                if (size <= 0) break;
                long next = address + size;
                bool readable = info.State == 0x1000 && (info.Protect & 0x100) == 0 &&
                                (info.Protect & 0xff) != 0x01 && (info.Protect & 0xff) != 0x00;
                if (readable && size <= 0x10000000)
                {
                    const long chunkSize = 0x800000;
                    const int overlap = 64;
                    for (long offset = 0; offset < size; offset += chunkSize)
                    {
                        long take = Math.Min(chunkSize + overlap, size - offset);
                        if (take < 16) break;
                        byte[] buffer;
                        try { buffer = Program.Read(process, address + offset, (int)take); }
                        catch (Win32Exception) { break; }
                        for (int n = 0; n < needles.Count; ++n)
                        {
                            byte[] needle = needles[n];
                            if (needle.Length < 4) continue;
                            for (int i = 0; i <= buffer.Length - needle.Length; ++i)
                            {
                                if (buffer[i] != needle[0]) continue;
                                bool match = true;
                                for (int j = 1; j < needle.Length; ++j)
                                {
                                    if (buffer[i + j] != needle[j]) { match = false; break; }
                                }
                                if (!match) continue;
                                ++hits;
                                long at = address + offset + i;
                                log.Event("mirror_hunt_hit", new {
                                    needle = names[n], address = "0x" + at.ToString("x"),
                                    regionBase = "0x" + address.ToString("x"), regionSize = "0x" + size.ToString("x"),
                                    regionType = info.Type, protect = "0x" + info.Protect.ToString("x"),
                                    inImage = at >= imageBase && at < imageBase + 0x5645000L });
                            }
                        }
                    }
                }
                address = next;
            }
            log.Event("mirror_hunt_done", new { hits = hits, needles = names.Count });
        }

        static bool EqualBytes(byte[] first, byte[] second)
        {
            if (first.Length != second.Length) return false;
            for (int i = 0; i < first.Length; ++i) if (first[i] != second[i]) return false;
            return true;
        }

        static void WriteRaw(IntPtr process, long address, byte[] bytes)
        {
            uint previous;
            if (!Native.VirtualProtectEx(process, new IntPtr(address), new UIntPtr((uint)bytes.Length), 0x40, out previous))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot flip data page");
            try
            {
                UIntPtr written;
                if (!Native.WriteProcessMemory(process, new IntPtr(address), bytes, new UIntPtr((uint)bytes.Length), out written))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot write data probe");
                PeImage.Require(written.ToUInt64() == (ulong)bytes.Length, "Partial data-probe write");
                PeImage.Require(EqualBytes(Program.Read(process, address, bytes.Length), bytes), "Data-probe readback mismatch");
            }
            finally
            {
                uint ignored;
                Native.VirtualProtectEx(process, new IntPtr(address), new UIntPtr((uint)bytes.Length), previous, out ignored);
            }
        }

        static string HexDump(byte[] bytes)
        {
            StringBuilder text = new StringBuilder();
            foreach (byte value in bytes) { if (text.Length > 0) text.Append(' '); text.Append(value.ToString("x2")); }
            return text.ToString();
        }

        static int ClearMatches(IntPtr process, long imageBase, TraceLog log)
        {
            long state, table;
            int count;
            if (!Observe(process, imageBase, out state, out table, out count)) return -1;
            List<long> addresses = new List<long>();
            HashSet<long> unique = new HashSet<long>();
            // Validate every pointer before changing any of the table's strings.
            byte[] records = Program.Read(process, table, count * 64);
            for (int i = 0; i < count; ++i)
                foreach (int field in MatchFields)
                {
                    long pointer = BitConverter.ToInt64(records, i * 64 + field);
                    PeImage.Require(pointer >= 0x10000, "Policy table has an uninitialized match string");
                    RequireWritableHeap(process, pointer, 1);
                    if (Program.Read(process, pointer, 1)[0] != 0 && unique.Add(pointer)) addresses.Add(pointer);
                }
            foreach (long address in addresses)
            {
                UIntPtr written;
                if (!Native.WriteProcessMemory(process, new IntPtr(address), new byte[] { 0 },
                        new UIntPtr(1), out written) || written.ToUInt64() != 1 ||
                    Program.Read(process, address, 1)[0] != 0)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot clear policy match string");
            }
            if (addresses.Count > 0)
                log.Event("policy_data_verified", new {
                    rules = count, strings = addresses.Count,
                    state = "0x" + state.ToString("x"), table = "0x" + table.ToString("x"),
                    executableMemoryChanged = false
                });
            return addresses.Count;
        }

        // Blocks until the browser has decrypted its rule table and the match
        // strings are emptied, then keeps watching for table re-initialization
        // and for the periodic-scan arming flag until the browser exits. The
        // session arms state+0xf388 once (observed ~2.3s after the server
        // selection, kill ~2.3s later); zeroing the armed flag prevents the
        // periodic process sweep with no other observed effect. Failures before
        // activation are fatal; after activation they are logged and tolerated.
        //
        // pendingNeutres is the lab-only "activation" timing of the image-data
        // neutralizer: the strings are corrupted in the same suspend window as
        // the first successful table clear instead of before the first resume.
        // trial is the lab-only .text probe with the same timing discipline.
        internal static void Activate(IntPtr process, long imageBase, uint pid, TraceLog log, List<DataNeutre> pendingNeutres)
        {
            Activate(process, imageBase, pid, log, pendingNeutres, null);
        }

        internal static void Activate(IntPtr process, long imageBase, uint pid, TraceLog log,
                                      List<DataNeutre> pendingNeutres, TextTrial trial)
        {
            Stopwatch elapsed = Stopwatch.StartNew();
            bool active = false;
            string previousFailure = null;
            long knownState = 0;
            int activationTick = 0;
            bool trialPending = trial != null;
            bool handlerDone = false;
            bool idataDone = false;
            bool latchDone = false;
            while (Native.WaitForSingleObject(process, active ? 250U : 5U) == 0x102)
            {
                try
                {
#if NPG_TEST_HOOKS
                    if (trial != null && trial.TrapPump)
                        Program.ExitTrapPump.PollOnce(process, imageBase, log);
                    if (trial != null && trial.ExitHook)
                    {
                        try
                        {
                            if (Program.ExitHookPump.TryPlant(process, log))
                                Program.ExitHookPump.Poll(process, imageBase, log);
                        }
                        catch (Exception hookError)
                        {
                            log.Event("exit_hook_failed", new { message = hookError.GetType().Name + ": " + hookError.Message });
                            trial.ExitHook = false;
                        }
                    }
#endif
                    long state, table;
                    int count;
                    if (Observe(process, imageBase, out state, out table, out count))
                    {
                        knownState = state;
                        BrowserReadiness.Suspend(process);
                        int cleared;
                        try
                        {
                            cleared = ClearMatches(process, imageBase, log);
                            if (pendingNeutres != null && pendingNeutres.Count > 0)
                            {
                                ImageDataNeutralizer.Apply(process, imageBase, pendingNeutres, log);
                                pendingNeutres = null;
                            }
                            if (trialPending && trial.DelayMilliseconds == 0 && trial.MirrorHuntNeedles == null
                                && trial.Bytes != null)
                            {
                                ApplyTrial(process, imageBase, trial, log);
                                trialPending = false;
                            }
                            if (trial != null && trial.HandlerRet && !handlerDone)
                            {
                                // Lab-only experiment: replace the shared
                                // corruption handler entry. Callers may treat it
                                // as non-returning, so this is not a production fix.
                                byte[] expected = new byte[] { 0x48, 0x81, 0xec, 0xb8, 0x01, 0x00, 0x00 };
                                long address = imageBase + 0x380340;
                                PeImage.Require(EqualBytes(Program.Read(process, address, expected.Length), expected),
                                    "Corruption handler bytes do not match the pinned build");
                                uint previous;
                                if (!Native.VirtualProtectEx(process, new IntPtr(address), new UIntPtr(1), 0x40, out previous))
                                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot flip handler page");
                                try
                                {
                                    UIntPtr written;
                                    if (!Native.WriteProcessMemory(process, new IntPtr(address), new byte[] { 0xc3 }, new UIntPtr(1), out written))
                                        throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot write handler ret");
                                }
                                finally
                                {
                                    uint ignored;
                                    Native.VirtualProtectEx(process, new IntPtr(address), new UIntPtr(1), previous, out ignored);
                                }
                                if (!Native.FlushInstructionCache(process, new IntPtr(address), new UIntPtr(1)))
                                    throw new Win32Exception(Marshal.GetLastWin32Error(), "FlushInstructionCache failed for handler ret");
                                handlerDone = true;
                                log.Event("corruption_handler_neutered", new { rva = "0x380340", wrote = "c3" });
                            }
                            if (trial != null && trial.IdataProbe && !idataDone)
                            {
                                // Identical-value rewrite of the kernel32!Sleep
                                // IAT slot (which lives in .rdata): a pure
                                // tamper test of the import-table area with
                                // zero behavioural change.
                                long address = imageBase + 0xb1a6f8;
                                byte[] slot = Program.Read(process, address, 8);
                                WriteRaw(process, address, slot);
                                idataDone = true;
                                log.Event("idata_probe_written", new {
                                    rva = "0xb1a6f8", value = "0x" + BitConverter.ToInt64(slot, 0).ToString("x") });
                            }
                            if (trial != null && trial.LatchMagic && !latchDone)
                            {
                                // The WM_CLOSE gate latch in the .data zero-init
                                // tail: with the browser's own magic value in
                                // place, WM_CLOSE is no longer swallowed.
                                long address = imageBase + 0xcff1b8;
                                WriteRaw(process, address, BitConverter.GetBytes(0x67932));
                                latchDone = true;
                                log.Event("close_latch_written", new { rva = "0xcff1b8", value = "0x67932" });
                            }
                        }
                        finally { BrowserReadiness.Resume(process); }
                        if (cleared >= 0 && !active)
                        {
                            active = true;
                            activationTick = Environment.TickCount;
#if NPG_FULL
                            // Full-bypass build: the unguarded-surface
                            // neutralization set goes in right after the rule
                            // table is emptied.
                            try
                            {
                                Neutralization.ApplyAll(process, imageBase, pid, log);
                            }
                            catch (Exception neutralizeError)
                            {
                                log.Event("neutralization_failed", new {
                                    message = neutralizeError.GetType().Name + ": " + neutralizeError.Message });
                            }
#endif
                            log.Event("policy_activated", new { pid = pid, rules = count });
                        }
                    }
                    if (active && knownState >= 0x10000)
                    {
                        // Gate-keeper: the session arms the periodic process
                        // sweep exactly once; clear it the moment it appears.
                        // The child may be exiting underneath us (the released
                        // close path or its own shutdown): a failed suspend or
                        // read here must not unwind the supervision loop.
                        try
                        {
                            int armed = BitConverter.ToInt32(Program.Read(process, knownState + 0xf388, 4), 0);
                            if (armed != 0)
                            {
                                BrowserReadiness.Suspend(process);
                                try
                                {
                                    UIntPtr written;
                                    if (!Native.WriteProcessMemory(process, new IntPtr(knownState + 0xf388),
                                            new byte[] { 0, 0, 0, 0 }, new UIntPtr(4), out written))
                                        throw new Win32Exception(Marshal.GetLastWin32Error());
                                    Native.WriteProcessMemory(process, new IntPtr(knownState + 0xf390),
                                        new byte[] { 0, 0, 0, 0 }, new UIntPtr(4), out written);
                                }
                                finally { BrowserReadiness.Resume(process); }
                                log.Event("periodic_scan_gate_cleared", new {
                                    armed = armed,
                                    state = "0x" + knownState.ToString("x") });
                            }
                        }
                        catch (Exception gateError)
                        {
                            if (previousFailure != gateError.Message)
                            {
                                previousFailure = gateError.Message;
                                log.Event("policy_data_watch", new { message = gateError.Message });
                            }
                        }
                    }
#if NPG_FULL
                        // Keep the DestroyWindow filter, the detection-flag
                        // matrix and the exit-pass fingerprint recorder in step
                        // with the original's own supervision cadence.
                        try
                        {
                            Neutralization.Tick(process, imageBase, pid, log);
                        }
                        catch (Win32Exception) { }
#endif
                        if (trialPending && trial.MirrorHuntNeedles == null && trial.Bytes != null
                            && trial.DelayMilliseconds > 0 &&
                            unchecked(Environment.TickCount - activationTick) >= trial.DelayMilliseconds)
                        {
                            BrowserReadiness.Suspend(process);
                            try
                            {
                                ApplyTrial(process, imageBase, trial, log);
                                trialPending = false;
                            }
                            finally { BrowserReadiness.Resume(process); }
                        }
                        if (trialPending && trial.MirrorHuntNeedles != null && knownState >= 0x10000 &&
                            unchecked(Environment.TickCount - activationTick) >= trial.DelayMilliseconds)
                        {
                            // Lab-only: hunt for the pristine mirror the region self-check
                            // must keep somewhere, then end this diagnostic run.
                            MirrorHunt(process, imageBase, trial, log);
                            trialPending = false;
                            bool stopped = Native.TerminateProcess(process, 0xE0000003);
                            log.Event("mirror_hunt_terminated_child", new { stopped = stopped });
                        }
                }
                catch (Win32Exception error)
                {
                    if (active)
                    {
                        if (previousFailure != error.Message)
                        {
                            previousFailure = error.Message;
                            log.Event("policy_data_watch", new { message = error.Message });
                        }
                    }
                    else if (previousFailure != error.Message)
                    {
                        previousFailure = error.Message;
                        log.Event("policy_wait", new { message = error.Message });
                    }
                }
                catch (InvalidDataException error)
                {
                    if (active)
                    {
                        if (previousFailure != error.Message)
                        {
                            previousFailure = error.Message;
                            log.Event("policy_data_watch", new { message = error.Message });
                        }
                    }
                    else if (previousFailure != error.Message)
                    {
                        previousFailure = error.Message;
                        log.Event("policy_wait", new { message = error.Message });
                    }
                }
                catch (Exception error)
                {
                    // The child may be exiting underneath the supervision loop
                    // (released close, its own shutdown): a failed suspend or
                    // read must not unwind the launcher - log once and let the
                    // next wait tick observe the exit cleanly.
                    if (active)
                    {
                        if (previousFailure != error.Message)
                        {
                            previousFailure = error.Message;
                            log.Event("policy_data_watch", new { message = error.GetType().Name + ": " + error.Message });
                        }
                    }
                    else if (previousFailure != error.Message)
                    {
                        previousFailure = error.Message;
                        log.Event("policy_wait", new { message = error.GetType().Name + ": " + error.Message });
                    }
                }
                if (!active && elapsed.ElapsedMilliseconds > InitialTimeoutMilliseconds)
                    throw new TimeoutException("The original browser did not initialize its process rule table within " +
                        InitialTimeoutMilliseconds + " milliseconds");
            }
        }
    }
}
