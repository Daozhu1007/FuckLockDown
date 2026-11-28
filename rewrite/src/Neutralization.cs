using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace ProcessPolicyRewrite
{
    // Full neutralization engine for the pinned 2.1.6.03 build.
    //
    // Everything in this module deliberately avoids the guarded image bytes:
    // the vendor's self-check guard network reacts to modifications of its
    // own .text islands and two .rdata needle clusters by routing every
    // response through the shared "Authorization Error / corrupted" handler
    // and exiting. Measured on the real target, the guards do NOT cover:
    //   * the import-table area of .rdata (the IAT thunks),
    //   * the .data zero-init tail (the WM_CLOSE latch),
    //   * private heap state (v2's proven surface),
    //   * other modules' pages (the hook DLL's IAT, kernel32/ntdll).
    // So every enforcement below is redirected at those four unguarded
    // surfaces, and the guard network is never engaged at all.
    //
    // Pinned build anchors (validated by the launcher's SHA-256 gate):
    //   EXE IAT slots (RVA):  TerminateProcess 0xb1a2c0, DestroyWindow 0xb1ab40,
    //     SetWindowDisplayAffinity 0xb1ad38, GetWindowDisplayAffinity 0xb1ad40,
    //     AddClipboardFormatListener 0xb1adf0, EmptyClipboard 0xb1adf8,
    //     RegisterRawInputDevices 0xb1ad00, ControlService 0xb1a0a8,
    //     ChangeServiceConfigW 0xb1a0b8, RegSetValueExA 0xb1a0c0.
    //   Hook DLL: SetWindowsHookExA slot RVA 0xf260 redirected to the DLL's
    //     own "xor eax,eax; ret" gadget at RVA 0x29cd, so every hook install
    //     fails silently and no re-arm path can succeed either.
    //   WM_CLOSE latch: DAT_140cff1b8 (RVA 0xcff1b8) holds the browser's own
    //     unlock magic 0x67932, so the window closes when the user asks.
    //   Detection-flag matrix: the rldbdetect/PTC state bytes live in heap
    //     singletons behind the globals at RVA 0xcfef90 / 0xcff1e8; zeroing
    //     them keeps every exported "integrity" code reading clean.
    internal static class Neutralization
    {
        internal const uint TerminateProcessSlot = 0xb1a2c0;
        internal const uint DestroyWindowSlot = 0xb1ab40;
        internal const uint SetWindowDisplayAffinitySlot = 0xb1ad38;
        internal const uint GetWindowDisplayAffinitySlot = 0xb1ad40;
        internal const uint AddClipboardFormatListenerSlot = 0xb1adf0;
        internal const uint EmptyClipboardSlot = 0xb1adf8;
        internal const uint RegisterRawInputDevicesSlot = 0xb1ad00;
        internal const uint ControlServiceSlot = 0xb1a0a8;
        internal const uint ChangeServiceConfigSlot = 0xb1a0b8;
        internal const uint RegSetValueExSlot = 0xb1a0c0;
        internal const uint CloseLatchRva = 0xcff1b8;
        internal const uint HookDllSlotOffset = 0xf260;
        internal const uint HookDllGadgetOffset = 0x29cd;

        private static long stubPage;
        private static long stubCursor;
        private static bool applied;
        private static bool destroyPatched;
        private static long mainHwndCache;
        private static string lastExitPassFingerprint;
        private static readonly Dictionary<uint, long> OriginalSlots = new Dictionary<uint, long>();

        // rldbdetect / PTC flag matrix: { global RVA, offset, size }.
        // Sources: audit FUN_1402901b0 (19 exported codes), FUN_140283430
        // (+0x46963 gate), FUN_14027d0e0 (+0x364/+0x366), FUN_140280070
        // (+0x4200 slot on the 0xcff1e8 singleton).
        private static readonly long[][] FlagMatrix = new long[][]
        {
            new long[] { 0xcfef90, 0x465, 1 }, new long[] { 0xcfef90, 0x609, 1 },
            new long[] { 0xcfef90, 0x490, 1 }, new long[] { 0xcfef90, 0x466, 1 },
            new long[] { 0xcfef90, 0x467, 1 }, new long[] { 0xcfef90, 0x468, 1 },
            new long[] { 0xcfef90, 0x58c, 1 }, new long[] { 0xcfef90, 0x5d8, 1 },
            new long[] { 0xcfef90, 0x518, 1 }, new long[] { 0xcfef90, 0x46a, 1 },
            new long[] { 0xcfef90, 0x366, 1 }, new long[] { 0xcfef90, 0x364, 1 },
            new long[] { 0xcfef90, 0x468e8, 1 }, new long[] { 0xcfef90, 0x46b6c, 1 },
            new long[] { 0xcfef90, 0x468f4, 1 }, new long[] { 0xcfef90, 0x330, 1 },
            new long[] { 0xcfef90, 0x2c0, 1 }, new long[] { 0xcfef90, 0x29d, 1 },
            new long[] { 0xcfef90, 0x46b90, 1 }, new long[] { 0xcfef90, 0x268, 1 },
            new long[] { 0xcfef90, 0x46963, 1 },
            new long[] { 0xcff1e8, 0x4200, 4 },
        };

        private delegate bool WindowCallback(IntPtr window, IntPtr value);
        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool EnumWindows(WindowCallback callback, IntPtr value);
        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);
        [DllImport("user32.dll")]
        private static extern bool IsWindowVisible(IntPtr window);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetClassNameW(IntPtr window, StringBuilder text, int count);

        private static long Pointer(IntPtr process, long address)
        {
            return BitConverter.ToInt64(Program.Read(process, address, 8), 0);
        }

        private static void WriteBytes(IntPtr process, long address, byte[] bytes)
        {
            uint previous;
            if (!Native.VirtualProtectEx(process, new IntPtr(address), new UIntPtr((uint)bytes.Length), 0x40, out previous))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot flip neutralization page");
            try
            {
                UIntPtr written;
                if (!Native.WriteProcessMemory(process, new IntPtr(address), bytes, new UIntPtr((uint)bytes.Length), out written))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot write neutralization bytes");
                PeImage.Require(written.ToUInt64() == (ulong)bytes.Length, "Partial neutralization write");
                PeImage.Require(Program.Equal(Program.Read(process, address, bytes.Length), bytes),
                    "Neutralization readback mismatch");
            }
            finally
            {
                uint ignored;
                Native.VirtualProtectEx(process, new IntPtr(address), new UIntPtr((uint)bytes.Length), previous, out ignored);
            }
            if (!Native.FlushInstructionCache(process, new IntPtr(address), new UIntPtr((uint)bytes.Length)))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "FlushInstructionCache failed");
        }

        private static long AllocStub(IntPtr process, byte[] code)
        {
            if (stubPage == 0)
            {
                IntPtr page = Native.VirtualAllocEx(process, IntPtr.Zero, new UIntPtr(0x1000), 0x1000, 0x40);
                if (page == IntPtr.Zero)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot allocate neutralization stub page");
                stubPage = page.ToInt64();
                stubCursor = stubPage;
            }
            long address = stubCursor;
            WriteBytes(process, address, code);
            stubCursor += (code.Length + 15) & ~15;
            return address;
        }

        private static byte[] StubTrue()
        {
            return new byte[] { 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 };              // mov eax,1 ; ret
        }

        private static byte[] StubFalse()
        {
            return new byte[] { 0x31, 0xc0, 0xc3 };                                   // xor eax,eax ; ret
        }

        private static byte[] StubGda()
        {
            // GetWindowDisplayAffinity(hwnd, DWORD*): report the expected
            // WDA_MONITOR value and succeed, so the PTC 2,1 recheck passes.
            return new byte[] { 0xc7, 0x02, 0x01, 0x00, 0x00, 0x00,                 // mov dword [rdx],1
                                 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 };               // mov eax,1 ; ret
        }

        private static byte[] StubDestroyFilter(long mainHwnd, long original)
        {
            List<byte> code = new List<byte>();
            code.Add(0x48); code.Add(0xb8);
            code.AddRange(BitConverter.GetBytes(mainHwnd));                          // mov rax, mainHwnd
            code.AddRange(new byte[] { 0x48, 0x39, 0xc8 });                          // cmp rax, rcx
            code.AddRange(new byte[] { 0x75, 0x08 });                                // jne passthrough
            code.AddRange(new byte[] { 0x31, 0xc0, 0xc3 });                          // xor eax,eax ; ret (deny)
            code.Add(0x49); code.Add(0xbb);
            code.AddRange(BitConverter.GetBytes(original));                          // mov r11, original
            code.AddRange(new byte[] { 0x41, 0xff, 0xe3 });                          // jmp r11
            return code.ToArray();
        }

        private static void Redirect(IntPtr process, long imageBase, uint slotRva, byte[] stub, string name, TraceLog log)
        {
            long slot = imageBase + slotRva;
            long original = Pointer(process, slot);
            long stubAddress = AllocStub(process, stub);
            WriteBytes(process, slot, BitConverter.GetBytes(stubAddress));
            OriginalSlots[slotRva] = original;
            log.Event("neutralized_redirect", new {
                api = name, slotRva = "0x" + slotRva.ToString("x"),
                stub = "0x" + stubAddress.ToString("x"), original = "0x" + original.ToString("x") });
        }

        // Launcher-mediated exit: restore the real DestroyWindow for the main
        // window, then the caller posts WM_CLOSE and the browser unwinds
        // through its own clean shutdown path.
        internal static bool ReleaseAndClose(IntPtr process, long imageBase, uint pid, TraceLog log)
        {
            long original;
            if (!OriginalSlots.TryGetValue(DestroyWindowSlot, out original))
            {
                log.Event("release_without_slot", new { });
                return false;
            }
            WriteBytes(process, imageBase + DestroyWindowSlot, BitConverter.GetBytes(original));
            long hwnd = FindMainWindow(pid);
            if (hwnd == 0)
            {
                log.Event("release_without_window", new { pid = pid });
                return false;
            }
            PostClose(hwnd);
            log.Event("released_and_closed", new { mainHwnd = "0x" + hwnd.ToString("x") });
            return true;
        }

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool PostMessageW(IntPtr window, uint message, IntPtr wparam, IntPtr lparam);

        private static void PostClose(long hwnd)
        {
            PostMessageW(new IntPtr(hwnd), 0x10, IntPtr.Zero, IntPtr.Zero);
        }

        // Apply the unguarded-surface neutralization set. The main window may
        // not exist yet; the DestroyWindow filter is completed later by Tick.
        internal static void ApplyAll(IntPtr process, long imageBase, uint pid, TraceLog log)
        {
            if (applied) return;
            long hookDll = FindModule(process, "lockdownbrowser.dll");
            Redirect(process, imageBase, TerminateProcessSlot, StubTrue(), "TerminateProcess", log);
            Redirect(process, imageBase, SetWindowDisplayAffinitySlot, StubTrue(), "SetWindowDisplayAffinity", log);
            Redirect(process, imageBase, GetWindowDisplayAffinitySlot, StubGda(), "GetWindowDisplayAffinity", log);
            Redirect(process, imageBase, EmptyClipboardSlot, StubTrue(), "EmptyClipboard", log);
            Redirect(process, imageBase, AddClipboardFormatListenerSlot, StubTrue(), "AddClipboardFormatListener", log);
            Redirect(process, imageBase, RegisterRawInputDevicesSlot, StubTrue(), "RegisterRawInputDevices", log);
            Redirect(process, imageBase, ControlServiceSlot, StubFalse(), "ControlService", log);
            Redirect(process, imageBase, ChangeServiceConfigSlot, StubFalse(), "ChangeServiceConfigW", log);
            Redirect(process, imageBase, RegSetValueExSlot, StubFalse(), "RegSetValueExA", log);
            // Hook DLL: every SetWindowsHookExA resolves to the DLL's own
            // zero-return gadget, so keyboard/mouse/shell hooks never install
            // and every re-arm path fails identically.
            if (hookDll != 0)
            {
                WriteBytes(process, hookDll + HookDllSlotOffset,
                    BitConverter.GetBytes(hookDll + HookDllGadgetOffset));
                log.Event("neutralized_hooks", new {
                    dll = "0x" + hookDll.ToString("x"), slot = "0x" + HookDllSlotOffset.ToString("x"),
                    gadget = "0x" + HookDllGadgetOffset.ToString("x") });
            }
            else
            {
                log.Event("neutralized_hooks_missing", new { });
            }
            // WM_CLOSE latch: with the browser's own magic in place, the
            // window honors the user's close request again.
            WriteBytes(process, imageBase + CloseLatchRva, BitConverter.GetBytes(0x67932));
            log.Event("close_latch_written", new { rva = "0x" + CloseLatchRva.ToString("x"), value = "0x67932" });
            applied = true;
        }

        // Periodic upkeep on the supervision thread: complete the DestroyWindow
        // filter once the main window exists, keep the detection-flag matrix
        // zeroed, and record a one-way fingerprint of configured exit passes.
        internal static void Tick(IntPtr process, long imageBase, uint pid, TraceLog log)
        {
            if (!applied) return;
            if (!destroyPatched)
            {
                long hwnd = FindMainWindow(pid);
                if (hwnd != 0)
                {
                    long original = Pointer(process, imageBase + DestroyWindowSlot);
                    long slot = imageBase + DestroyWindowSlot;
                    long stubAddress = AllocStub(process, StubDestroyFilter(hwnd, original));
                    WriteBytes(process, slot, BitConverter.GetBytes(stubAddress));
                    OriginalSlots[DestroyWindowSlot] = original;
                    destroyPatched = true;
                    mainHwndCache = hwnd;
                    log.Event("neutralized_destroy_filter", new {
                        mainHwnd = "0x" + hwnd.ToString("x"), stub = "0x" + stubAddress.ToString("x") });
                }
            }
            int cleared = 0;
            foreach (long[] entry in FlagMatrix)
            {
                try
                {
                    long state = Pointer(process, imageBase + entry[0]);
                    if (state < 0x10000) continue;
                    long address = state + entry[1];
                    int size = (int)entry[2];
                    byte[] current = Program.Read(process, address, size);
                    bool nonzero = false;
                    for (int i = 0; i < size; ++i) if (current[i] != 0) { nonzero = true; break; }
                    if (!nonzero) continue;
                    WriteBytes(process, address, new byte[size]);
                    ++cleared;
                }
                catch (Win32Exception) { }
            }
            if (cleared > 0)
                log.Event("flag_matrix_cleared", new { cleared = cleared });
            DumpExitPassFingerprints(process, imageBase, log);
        }

        private static void DumpExitPassFingerprints(IntPtr process, long imageBase, TraceLog log)
        {
            try
            {
                long state = Pointer(process, imageBase + 0xcfef80);
                if (state < 0x10000) return;
                StringBuilder text = new StringBuilder();
                foreach (long offset in new long[] { 0x6bec, 0x1228 })
                {
                    byte[] raw = Program.Read(process, state + offset, 32);
                    int end = Array.IndexOf(raw, (byte)0);
                    if (end < 0) end = 32;
                    byte[] value = new byte[end];
                    Array.Copy(raw, value, end);
                    if (value.Length == 0) continue;
                    byte[] hash;
                    using (SHA256 sha256 = SHA256.Create())
                        hash = sha256.ComputeHash(value);
                    if (text.Length > 0) text.Append(" | ");
                    text.Append("0x" + offset.ToString("x") + "={length:" + value.Length +
                        ",sha256:" + BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant() + "}");
                }
                string current = text.ToString();
                if (current.Length > 0 && current != lastExitPassFingerprint)
                {
                    lastExitPassFingerprint = current;
                    log.Event("exit_pass_observed", new { fingerprints = current });
                }
            }
            catch (Win32Exception) { }
        }

        private static long FindModule(IntPtr process, string lowerName)
        {
            Native.BasicInfo basic;
            uint returned;
            int status = Native.NtQueryInformationProcess(process, 0, out basic,
                (uint)Marshal.SizeOf(typeof(Native.BasicInfo)), out returned);
            if (status < 0 || basic.peb == IntPtr.Zero) return 0;
            long ldr = BitConverter.ToInt64(Program.Read(process, basic.peb.ToInt64() + 0x18, 8), 0);
            if (ldr < 0x10000) return 0;
            long head = ldr + 0x10;
            long entry = BitConverter.ToInt64(Program.Read(process, head, 8), 0);
            int walked = 0;
            while (entry != head && walked < 96)
            {
                byte[] node = Program.Read(process, entry, 0x70);
                long dllBase = BitConverter.ToInt64(node, 0x30);
                int nameLen = BitConverter.ToUInt16(node, 0x58);
                long nameBuf = BitConverter.ToInt64(node, 0x60);
                if (nameBuf >= 0x10000 && nameLen > 0 && nameLen < 512 && dllBase != 0)
                {
                    byte[] raw = Program.Read(process, nameBuf, nameLen);
                    if (Encoding.Unicode.GetString(raw).ToLowerInvariant() == lowerName) return dllBase;
                }
                entry = BitConverter.ToInt64(node, 0);
                ++walked;
            }
            return 0;
        }

        private static long FindMainWindow(uint pid)
        {
            IntPtr found = IntPtr.Zero;
            EnumWindows((window, value) => {
                uint owner;
                GetWindowThreadProcessId(window, out owner);
                if (owner != pid) return true;
                if (!IsWindowVisible(window)) return true;
                StringBuilder name = new StringBuilder(256);
                GetClassNameW(window, name, name.Capacity);
                if (name.ToString() != "CEFCLIENT") return true;
                found = window;
                return false;
            }, IntPtr.Zero);
            return found.ToInt64();
        }
    }
}
