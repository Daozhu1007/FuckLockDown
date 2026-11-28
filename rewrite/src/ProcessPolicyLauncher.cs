using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

namespace ProcessPolicyRewrite
{
    /// <summary>
    /// Neutralizes the encrypted string table's virtual-machine indicators after the
    /// child decrypts them. The table (a 557632-byte resource blob holding UI strings)
    /// contains short substrings ("QEMU", "VBOX", "XEN ", "Msft Virtual", "Red Hat VirtIO",
    /// registry value indicators, and device-name templates) that are matched against the
    /// machine's real hardware names. Rewriting those substrings in the child's memory,
    /// once the table appears there, makes the comparison miss any real hardware. Disk
    /// files are never touched, so file-integrity self-checks keep passing. Only
    /// equal-length replacements are used, so no structure or allocation changes.
    /// </summary>
#if NPG_TEST_HOOKS
    internal static class ResourceNeutralizer
    {
        private const long BlobBaseOffset = 0x3bc;
        internal const int WatchTimeoutMilliseconds = 180000;
        private const int PollMilliseconds = 400;
        internal const string BlobSignature = "The browser can't be used in virtual machine";
        private const long AnchorOffsetVbox = 0x23aa3;
        private const long AnchorOffsetQemu = 0x23aab;

        private static readonly Tuple<string, string>[] Pairs = BuildPairs();

        private static Tuple<string, string>[] BuildPairs()
        {
            // (original, equal-length replacement) for every virtualization indicator the
            // decrypted table contains. Sorted longest-first so longer names win over
            // their shorter substrings ("VMWare SVGA II" before "VMWare").
            Tuple<string, string>[] pairs =
            {
                Tuple.Create("VM Additions PC/AT Enhanced PS/2 Keyboard", "VM Additi0ns PC/AT Enhanced PS/2 Keyboard"),
                Tuple.Create("VMWare Accelerated AMD PCNet Adapter", "VMWar3 Accelerated AMD PCNet Adapter"),
                Tuple.Create("Parallels Mouse Synchronization Tool", "Paral1els Mouse Synchronization Tool"),
                Tuple.Create("VMWare Virtual IDE Hard Drive", "VMWar3 Virtual IDE Hard Drive"),
                Tuple.Create("VM Additions S3 Trio32/64", "VM Additi0ns S3 Trio32/64"),
                Tuple.Create("VMWare Pointing Device", "VMWare P0inting Device"),
                Tuple.Create("Parallels Video Driver", "Paral1els Video Driver"),
                Tuple.Create("Parallels Network Adapter", "Paral1els Network Adapter"),
                Tuple.Create("VM Additions PS/2 Port Mouse", "VM Additi0ns PS/2 Port Mouse"),
                Tuple.Create("VMWare SCSI Controller", "VMWar3 SCSI Controller"),
                Tuple.Create("PRL Virtual CD-ROM", "PRL Virtua1 CD-ROM"),
                Tuple.Create("VMWare SVGA II", "VMWare 5VGA II"),
                Tuple.Create("Red Hat VirtIO", "Red Hat VirtlO"),
                Tuple.Create("Sun VirtualBox", "Sun VirtualB0x"),
                Tuple.Create("Msft Virtual", "Msft Virtval"),
                Tuple.Create("Wine Adapter", "W1ne Adapter"),
                Tuple.Create("VMWare SVGA", "VMWare 5VGA"),
                Tuple.Create("Wine HID ", "W1ne HID "),
                Tuple.Create("Wine USB ", "W1ne USB "),
                Tuple.Create("Parallels", "Paral1els"),
                Tuple.Create("VMWare", "VMWar3"),
                Tuple.Create("VRTUAL", "VRTUA1"),
                Tuple.Create("VBOX", "VBOY"),
                Tuple.Create("QEMU", "QEMV"),
                Tuple.Create("XEN ", "YEN "),
                Tuple.Create("PRLS", "PRLT"),
                Tuple.Create("WINE", "W1NE"),
            };
            return pairs;
        }

        internal static void StartWatch(IntPtr process, TraceLog log)
        {
            Thread watcher = new Thread(() => Watch(process, log)) { IsBackground = true, Name = "ResourceNeutralizer" };
            watcher.Start();
        }

        private static void Watch(IntPtr process, TraceLog log)
        {
            byte[] signature = Encoding.ASCII.GetBytes(BlobSignature);
            int deadline = Environment.TickCount + WatchTimeoutMilliseconds;
            HashSet<long> interestingRegions = new HashSet<long>();
            int consecutiveScanFailures = 0;
            int totalApplied = 0;
            try
            {
                // The table may be decrypted more than once (per-consumer copies), may be
                // re-decrypted into the same address, or may still be partially encrypted
                // when first seen. The watcher therefore re-verifies every known copy for
                // the whole watch window and rewrites any entry that is back to its
                // original text. Reads that fail transiently (region freed between query
                // and read) are retried; only repeated failures end the watch early.
                while (Environment.TickCount < deadline)
                {
                    Thread.Sleep(PollMilliseconds);
                    List<object> applied = new List<object>(), seen = new List<object>();
                    bool anyRegionRead = false;
                    try
                    {
                        anyRegionRead = ScanPass(process, signature, interestingRegions, applied, seen);
                    }
                    catch (Win32Exception)
                    {
                        // Surface-level failure for this whole pass; the next poll retries.
                    }
                    if (anyRegionRead) consecutiveScanFailures = 0; else if (++consecutiveScanFailures >= 8) break;
                    if (applied.Count > 0)
                    {
                        totalApplied += applied.Count;
                        log.Event("resource_neutralized", new { regions = interestingRegions.Count, applied = applied.Count, totalApplied = totalApplied });
                    }
                    else if (seen.Count > 0)
                    {
                        log.Event("resource_seen", new { regions = seen });
                    }
                }
                log.Event("resource_neutralize_done", new { totalApplied = totalApplied, regions = interestingRegions.Count });
            }
            catch (Exception error)
            {
                // The child may exit or restrict memory access at any moment; this watcher is advisory.
                try { log.Event("resource_neutralize_stopped", new { message = error.GetType().Name + ": " + error.Message, totalApplied = totalApplied }); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }

        /// <summary>True once the signature sentence exists anywhere in readable private memory.</summary>
        internal static bool SignaturePresent(IntPtr process, byte[] signature)
        {
            long address = 0x10000;
            long maximum = 0x7fffffffL;
            while (address < maximum)
            {
                Native.MemoryBasicInformation info;
                if (Native.VirtualQueryEx(process, new IntPtr(address), out info,
                                          (UIntPtr)Marshal.SizeOf(typeof(Native.MemoryBasicInformation))) == IntPtr.Zero)
                    break;
                long regionSize = info.RegionSize.ToInt64();
                if (regionSize <= 0) break;
                long next = address + regionSize;
                bool readable = info.State == 0x1000 && info.Type == 0x20000 &&
                                (info.Protect & 0x100) == 0 && (info.Protect & 0xff) != 0x01 &&
                                (info.Protect & 0xff) != 0x00;
                if (readable && regionSize <= 0x4000000)
                {
                    try
                    {
                        if (RegionContains(process, address, regionSize, signature)) return true;
                    }
                    catch (Win32Exception) { }
                }
                address = next;
            }
            return false;
        }

        /// <summary>
        /// One full memory sweep. Regions that contain the signature sentence are the
        /// decrypted string resource (the runtime pool is repacked, so offsets differ
        /// from the on-disk blob); every poll those regions are re-searched for the
        /// indicator strings and any original occurrence is rewritten in place.
        /// Returns true when at least one region could be read.
        /// </summary>
        private static bool ScanPass(IntPtr process, byte[] signature, HashSet<long> interestingRegions,
                                     List<object> applied, List<object> seen)
        {
            bool anyRead = false;
            long address = 0x10000;
            long maximum = 0x7fffffffL;
            while (address < maximum)
            {
                Native.MemoryBasicInformation info;
                if (Native.VirtualQueryEx(process, new IntPtr(address), out info,
                                          (UIntPtr)Marshal.SizeOf(typeof(Native.MemoryBasicInformation))) == IntPtr.Zero)
                    break;
                long regionSize = info.RegionSize.ToInt64();
                if (regionSize <= 0) break;
                long next = address + regionSize;
                bool readable = info.State == 0x1000 && info.Type == 0x20000 &&
                                (info.Protect & 0x100) == 0 && (info.Protect & 0xff) != 0x01 &&
                                (info.Protect & 0xff) != 0x00;
                if (readable && regionSize <= 0x4000000) // skip huge reservations
                {
                    bool alreadyInteresting = interestingRegions.Contains(address);
                    try
                    {
                        bool hasSignature = alreadyInteresting || RegionContains(process, address, regionSize, signature);
                        if (hasSignature)
                        {
                            if (!alreadyInteresting)
                            {
                                interestingRegions.Add(address);
                                seen.Add("0x" + address.ToString("x"));
                            }
                            NeutralizeRegion(process, address, regionSize, applied);
                            anyRead = true;
                        }
                        else
                        {
                            anyRead = anyRead || RegionReadable(process, address, regionSize);
                        }
                    }
                    catch (Win32Exception)
                    {
                        // Region freed or protected between query and read: skip it.
                    }
                }
                address = next;
            }
            return anyRead;
        }

        private static bool RegionReadable(IntPtr process, long address, long regionSize)
        {
            try
            {
                Program.Read(process, address, 16);
                return true;
            }
            catch (Win32Exception)
            {
                return false;
            }
        }

        private static bool RegionContains(IntPtr process, long address, long regionSize, byte[] signature)
        {
            const long chunkSize = 0x800000; // 8 MiB per ReadProcessMemory call
            const int overlap = 512;
            for (long offset = 0; offset < regionSize; offset += chunkSize)
            {
                long take = Math.Min(chunkSize + overlap, regionSize - offset);
                if (take < signature.Length) break;
                byte[] buffer = Program.Read(process, address + offset, (int)take);
                if (FindAll(buffer, signature, 0).Count > 0) return true;
            }
            return false;
        }

        private static void NeutralizeRegion(IntPtr process, long address, long regionSize, List<object> applied)
        {
            const long chunkSize = 0x800000;
            const int overlap = 512;
            for (long offset = 0; offset < regionSize; offset += chunkSize)
            {
                long take = Math.Min(chunkSize + overlap, regionSize - offset);
                if (take < 16) break;
                byte[] buffer;
                try
                {
                    buffer = Program.Read(process, address + offset, (int)take);
                }
                catch (Win32Exception)
                {
                    continue;
                }
                NeutralizeBuffer(process, address + offset, buffer, applied);
            }
        }

        private static void NeutralizeBuffer(IntPtr process, long chunkAddress, byte[] buffer, List<object> applied)
        {
            List<long[]> written = new List<long[]>(); // [start, end) intervals inside the chunk
            foreach (Tuple<string, string> pair in Pairs)
            {
                byte[] needle = Encoding.ASCII.GetBytes(pair.Item1);
                byte[] replacement = Encoding.ASCII.GetBytes(pair.Item2);
                int searchFrom = 0;
                int index;
                while ((index = IndexOf(buffer, needle, searchFrom)) >= 0)
                {
                    searchFrom = index + needle.Length;
                    bool overlaps = false;
                    foreach (long[] interval in written)
                    {
                        if (index < interval[1] && interval[0] < index + needle.Length) { overlaps = true; break; }
                    }
                    if (overlaps) continue;
                    long target = chunkAddress + index;
                    WriteChildMemory(process, target, replacement);
                    if (Program.Equal(Program.Read(process, target, replacement.Length), replacement))
                        applied.Add("0x" + target.ToString("x") + ":" + pair.Item1);
                    written.Add(new long[] { index, index + needle.Length });
                }
            }
        }

        private static List<long> FindAll(byte[] haystack, byte[] needle, long relativeBase)
        {
            List<long> found = new List<long>();
            int searchFrom = 0;
            int index;
            while ((index = IndexOf(haystack, needle, searchFrom)) >= 0)
            {
                found.Add(relativeBase + index);
                searchFrom = index + needle.Length;
            }
            return found;
        }

        private static int IndexOf(byte[] haystack, byte[] needle, int start)
        {
            int limit = haystack.Length - needle.Length;
            for (int i = start; i <= limit; ++i)
            {
                if (haystack[i] != needle[0]) continue;
                bool match = true;
                for (int j = 1; j < needle.Length; ++j)
                {
                    if (haystack[i + j] != needle[j]) { match = false; break; }
                }
                if (match) return i;
            }
            return -1;
        }

        private static void WriteChildMemory(IntPtr process, long address, byte[] replacement)
        {
            IntPtr location = new IntPtr(address);
            UIntPtr length = new UIntPtr((uint)replacement.Length);
            uint previous;
            if (!Native.VirtualProtectEx(process, location, length, 0x40, out previous))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot make string page writable");
            try
            {
                UIntPtr written;
                if (!Native.WriteProcessMemory(process, location, replacement, length, out written))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "WriteProcessMemory failed for string patch");
                if (!Native.FlushInstructionCache(process, location, length))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "FlushInstructionCache failed for string patch");
            }
            finally
            {
                uint ignored;
                Native.VirtualProtectEx(process, location, length, previous, out ignored);
            }
        }
    }

#endif

    public sealed class Patch
    {
        public string id { get; set; }
        public string rva { get; set; }
        public string expected { get; set; }
        public string replacement { get; set; }
        public string rationale { get; set; }
    }

    /// <summary>
    /// One equal-length byte corruption of a kill-path match string inside the
    /// child's mapped image data. Neutres must never target executable code:
    /// preflight rejects any neutre whose RVA resolves to an executable
    /// section unless the plan explicitly opts in (the harmless test fixture).
    /// </summary>
    public sealed class DataNeutre
    {
        public string id { get; set; }
        public string rva { get; set; }
        public string expected { get; set; }
        public string replacement { get; set; }
        public string rationale { get; set; }
    }

    public sealed class Plan
    {
        public int schemaVersion { get; set; }
        public string targetName { get; set; }
        public string targetSha256 { get; set; }
        public string status { get; set; }
        public string readinessWindowClass { get; set; }
        public bool readinessWindowVisible { get; set; }
        public int readinessTimeoutMilliseconds { get; set; }
        public string activation { get; set; }
        public List<Patch> patches { get; set; }
        public List<DataNeutre> dataNeutres { get; set; }
        public bool dataNeutresAllowExecutableSection { get; set; }
    }

    /// <summary>
    /// Lab-only probe: write a fixed byte sequence into the child's mapped .text
    /// at the first successful policy activation, then observe how the original
    /// reacts. The write is validated against expected bytes before it happens
    /// and the instruction cache is flushed afterwards.
    /// </summary>
    internal sealed class TextTrial
    {
        internal uint Rva;
        internal byte[] Expected;
        internal byte[] Bytes;
        internal int DelayMilliseconds;
        // Lab-only mirror hunt: scan the suspended child's whole readable memory
        // for extra copies of the needle strings / patched-region windows. The
        // original's region self-check implies a pristine mirror exists somewhere
        // (suspected: the 66 MiB .mfrt window); finding it is the key to making
        // image patches invisible to the compare.
        internal string[] MirrorHuntNeedles;
        // Lab-only debug trapper: pump debug events on the supervision thread.
        // WaitForDebugEvent silently receives nothing when called from a thread
        // other than the creator (measured), so the pump is fused into the
        // activation loop instead of running on its own thread.
        internal bool TrapPump;
        // Lab-only debugger-free exit capture: an RWX stub page inside the child
        // records whoever calls the process-exit APIs, then parks that thread.
        // Reveals the killer's return address with no debug port attached.
        internal bool ExitHook;
        // Lab-only guard-network decapitation: the "corrupted, reinstall"
        // handler (FUN_140380340) is the single shared response of every
        // self-check guard; a one-byte ret at its entry defangs the network.
        internal bool HandlerRet;
        // Lab-only probes for the guard net's data-section coverage: the EXE's
        // import table lives inside .rdata, so an identical-value rewrite of an
        // IAT slot tests whether that area is guarded; the WM_CLOSE latch is a
        // real mechanism living in the .data zero-init tail.
        internal bool IdataProbe;
        internal bool LatchMagic;
    }

    internal sealed class Options
    {
        internal bool Check;
        internal bool NoUi;
        internal bool Help;
#if NPG_TEST_HOOKS
        internal bool FailAfterRemoteValidation;
        internal string PatchMode;
        internal bool NeutralizeVm;
        internal bool NoDataNeutres;
        internal string DataNeuterTiming;
        internal string NeutreKeep;
        internal readonly List<string> NeutreSkip = new List<string>();
        internal string TextTrial;
        internal string TextTrialExpected;
        internal string TextTrialBytes;
        internal int TextTrialDelay;
        internal int CloseAfterSeconds;
        internal string MirrorHunt;
        internal bool TrapExit;
        internal bool ExitHook;
        internal bool HandlerRet;
        internal bool IdataProbe;
        internal bool LatchMagic;
#endif
        internal bool StopSignal;
        internal string Target;
        internal string Log;
        internal readonly List<string> Forward = new List<string>();
        internal static Options Parse(string[] arguments)
        {
            Options value = new Options();
            for (int i = 0; i < arguments.Length; ++i)
            {
                string item = arguments[i];
                if (item == "--")
                {
                    for (++i; i < arguments.Length; ++i) value.Forward.Add(arguments[i]);
                    break;
                }
                if (item == "--check") value.Check = true;
#if NPG_TEST_HOOKS
                else if (item == "--test-fail-after-create") value.FailAfterRemoteValidation = true;
                else if (item == "--patch-mode")
                {
                    if (++i == arguments.Length) throw new ArgumentException("Missing value for --patch-mode");
                    value.PatchMode = arguments[i];
                    if (value.PatchMode != "immediate" && value.PatchMode != "none" && value.PatchMode != "deferred"
                        && value.PatchMode != "delayed" && value.PatchMode != "startup" && value.PatchMode != "trace")
                        throw new ArgumentException("Unknown experimental patch mode: " + value.PatchMode);
                }
                else if (item == "--lab-neutralize-vm") value.NeutralizeVm = true;
                else if (item == "--no-data-neutres") value.NoDataNeutres = true;
                else if (item == "--data-neuter-timing")
                {
                    if (++i == arguments.Length) throw new ArgumentException("Missing value for --data-neuter-timing");
                    value.DataNeuterTiming = arguments[i];
                    if (value.DataNeuterTiming != "suspend" && value.DataNeuterTiming != "activation")
                        throw new ArgumentException("Unknown data neutre timing: " + value.DataNeuterTiming);
                }
                else if (item == "--data-neutres-keep")
                {
                    if (++i == arguments.Length) throw new ArgumentException("Missing value for --data-neutres-keep");
                    value.NeutreKeep = arguments[i];
                }
                else if (item == "--data-neutres-skip")
                {
                    if (++i == arguments.Length) throw new ArgumentException("Missing value for --data-neutres-skip");
                    value.NeutreSkip.Add(arguments[i]);
                }
                else if (item == "--text-trial")
                {
                    if (++i == arguments.Length) throw new ArgumentException("Missing value for --text-trial");
                    value.TextTrial = arguments[i];
                }
                else if (item == "--text-trial-expected")
                {
                    if (++i == arguments.Length) throw new ArgumentException("Missing value for --text-trial-expected");
                    value.TextTrialExpected = arguments[i];
                }
                else if (item == "--text-trial-bytes")
                {
                    if (++i == arguments.Length) throw new ArgumentException("Missing value for --text-trial-bytes");
                    value.TextTrialBytes = arguments[i];
                }
                else if (item == "--text-trial-delay")
                {
                    if (++i == arguments.Length) throw new ArgumentException("Missing value for --text-trial-delay");
                    if (!Int32.TryParse(arguments[i], out value.TextTrialDelay) || value.TextTrialDelay < 0)
                        throw new ArgumentException("Invalid --text-trial-delay milliseconds");
                }
                else if (item == "--close-after")
                {
                    if (++i == arguments.Length) throw new ArgumentException("Missing value for --close-after");
                    if (!Int32.TryParse(arguments[i], out value.CloseAfterSeconds) || value.CloseAfterSeconds <= 0)
                        throw new ArgumentException("Invalid --close-after seconds");
                }
                else if (item == "--mirror-hunt")
                {
                    if (++i == arguments.Length) throw new ArgumentException("Missing value for --mirror-hunt");
                    value.MirrorHunt = arguments[i];
                }
                else if (item == "--trap-exit") value.TrapExit = true;
                else if (item == "--exit-hook") value.ExitHook = true;
                else if (item == "--handler-ret") value.HandlerRet = true;
                else if (item == "--idata-probe") value.IdataProbe = true;
                else if (item == "--latch-magic") value.LatchMagic = true;
#endif
                else if (item == "--stop") value.StopSignal = true;
                else if (item == "--no-ui") value.NoUi = true;
                else if (item == "--help" || item == "-h") value.Help = true;
                else if (item == "--exe" || item == "--log")
                {
                    if (++i == arguments.Length) throw new ArgumentException("Missing value for " + item);
                    if (item == "--exe") value.Target = arguments[i];
                    else value.Log = arguments[i];
                }
                else value.Forward.Add(item);
            }
            return value;
        }
    }

    internal sealed class TraceLog : IDisposable
    {
        private readonly StreamWriter writer;
        private readonly object gate = new object();
        private bool writeFailed;
        internal readonly string PathName;
        internal TraceLog(string path)
        {
            if (String.IsNullOrEmpty(path))
                path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                                    "ProcessPolicyRewrite", "logs", Guid.NewGuid().ToString("N") + ".jsonl");
            PathName = Path.GetFullPath(path);
            Directory.CreateDirectory(Path.GetDirectoryName(PathName));
            writer = new StreamWriter(new FileStream(PathName, FileMode.CreateNew, FileAccess.Write, FileShare.Read),
                                      new UTF8Encoding(false));
            writer.AutoFlush = true;
        }
        internal void Event(string kind, object value)
        {
            if (writeFailed) return;
            try
            {
                lock (gate)
                {
                    if (writeFailed) return;
                    writer.WriteLine(new JavaScriptSerializer().Serialize(new {
                        time = DateTimeOffset.UtcNow.ToString("o"), eventType = kind, data = value
                    }));
                }
            }
            catch (IOException error) { LogFailure(error); }
            catch (UnauthorizedAccessException error) { LogFailure(error); }
        }
        private void LogFailure(Exception error)
        {
            writeFailed = true;
            try { Console.Error.WriteLine("Diagnostic log unavailable: " + error.Message); }
            catch (IOException) { }
            catch (ObjectDisposedException) { }
        }
        public void Dispose()
        {
            try { writer.Dispose(); }
            catch (IOException error) { LogFailure(error); }
            catch (UnauthorizedAccessException error) { LogFailure(error); }
        }
    }

    internal sealed class PeImage
    {
        internal readonly byte[] Bytes;
        internal readonly int NtOffset;
        internal readonly uint ImageSize;
        private readonly int sectionTable;
        private readonly ushort sectionCount;

        internal PeImage(byte[] bytes)
        {
            Bytes = bytes;
            Require(bytes.Length >= 0x100 && bytes[0] == 0x4d && bytes[1] == 0x5a, "Invalid DOS header");
            NtOffset = BitConverter.ToInt32(bytes, 0x3c);
            Require(NtOffset >= 0x40 && NtOffset <= bytes.Length - 0x108, "Invalid PE header position");
            Require(BitConverter.ToUInt32(bytes, NtOffset) == 0x4550, "Invalid PE signature");
            Require(BitConverter.ToUInt16(bytes, NtOffset + 4) == 0x8664, "Only AMD64 targets are supported");
            Require(BitConverter.ToUInt16(bytes, NtOffset + 24) == 0x20b, "Expected PE32+");
            ImageSize = BitConverter.ToUInt32(bytes, NtOffset + 24 + 56);
            sectionCount = BitConverter.ToUInt16(bytes, NtOffset + 6);
            sectionTable = NtOffset + 24 + BitConverter.ToUInt16(bytes, NtOffset + 20);
            Require(sectionCount > 0 && sectionTable <= bytes.Length - sectionCount * 40, "Invalid section table");
        }

        internal int CodeOffset(uint rva, int count)
        {
            Require(count > 0 && count <= 32 && (ulong)rva + (uint)count <= ImageSize, "Invalid patch extent");
            for (int i = 0; i < sectionCount; ++i)
            {
                int entry = sectionTable + i * 40;
                uint start = BitConverter.ToUInt32(Bytes, entry + 12);
                uint rawSize = BitConverter.ToUInt32(Bytes, entry + 16);
                uint rawOffset = BitConverter.ToUInt32(Bytes, entry + 20);
                uint flags = BitConverter.ToUInt32(Bytes, entry + 36);
                if (rva < start || (ulong)rva + (uint)count > (ulong)start + rawSize) continue;
                Require((flags & 0x20000000) != 0, "Patch must be in a file-backed executable section");
                ulong position = (ulong)rawOffset + rva - start;
                Require(position + (uint)count <= (ulong)Bytes.Length, "Truncated section");
                return checked((int)position);
            }
            throw new InvalidDataException("Patch RVA has no file-backed executable mapping");
        }

        /// <summary>
        /// File offset for a data neutre. Unlike code patches, the target must
        /// be readable file-backed data and normally must NOT be an executable
        /// section: a neutre that lands in code would be a code patch in
        /// disguise. Only a plan that explicitly opts in (the test fixture)
        /// may neutre bytes inside an executable section.
        /// </summary>
        internal int DataOffset(uint rva, int count, bool allowExecutable)
        {
            Require(count > 0 && (ulong)rva + (uint)count <= ImageSize, "Invalid data neutre extent");
            for (int i = 0; i < sectionCount; ++i)
            {
                int entry = sectionTable + i * 40;
                uint start = BitConverter.ToUInt32(Bytes, entry + 12);
                uint rawSize = BitConverter.ToUInt32(Bytes, entry + 16);
                uint rawOffset = BitConverter.ToUInt32(Bytes, entry + 20);
                uint flags = BitConverter.ToUInt32(Bytes, entry + 36);
                if (rva < start || (ulong)rva + (uint)count > (ulong)start + rawSize) continue;
                Require((flags & 0x40000000) != 0, "Data neutre must be in a readable section");
                if (!allowExecutable)
                    Require((flags & 0x20000000) == 0, "Data neutre must not target an executable section");
                ulong position = (ulong)rawOffset + rva - start;
                Require(position + (uint)count <= (ulong)Bytes.Length, "Truncated section");
                return checked((int)position);
            }
            throw new InvalidDataException("Data neutre RVA has no file-backed mapping");
        }

        internal static void Require(bool value, string message)
        {
            if (!value) throw new InvalidDataException(message);
        }
    }

    internal static class Native
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct StartupInfo
        {
            internal int cb;
            internal string reserved, desktop, title;
            internal uint x, y, width, height, charsX, charsY, fill, flags;
            internal ushort showWindow, reservedSize;
            internal IntPtr reservedData, stdin, stdout, stderr;
        }
        [StructLayout(LayoutKind.Sequential)]
        internal struct ProcessInfo
        {
            internal IntPtr process, thread;
            internal uint processId, threadId;
        }
        [StructLayout(LayoutKind.Sequential)]
        internal struct BasicInfo
        {
            internal IntPtr reserved1, peb, reserved2, reserved3, processId, reserved4;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        internal static extern bool CreateProcessW(string application, StringBuilder command, IntPtr pa, IntPtr ta,
            bool inherit, uint flags, IntPtr environment, string cwd, ref StartupInfo startup, out ProcessInfo info);
        [DllImport("ntdll.dll")]
        internal static extern int NtQueryInformationProcess(IntPtr process, int kind, out BasicInfo value,
            uint length, out uint returned);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool ReadProcessMemory(IntPtr process, IntPtr address, byte[] data, UIntPtr size, out UIntPtr read);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool WriteProcessMemory(IntPtr process, IntPtr address, byte[] data, UIntPtr size, out UIntPtr written);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool VirtualProtectEx(IntPtr process, IntPtr address, UIntPtr size, uint protect, out uint oldProtect);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool FlushInstructionCache(IntPtr process, IntPtr address, UIntPtr size);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern uint ResumeThread(IntPtr thread);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool GetExitCodeProcess(IntPtr process, out uint code);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool TerminateProcess(IntPtr process, uint code);
        [DllImport("kernel32.dll")]
        internal static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern IntPtr VirtualQueryEx(IntPtr process, IntPtr address, out MemoryBasicInformation info, UIntPtr length);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern IntPtr VirtualAllocEx(IntPtr process, IntPtr address, UIntPtr size, uint allocationType, uint protect);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern IntPtr CreateEventW(IntPtr attributes, bool manualReset, bool initialState, string name);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        internal static extern IntPtr OpenEventW(uint desiredAccess, bool inherit, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool SetEvent(IntPtr handle);

        [StructLayout(LayoutKind.Sequential)]
        internal struct MemoryBasicInformation
        {
            public IntPtr BaseAddress;
            public IntPtr AllocationBase;
            public uint AllocationProtect;
            private uint padding1;
            public IntPtr RegionSize;
            public uint State;
            public uint Protect;
            public uint Type;
            private uint padding2;
        }
    }

    internal static class Program
    {
        internal static string Quote(string value)
        {
            // Windows CommandLineToArgvW/CRT escaping. No command shell is used.
            StringBuilder result = new StringBuilder("\"");
            int backslashes = 0;
            foreach (char character in value)
            {
                if (character == '\\') { ++backslashes; continue; }
                if (character == '"') result.Append('\\', backslashes * 2 + 1);
                else result.Append('\\', backslashes);
                result.Append(character);
                backslashes = 0;
            }
            result.Append('\\', backslashes * 2);
            return result.Append('"').ToString();
        }

        internal static byte[] Hex(string value)
        {
            string compact = value.Replace(" ", "").Replace("\r", "").Replace("\n", "");
            PeImage.Require(compact.Length > 0 && compact.Length % 2 == 0, "Invalid hex bytes");
            byte[] result = new byte[compact.Length / 2];
            for (int i = 0; i < result.Length; ++i)
                result[i] = Byte.Parse(compact.Substring(i * 2, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            return result;
        }
        internal static uint Rva(string value)
        {
            return UInt32.Parse(value.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? value.Substring(2) : value,
                                NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        }
        private static uint Rva(Patch value)
        {
            return Rva(value.rva);
        }
        internal static bool Equal(byte[] first, byte[] second)
        {
            if (first.Length != second.Length) return false;
            for (int i = 0; i < first.Length; ++i) if (first[i] != second[i]) return false;
            return true;
        }
        internal static string HexSpace(byte[] bytes)
        {
            StringBuilder text = new StringBuilder();
            foreach (byte value in bytes) { if (text.Length > 0) text.Append(' '); text.Append(value.ToString("x2")); }
            return text.ToString();
        }
        private static string Hash(byte[] bytes)
        {
            using (SHA256 sha = SHA256.Create())
                return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();
        }
        internal static byte[] Read(IntPtr process, long address, int count)
        {
            byte[] bytes = new byte[count];
            UIntPtr read;
            if (!Native.ReadProcessMemory(process, new IntPtr(address), bytes, new UIntPtr((uint)count), out read))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "ReadProcessMemory failed");
            PeImage.Require(read.ToUInt64() == (ulong)count, "Partial process memory read");
            return bytes;
        }
        private static Plan LoadPlan()
        {
            using (Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("PatchPlan.json"))
            {
                PeImage.Require(stream != null, "Embedded patch plan is missing");
                using (StreamReader reader = new StreamReader(stream, Encoding.UTF8))
                    return new JavaScriptSerializer().Deserialize<Plan>(reader.ReadToEnd());
            }
        }

        private static PeImage Preflight(Plan plan, string path, byte[] source)
        {
            PeImage.Require(plan.schemaVersion == 1 && plan.patches != null && plan.patches.Count > 0, "Invalid patch plan");
            string activation = String.IsNullOrEmpty(plan.activation) ? "code-patches" : plan.activation;
            PeImage.Require(activation == "code-patches" || activation == "policy-data",
                            "Unknown plan activation mode: " + activation);
            PeImage.Require(plan.readinessTimeoutMilliseconds >= 0 && plan.readinessTimeoutMilliseconds <= 300000,
                            "Startup readiness timeout must be between 0 and 300000 milliseconds");
            PeImage.Require(String.Equals(Path.GetFileName(path), plan.targetName, StringComparison.OrdinalIgnoreCase),
                            "Unexpected target filename");
            PeImage.Require(String.Equals(Hash(source), plan.targetSha256, StringComparison.OrdinalIgnoreCase),
                            "Target SHA-256 does not match this exact supported build");
            PeImage image = new PeImage(source);
            List<Tuple<uint, uint>> ranges = new List<Tuple<uint, uint>>();
            HashSet<string> ids = new HashSet<string>();
            foreach (Patch patch in plan.patches)
            {
                PeImage.Require(!String.IsNullOrEmpty(patch.id) && ids.Add(patch.id), "Invalid or repeated patch ID");
                byte[] expected = Hex(patch.expected), replacement = Hex(patch.replacement);
                PeImage.Require(expected.Length == replacement.Length, "Patch changes instruction extent");
                uint start = Rva(patch), end = checked(start + (uint)expected.Length);
                foreach (Tuple<uint, uint> range in ranges)
                    PeImage.Require(end <= range.Item1 || start >= range.Item2, "Overlapping patches");
                ranges.Add(Tuple.Create(start, end));
                int offset = image.CodeOffset(start, expected.Length);
                byte[] actual = new byte[expected.Length];
                Array.Copy(source, offset, actual, 0, actual.Length);
                PeImage.Require(Equal(actual, expected), "Source bytes do not match patch " + patch.id);
            }
            // Data neutres are validated with the same rigor as code patches:
            // pinned bytes against the on-disk image, unique IDs, and no overlap
            // with any code patch or other neutre. DataOffset additionally
            // rejects executable-section targets unless the plan opts in.
            foreach (DataNeutre neutre in plan.dataNeutres ?? new List<DataNeutre>())
            {
                PeImage.Require(!String.IsNullOrEmpty(neutre.id) && ids.Add(neutre.id), "Invalid or repeated neutre ID");
                byte[] expected = Hex(neutre.expected), replacement = Hex(neutre.replacement);
                PeImage.Require(expected.Length == replacement.Length, "Data neutre changes data extent");
                uint start = Rva(neutre.rva), end = checked(start + (uint)expected.Length);
                foreach (Tuple<uint, uint> range in ranges)
                    PeImage.Require(end <= range.Item1 || start >= range.Item2, "Overlapping neutre or patch");
                ranges.Add(Tuple.Create(start, end));
                int offset = image.DataOffset(start, expected.Length, plan.dataNeutresAllowExecutableSection);
                byte[] actual = new byte[expected.Length];
                Array.Copy(source, offset, actual, 0, actual.Length);
                PeImage.Require(Equal(actual, expected), "Source bytes do not match neutre " + neutre.id);
            }
            return image;
        }

        private static int Run(Plan plan, Options options, TraceLog log)
        {
            string path = TargetDiscovery.Resolve(options.Target, plan.targetName, plan.targetSha256);
            Native.ProcessInfo child = new Native.ProcessInfo();
            bool activated = false;
            try
            {
                // The source file handle is closed before the child is even created: holding
                // it for the whole browser lifetime makes the browser's own file checks see
                // an external reader for hours and fail its authorization logic.
                byte[] source = File.ReadAllBytes(path);
                PeImage image = Preflight(plan, path, source);
                log.Event("preflight", new { sha256 = plan.targetSha256, patchCount = plan.patches.Count,
                    neutreCount = (plan.dataNeutres ?? new List<DataNeutre>()).Count,
                    status = plan.status, checkOnly = options.Check });
                if (options.Check)
                {
                    Console.WriteLine(new JavaScriptSerializer().Serialize(new {
                        verified = true, sha256 = plan.targetSha256, patchCount = plan.patches.Count,
                        neutreCount = (plan.dataNeutres ?? new List<DataNeutre>()).Count, status = plan.status
                    }));
                    return 0;
                }

                StringBuilder command = new StringBuilder(Quote(path));
                foreach (string argument in options.Forward) command.Append(" ").Append(Quote(argument));
                Native.StartupInfo startup = new Native.StartupInfo();
                startup.cb = Marshal.SizeOf(typeof(Native.StartupInfo));
                uint createFlags = 0x4;
#if NPG_TEST_HOOKS
                if (options.PatchMode == "trace") createFlags |= 0x2;
                if (options.TrapExit)
                    // CREATE_SUSPENDED combined with the debug flag blocks all debug
                    // events (measured against a benign target), so the trapper
                    // creates the child running under the debugger instead.
                    createFlags = 0x2;
#endif
                if (!Native.CreateProcessW(path, command, IntPtr.Zero, IntPtr.Zero, false, createFlags,
                                           IntPtr.Zero, Path.GetDirectoryName(path), ref startup, out child))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == 740) throw new Win32Exception(error, "The original browser requires administrator privileges; run this launcher as administrator");
                    throw new Win32Exception(error, "CreateProcessW failed");
                }
                try
                {
                    log.Event("child_created_suspended", new { pid = child.processId });
                    Native.BasicInfo basic;
                    uint returned;
                    int status = Native.NtQueryInformationProcess(child.process, 0, out basic,
                        (uint)Marshal.SizeOf(typeof(Native.BasicInfo)), out returned);
                    PeImage.Require(status >= 0 && basic.peb != IntPtr.Zero, "Cannot locate the new process PEB");
                    // AMD64 PEB ImageBaseAddress offset; validate the remote PE before using any patch RVA.
                    long imageBase = BitConverter.ToInt64(Read(child.process, basic.peb.ToInt64() + 0x10, 8), 0);
                    byte[] dos = Read(child.process, imageBase, 0x40);
                    PeImage.Require(dos[0] == 0x4d && dos[1] == 0x5a && BitConverter.ToInt32(dos, 0x3c) == image.NtOffset,
                                    "Unexpected remote DOS header");
                    byte[] header = Read(child.process, imageBase + image.NtOffset, 0x80);
                    PeImage.Require(BitConverter.ToUInt32(header, 0) == 0x4550 && BitConverter.ToUInt16(header, 4) == 0x8664 &&
                                    BitConverter.ToUInt32(header, 24 + 56) == image.ImageSize, "Unexpected remote PE identity");
#if NPG_TEST_HOOKS
                    // The debug-event pump is fused into the supervision loop
                    // (WaitForDebugEvent only works on the creator thread).
                    if (options.TrapExit)
                        log.Event("trap_mode_note", new { note = "debug events will be pumped on the supervision thread" });
#endif
                    // Validate all remote bytes before changing any page. For the
                    // heap-table activation this doubles as a live identity check.
                    foreach (Patch patch in plan.patches)
                        PeImage.Require(Equal(Read(child.process, imageBase + Rva(patch), Hex(patch.expected).Length), Hex(patch.expected)),
                                        "Remote bytes do not match patch " + patch.id);
                    // Data neutres: corrupt the third kill path's match strings in
                    // the child's mapped .rdata before any browser code runs. This
                    // is a pure data write, so the file-based integrity checks and
                    // the code-integrity surface are untouched. The lab build can
                    // defer the write to the heap-activation moment or disable it
                    // for A/B discrimination.
                    List<DataNeutre> neutres = plan.dataNeutres ?? new List<DataNeutre>();
                    bool deferNeutres = false;
#if NPG_TEST_HOOKS
                    if (options.NoDataNeutres) neutres = new List<DataNeutre>();
                    else
                    {
                        if (options.DataNeuterTiming == "activation") deferNeutres = true;
                        // Ablation filters: restrict neutres to one kill-path
                        // group, or drop a single entry, to isolate which
                        // corruption the original's early phase reacts to.
                        if (options.NeutreKeep != null)
                        {
                            List<DataNeutre> kept = new List<DataNeutre>();
                            foreach (DataNeutre neutre in neutres)
                                if (neutre.id.StartsWith(options.NeutreKeep, StringComparison.Ordinal))
                                    kept.Add(neutre);
                            neutres = kept;
                        }
                        foreach (string skipped in options.NeutreSkip)
                            neutres.RemoveAll(delegate(DataNeutre neutre) { return neutre.id == skipped; });
                    }
#endif
                    if (neutres.Count > 0 && !deferNeutres)
                        ImageDataNeutralizer.Apply(child.process, imageBase, neutres, log);
                    string activation = String.IsNullOrEmpty(plan.activation) ? "code-patches" : plan.activation;
                    PeImage.Require(activation == "code-patches" || activation == "policy-data",
                                    "Unknown plan activation mode: " + activation);
                    if (activation == "policy-data")
                    {
                        // Emptying the heap rule table needs no code modification and no
                        // window marker: the decrypted table itself is the readiness signal,
                        // so the launcher never races the original's code-integrity checks.
                        log.Event("child_initializing", new { pid = child.processId, activation = activation });
#if NPG_TEST_HOOKS
                        // In trap mode the child was created running under the
                        // debugger, so there is no suspended primary thread to resume.
                        if (!options.TrapExit)
                            PeImage.Require(Native.ResumeThread(child.thread) == 1, "Unexpected primary-thread suspend count");
#else
                        PeImage.Require(Native.ResumeThread(child.thread) == 1, "Unexpected primary-thread suspend count");
#endif
#if NPG_FULL
                        // Launcher-mediated exit: the resident watcher hands the
                        // real DestroyWindow back and posts WM_CLOSE when a
                        // second instance runs with --stop.
                        StartStopWatcher(child.process, child.processId, imageBase, log);
#endif
#if NPG_TEST_HOOKS
                        // PolicyData.Activate supervises the child synchronously until exit,
                        // so background helpers must start before it blocks.
                        if (options.CloseAfterSeconds > 0)
                            CloseAfterStart(child.process, child.processId, imageBase, options.CloseAfterSeconds, log);
                        TextTrial trial = null;
                        if (options.MirrorHunt != null)
                        {
                            List<string> needles = new List<string>();
                            foreach (string part in options.MirrorHunt.Split(','))
                            {
                                string name = part.Trim();
                                if (name.Length > 0) needles.Add(name);
                            }
                            PeImage.Require(needles.Count > 0, "No mirror-hunt needles given");
                            trial = new TextTrial { MirrorHuntNeedles = needles.ToArray() };
                            trial.DelayMilliseconds = options.TextTrialDelay;
                        }
                        else if (options.TextTrial != null)
                        {
                            trial = new TextTrial();
                            trial.Rva = Rva(options.TextTrial);
                            trial.Expected = options.TextTrialExpected == null
                                ? new byte[0] : Hex(options.TextTrialExpected);
                            // Default probe: mov eax,1 over a five-byte call site.
                            trial.Bytes = options.TextTrialBytes == null
                                ? new byte[] { 0xb8, 0x01, 0x00, 0x00, 0x00 } : Hex(options.TextTrialBytes);
                            trial.DelayMilliseconds = options.TextTrialDelay;
                            if (trial.Expected.Length > 0 && trial.Expected.Length != trial.Bytes.Length)
                                throw new ArgumentException("Text trial expected/replacement lengths differ");
                        }
                        if (options.TrapExit)
                        {
                            if (trial == null) trial = new TextTrial();
                            trial.TrapPump = true;
                        }
                        if (options.ExitHook)
                        {
                            if (trial == null) trial = new TextTrial();
                            trial.ExitHook = true;
                        }
                        if (options.HandlerRet)
                        {
                            if (trial == null) trial = new TextTrial();
                            trial.HandlerRet = true;
                        }
                        if (options.IdataProbe)
                        {
                            if (trial == null) trial = new TextTrial();
                            trial.IdataProbe = true;
                        }
                        if (options.LatchMagic)
                        {
                            if (trial == null) trial = new TextTrial();
                            trial.LatchMagic = true;
                        }
                        PolicyData.Activate(child.process, imageBase, child.processId, log, deferNeutres ? neutres : null, trial);
#else
                        PolicyData.Activate(child.process, imageBase, child.processId, log, deferNeutres ? neutres : null);
#endif
                    }
                    else
                    {
#if NPG_TEST_HOOKS
                    if (options.FailAfterRemoteValidation)
                        throw new InvalidOperationException("Injected fixture failure after remote validation");
                    string patchMode = options.PatchMode;
#else
                    string patchMode = null;
#endif
                    if (String.IsNullOrEmpty(patchMode))
                        patchMode = String.IsNullOrEmpty(plan.readinessWindowClass) ? "immediate" : "startup";
                    if (patchMode == "immediate" || patchMode == "trace")
                        ApplyCodePatches(child.process, imageBase, plan, log);
                    uint suspendCount = Native.ResumeThread(child.thread);
                    PeImage.Require(suspendCount == 1, "Unexpected primary-thread suspend count");
                    if (patchMode == "startup")
                    {
                        log.Event("child_initializing", new { pid = child.processId });
                        BrowserReadiness.Wait(child.process, child.processId, plan.readinessWindowClass,
                                              plan.readinessTimeoutMilliseconds, plan.readinessWindowVisible, log);
                        BrowserReadiness.Suspend(child.process);
                        log.Event("child_suspended_for_policy", new { pid = child.processId });
                        try
                        {
                            ApplyCodePatches(child.process, imageBase, plan, log);
                        }
                        finally
                        {
                            BrowserReadiness.Resume(child.process);
                        }
                    }
                    log.Event("child_resumed", new { pid = child.processId });
#if NPG_TEST_HOOKS
                    if (patchMode == "deferred" || patchMode == "delayed")
                        DeferredPatchStart(child.process, plan, log, patchMode == "delayed" ? 10000 : 0);
                    if (patchMode == "trace")
                        Tracer.Start(child.process, child.processId, log);
                    if (options.NeutralizeVm) ResourceNeutralizer.StartWatch(child.process, log);
#endif
                    }
#if NPG_TEST_HOOKS
                    if (options.CloseAfterSeconds > 0)
                        CloseAfterStart(child.process, child.processId, imageBase, options.CloseAfterSeconds, log);
#endif
                    activated = true;
                }
                finally
                {
                    // A failed startup must not leave our unmodified or partially modified
                    // browser running a process-closing policy. Only our own new PID is touched.
                    if (!activated && child.process != IntPtr.Zero)
                    {
                        bool stopped = Native.TerminateProcess(child.process, 0xE0000001);
                        int stopError = stopped ? 0 : Marshal.GetLastWin32Error();
                        uint cleanupWait = Native.WaitForSingleObject(child.process, 5000);
                        log.Event("failed_child_cleanup", new { pid = child.processId, stopped = stopped, wait = cleanupWait, error = stopError });
                        if (cleanupWait != 0)
                            throw new InvalidOperationException("Incomplete browser child PID " + child.processId +
                                " could not be confirmed terminated (Win32 " + stopError + ", wait " + cleanupWait + ")");
                    }
                    if (child.thread != IntPtr.Zero) { Native.CloseHandle(child.thread); child.thread = IntPtr.Zero; }
                    if (!activated && child.process != IntPtr.Zero) { Native.CloseHandle(child.process); child.process = IntPtr.Zero; }
                }
                uint wait = Native.WaitForSingleObject(child.process, 0xFFFFFFFF);
                PeImage.Require(wait == 0, "Waiting for the browser failed");
                uint code;
                if (!Native.GetExitCodeProcess(child.process, out code))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "GetExitCodeProcess failed");
                log.Event("child_exit", new { pid = child.processId, code = code });
                return unchecked((int)code);
            }
            finally
            {
                if (child.thread != IntPtr.Zero) Native.CloseHandle(child.thread);
                if (child.process != IntPtr.Zero) Native.CloseHandle(child.process);
            }
        }

#if NPG_FULL
        // Full-bypass build: a named event lets a second launcher instance
        // (--stop) request a clean, user-style shutdown of the supervised
        // browser: the real DestroyWindow is restored for the main window and
        // WM_CLOSE is posted, so the original unwinds through its own exit path.
        private static void StartStopWatcher(IntPtr process, uint pid, long imageBase, TraceLog log)
        {
            IntPtr stopEvent = Native.CreateEventW(IntPtr.Zero, false, false, "Local\\LDBFullBypassStop");
            if (stopEvent == IntPtr.Zero) return;
            Thread watcher = new Thread(delegate()
            {
                try
                {
                    if (Native.WaitForSingleObject(stopEvent, 0xFFFFFFFF) != 0) return;
                    Neutralization.ReleaseAndClose(process, imageBase, pid, log);
                }
                catch (Exception error)
                {
                    log.Event("release_failed", new { message = error.GetType().Name + ": " + error.Message });
                }
            }) { IsBackground = true, Name = "FullBypassStopWatcher" };
            watcher.Start();
        }
#endif

#if NPG_TEST_HOOKS
        // Lab-only closing helper: after N seconds, unlock the original's WM_CLOSE
        // gate by writing its own magic value into the latch global, then ask the
        // main window to close. If the browser does not exit within the grace
        // period, fall back to terminating only our own child.
        private static void CloseAfterStart(IntPtr process, uint processId, long imageBase, int seconds, TraceLog log)
        {
            Thread worker = new Thread(() =>
            {
                try
                {
                    Thread.Sleep(seconds * 1000);
                    if (Native.WaitForSingleObject(process, 0) == 0)
                    {
                        log.Event("close_after_skipped_child_gone", new { });
                        return;
                    }
                    // DAT_140cff1b8 is the WM_CLOSE latch: the WndProc swallows
                    // WM_CLOSE unless this global equals 0x67932.
                    UIntPtr written;
                    byte[] magic = BitConverter.GetBytes(0x67932);
                    if (!Native.WriteProcessMemory(process, new IntPtr(imageBase + 0xcff1b8), magic,
                            new UIntPtr((uint)magic.Length), out written))
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot write the WM_CLOSE latch");
                    log.Event("close_latch_written", new { rva = "0xcff1b8" });
                    IntPtr window = FindMainWindow(processId);
                    if (window == IntPtr.Zero)
                    {
                        log.Event("close_after_no_window", new { pid = processId });
                        return;
                    }
                    if (!PostMessageW(window, 0x10, IntPtr.Zero, IntPtr.Zero))
                        log.Event("close_after_post_failed", new { error = Marshal.GetLastWin32Error() });
                    else
                        log.Event("close_after_posted", new { window = window.ToInt64() });
                    for (int waited = 0; waited < 30000; waited += 500)
                    {
                        Thread.Sleep(500);
                        if (Native.WaitForSingleObject(process, 0) == 0)
                        {
                            log.Event("close_after_child_exited", new { });
                            return;
                        }
                    }
                    bool stopped = Native.TerminateProcess(process, 0xE0000002);
                    log.Event("close_after_fallback_terminate", new { stopped = stopped });
                }
                catch (Exception error)
                {
                    log.Event("close_after_stopped", new { message = error.GetType().Name + ": " + error.Message });
                }
            }) { IsBackground = true, Name = "CloseAfterWatcher" };
            worker.Start();
        }

        private delegate bool WindowCallback(IntPtr window, IntPtr value);
        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool EnumWindows(WindowCallback callback, IntPtr value);
        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);
        [DllImport("user32.dll")]
        private static extern bool IsWindowVisible(IntPtr window);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetClassNameW(IntPtr window, StringBuilder text, int count);
        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool PostMessageW(IntPtr window, uint message, IntPtr wparam, IntPtr lparam);

        private static IntPtr FindMainWindow(uint processId)
        {
            IntPtr found = IntPtr.Zero;
            EnumWindows((window, value) => {
                uint owner;
                GetWindowThreadProcessId(window, out owner);
                if (owner != processId) return true;
                if (!IsWindowVisible(window)) return true;
                StringBuilder name = new StringBuilder(256);
                GetClassNameW(window, name, name.Capacity);
                if (name.ToString() != "CEFCLIENT") return true;
                found = window;
                return false;
            }, IntPtr.Zero);
            return found;
        }

    // Lab-only exit-path trapper. The child is debugged from creation and INT3
    // is planted at every user-mode process-exit entry point (ntdll and
    // kernel32). If the region self-check ends the browser through those APIs,
    // the trap fires and the launcher logs the killer's call stack (with the
    // in-image return-address bytes for offline disassembly). If the browser
    // dies without any trap firing, the termination came from outside the
    // process - the kernel driver being the prime suspect.
    internal static class ExitTrapPump
    {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool WaitForDebugEvent(byte[] evt, uint milliseconds);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ContinueDebugEvent(uint pid, uint tid, uint status);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenThread(uint access, bool inherit, uint tid);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetThreadContext(IntPtr thread, byte[] context);
        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
        private static extern IntPtr GetProcAddress(IntPtr module, string name);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr LoadLibraryW(string name);

        internal static IntPtr GetProcEntry(IntPtr module, string name) { return GetProcAddress(module, name); }
        internal static IntPtr LocalNtdll() { return LoadLibraryW("ntdll.dll"); }
        internal static IntPtr LocalKernel32() { return LoadLibraryW("kernel32.dll"); }

        private const uint DBG_CONTINUE = 0x00010002;
        private const uint DBG_EXCEPTION_NOT_HANDLED = 0x80010001;
        private const int EXIT_PROCESS_DEBUG_EVENT = 5;
        private const uint THREAD_GET_CONTEXT = 0x0008;

        private static bool trapsPlanted;
        private static bool trapHit;
        private static readonly List<long[]> traps = new List<long[]>(); // child address + original byte

        // One non-blocking slice of the debug-event pump. Must be called on the
        // thread that created the debugged child; the supervision loop invokes
        // this every iteration while the trapper is active.
        internal static void PollOnce(IntPtr process, long imageBase, TraceLog log)
        {
            byte[] evt = new byte[256];
            try
            {
                if (!WaitForDebugEvent(evt, 0)) return;
                int code = BitConverter.ToInt32(evt, 0);
                uint dp = BitConverter.ToUInt32(evt, 4), dt = BitConverter.ToUInt32(evt, 8);
                if (code == 1) // EXCEPTION_DEBUG_EVENT
                {
                    int exCode = BitConverter.ToInt32(evt, 16);
                    long exAddr = BitConverter.ToInt64(evt, 16 + 16);
                    if (!trapsPlanted && exCode == unchecked((int)0x80000003))
                    {
                        try
                        {
                            PlantTraps(process, imageBase, log);
                            trapsPlanted = true;
                        }
                        catch (Exception plantError)
                        {
                            log.Event("exit_trap_plant_failed", new { message = plantError.GetType().Name + ": " + plantError.Message });
                        }
                        // The initial breakpoint must be continued even if trap
                        // planting failed, or the child freezes forever.
                        ContinueDebugEvent(dp, dt, DBG_CONTINUE);
                        return;
                    }
                    if (exCode == unchecked((int)0x80000003) && MatchesTrap(exAddr))
                    {
                        trapHit = true;
                        DumpKiller(process, dt, imageBase, exAddr, log);
                        Native.TerminateProcess(process, 0xE0000005);
                        ContinueDebugEvent(dp, dt, DBG_CONTINUE);
                        return;
                    }
                    ContinueDebugEvent(dp, dt, DBG_EXCEPTION_NOT_HANDLED);
                }
                else if (code == EXIT_PROCESS_DEBUG_EVENT)
                {
                    int exitCode = BitConverter.ToInt32(evt, 16);
                    log.Event(trapHit ? "exit_trap_then_exit" : "exit_without_trap",
                        new { pid = dp, code = exitCode, suspectExternal = !trapHit });
                    ContinueDebugEvent(dp, dt, DBG_CONTINUE);
                }
                else
                {
                    ContinueDebugEvent(dp, dt, DBG_CONTINUE);
                }
            }
            catch (Exception error)
            {
                log.Event("exit_trap_poll_failed", new { message = error.GetType().Name + ": " + error.Message, trapHit = trapHit });
            }
        }

        private static bool MatchesTrap(long address)
        {
            foreach (long[] trap in traps)
                if (trap[0] == address) return true;
            return false;
        }

        // Resolve the child's ntdll/kernel32 through its PEB loader list.
        // Returns false while the loader list has not been populated yet.
        internal static bool ResolveModules(IntPtr process, out long childNtdll, out long childKernel32)
        {
            childNtdll = 0; childKernel32 = 0;
            Native.BasicInfo basic;
            uint returned;
            int status = Native.NtQueryInformationProcess(process, 0, out basic,
                (uint)Marshal.SizeOf(typeof(Native.BasicInfo)), out returned);
            if (status < 0 || basic.peb == IntPtr.Zero) return false;
            long ldr = BitConverter.ToInt64(Program.Read(process, basic.peb.ToInt64() + 0x18, 8), 0);
            if (ldr < 0x10000) return false;
            long head = ldr + 0x10;
            long entry = BitConverter.ToInt64(Program.Read(process, head, 8), 0);
            int walked = 0;
            while (entry != head && walked < 64)
            {
                byte[] node = Program.Read(process, entry, 0x70);
                long dllBase = BitConverter.ToInt64(node, 0x30);
                int nameLen = BitConverter.ToUInt16(node, 0x58);
                long nameBuf = BitConverter.ToInt64(node, 0x60);
                string name = "";
                if (nameBuf >= 0x10000 && nameLen > 0 && nameLen < 512)
                {
                    byte[] raw = Program.Read(process, nameBuf, nameLen);
                    name = Encoding.Unicode.GetString(raw).ToLowerInvariant();
                }
                if (name == "ntdll.dll") childNtdll = dllBase;
                if (name == "kernel32.dll") childKernel32 = dllBase;
                entry = BitConverter.ToInt64(node, 0);
                ++walked;
            }
            return childNtdll != 0 && childKernel32 != 0;
        }

        // Resolve the child's ntdll/kernel32 through its PEB loader list, then
        // plant INT3 at each exit entry using the local module's RVA.
        private static void PlantTraps(IntPtr process, long imageBase, TraceLog log)
        {
            long childNtdll, childKernel32;
            PeImage.Require(ResolveModules(process, out childNtdll, out childKernel32),
                "Trap: loader walk did not find ntdll/kernel32");
            IntPtr localNtdll = LoadLibraryW("ntdll.dll");
            IntPtr localKernel32 = LoadLibraryW("kernel32.dll");
            PlantOne(process, localNtdll, childNtdll, "RtlExitUserProcess", log);
            PlantOne(process, localNtdll, childNtdll, "NtTerminateProcess", log);
            PlantOne(process, localNtdll, childNtdll, "LdrShutdownProcess", log);
            PlantOne(process, localKernel32, childKernel32, "ExitProcess", log);
            PlantOne(process, localKernel32, childKernel32, "TerminateProcess", log);
            log.Event("exit_traps_planted", new { ntdll = "0x" + childNtdll.ToString("x"),
                kernel32 = "0x" + childKernel32.ToString("x"), count = traps.Count });
        }

        private static void PlantOne(IntPtr process, IntPtr localModule, long childBase, string name, TraceLog log)
        {
            IntPtr local = GetProcAddress(localModule, name);
            if (local == IntPtr.Zero) { log.Event("exit_trap_skip", new { name = name }); return; }
            long childAddress = childBase + (local.ToInt64() - localModule.ToInt64());
            byte original = Program.Read(process, childAddress, 1)[0];
            if (original == 0xcc) return;
            uint previous;
            if (!Native.VirtualProtectEx(process, new IntPtr(childAddress), new UIntPtr(1), 0x40, out previous))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot flip exit-trap page");
            try
            {
                UIntPtr written;
                if (!Native.WriteProcessMemory(process, new IntPtr(childAddress), new byte[] { 0xcc }, new UIntPtr(1), out written))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot write exit trap");
            }
            finally
            {
                uint ignored;
                Native.VirtualProtectEx(process, new IntPtr(childAddress), new UIntPtr(1), previous, out ignored);
            }
            Native.FlushInstructionCache(process, new IntPtr(childAddress), new UIntPtr(1));
            traps.Add(new long[] { childAddress, original });
        }

        private static void DumpKiller(IntPtr process, uint tid, long imageBase, long trapAddress, TraceLog log)
        {
            try
            {
                IntPtr thread = OpenThread(THREAD_GET_CONTEXT, false, tid);
                if (thread == IntPtr.Zero) { log.Event("exit_trap_hit_nothread", new { tid = tid }); return; }
                byte[] context = new byte[0x130];
                BitConverter.GetBytes((uint)0x100003).CopyTo(context, 0x30); // CONTEXT_AMD64 | CONTEXT_CONTROL
                if (!GetThreadContext(thread, context))
                {
                    Native.CloseHandle(thread);
                    log.Event("exit_trap_hit_nocontext", new { tid = tid, error = Marshal.GetLastWin32Error() });
                    return;
                }
                Native.CloseHandle(thread);
                long rip = BitConverter.ToInt64(context, 0x118);
                long rsp = BitConverter.ToInt64(context, 0xB8);
                log.Event("exit_trap_hit", new { tid = tid, trap = "0x" + trapAddress.ToString("x"),
                    rip = "0x" + rip.ToString("x"), rsp = "0x" + rsp.ToString("x") });
                byte[] stack;
                try { stack = Program.Read(process, rsp, 96 * 8); }
                catch (Win32Exception)
                {
                    try { stack = Program.Read(process, rsp, 32 * 8); }
                    catch (Win32Exception) { stack = new byte[0]; }
                }
                List<object> frames = new List<object>();
                for (int i = 0; i + 8 <= stack.Length; i += 8)
                {
                    long value = BitConverter.ToInt64(stack, i);
                    if (value < 0x10000) continue;
                    if (value >= imageBase && value < imageBase + 0x5645000L)
                    {
                        string bytes = "";
                        try { bytes = HexDumpOf(Program.Read(process, value, 32)); }
                        catch (Win32Exception) { }
                        frames.Add(new { qword = "0x" + value.ToString("x"), slot = i / 8,
                            rva = "0x" + (value - imageBase).ToString("x"), bytes = bytes });
                    }
                    else
                    {
                        frames.Add(new { qword = "0x" + value.ToString("x"), slot = i / 8 });
                    }
                }
                log.Event("exit_trap_stack", frames);
            }
            catch (Exception error)
            {
                log.Event("exit_trap_dump_failed", new { message = error.GetType().Name + ": " + error.Message });
            }
        }

        private static string HexDumpOf(byte[] bytes)
        {
            StringBuilder text = new StringBuilder();
            foreach (byte value in bytes) { if (text.Length > 0) text.Append(' '); text.Append(value.ToString("x2")); }
            return text.ToString();
        }
    }

    // Debugger-free exit capture. An RWX stub page is allocated inside the
    // child; the process-exit entry points are redirected to it with a
    // twelve-byte register jump. Whoever ends the browser through those APIs
    // has its return address and stack slice recorded into the stub page, and
    // the calling thread parks. The launcher polls the capture buffer and
    // reports the killer - with no debug port for anti-debug logic to notice.
    internal static class ExitHookPump
    {
        private static bool planted;
        private static bool captured;
        private static int hits;
        private static long stubBase, bufferBase;

        private static void AddImm64(List<byte> code, long value)
        {
            byte[] raw = BitConverter.GetBytes(value);
            code.AddRange(raw);
        }

        private static void WriteChild(IntPtr process, long address, byte[] bytes)
        {
            uint previous;
            if (!Native.VirtualProtectEx(process, new IntPtr(address), new UIntPtr((uint)bytes.Length), 0x40, out previous))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot make exit-hook page writable");
            try
            {
                UIntPtr written;
                if (!Native.WriteProcessMemory(process, new IntPtr(address), bytes, new UIntPtr((uint)bytes.Length), out written))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot write exit hook");
                PeImage.Require(Program.Equal(Program.Read(process, address, bytes.Length), bytes), "Exit-hook readback mismatch");
            }
            finally
            {
                uint ignored;
                Native.VirtualProtectEx(process, new IntPtr(address), new UIntPtr((uint)bytes.Length), previous, out ignored);
            }
            Native.FlushInstructionCache(process, new IntPtr(address), new UIntPtr((uint)bytes.Length));
        }

        private static void PatchEntry(IntPtr process, IntPtr localModule, long childBase, string name, long stub, TraceLog log)
        {
            IntPtr local = ExitTrapPump.GetProcEntry(localModule, name);
            if (local == IntPtr.Zero) { log.Event("exit_hook_skip", new { name = name }); return; }
            long childAddress = childBase + (local.ToInt64() - localModule.ToInt64());
            byte[] original = Program.Read(process, childAddress, 12);
            // mov r11, imm64 stub ; jmp r11
            List<byte> jump = new List<byte>();
            jump.Add(0x49); jump.Add(0xbb); AddImm64(jump, stub);
            jump.Add(0x41); jump.Add(0xff); jump.Add(0xe3);
            WriteChild(process, childAddress, jump.ToArray());
            log.Event("exit_hook_entry", new { name = name, address = "0x" + childAddress.ToString("x"),
                stub = "0x" + stub.ToString("x"), original = Program.HexSpace(original) });
        }

        // Try once per supervision tick; returns true when planting is done.
        internal static bool TryPlant(IntPtr process, TraceLog log)
        {
            if (planted) return true;
            long childNtdll, childKernel32;
            if (!ExitTrapPump.ResolveModules(process, out childNtdll, out childKernel32)) return false;
            IntPtr page = Native.VirtualAllocEx(process, IntPtr.Zero, new UIntPtr(0x1000), 0x1000, 0x40);
            if (page == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot allocate exit-hook page");
            stubBase = page.ToInt64();
            bufferBase = stubBase + 0x800;
            // Four stubs, one per hooked API, each recording its identity so the
            // capture tells which exit route the killer took. Layout per stub:
            // [rax+0x00]=rcx [rax+8]=rdx [rax+0x10]=return [rax+0x18]=rsp
            // [rax+0x20..0x420]=0x80 stack qwords [rax+0x5f8]=marker [rax+0x5fc]=id
            WriteStub(process, stubBase + 0x000, 1);
            WriteStub(process, stubBase + 0x100, 2);
            WriteStub(process, stubBase + 0x200, 3);
            WriteStub(process, stubBase + 0x300, 4);
            log.Event("exit_hook_stub_ready", new { stub = "0x" + stubBase.ToString("x"), buffer = "0x" + bufferBase.ToString("x") });
            PatchEntry(process, ExitTrapPump.LocalKernel32(), childKernel32, "ExitProcess", stubBase + 0x000, log);
            PatchEntry(process, ExitTrapPump.LocalKernel32(), childKernel32, "TerminateProcess", stubBase + 0x100, log);
            PatchEntry(process, ExitTrapPump.LocalNtdll(), childNtdll, "RtlExitUserProcess", stubBase + 0x200, log);
            PatchEntry(process, ExitTrapPump.LocalNtdll(), childNtdll, "NtTerminateProcess", stubBase + 0x300, log);
            planted = true;
            log.Event("exit_hooks_planted", new { });
            return true;
        }

        private static void WriteStub(IntPtr process, long stub, int identity)
        {
            List<byte> code = new List<byte>();
            code.Add(0x48); code.Add(0xb8); AddImm64(code, bufferBase);            // mov rax, buffer
            code.AddRange(new byte[] { 0x48, 0x89, 0x08 });                          // mov [rax], rcx
            code.AddRange(new byte[] { 0x48, 0x89, 0x50, 0x08 });                  // mov [rax+8], rdx
            code.AddRange(new byte[] { 0x48, 0x8b, 0x14, 0x24 });                   // mov rdx, [rsp]
            code.AddRange(new byte[] { 0x48, 0x89, 0x50, 0x10 });                   // mov [rax+0x10], rdx
            code.AddRange(new byte[] { 0x48, 0x89, 0x60, 0x18 });                   // mov [rax+0x18], rsp
            code.AddRange(new byte[] { 0x48, 0x89, 0xe6 });                          // mov rsi, rsp
            code.AddRange(new byte[] { 0x48, 0x8d, 0x78, 0x20 });                   // lea rdi, [rax+0x20]
            code.AddRange(new byte[] { 0x48, 0xc7, 0xc1, 0x80, 0x00, 0x00, 0x00 }); // mov rcx, 0x80 qwords
            code.AddRange(new byte[] { 0xf3, 0x48, 0xa5 });                          // rep movsq
            code.AddRange(new byte[] { 0xc7, 0x80, 0xf8, 0x05, 0x00, 0x00, 0x00, 0xee, 0xff, 0xc0 }); // marker
            code.AddRange(new byte[] { 0xc7, 0x80, 0xfc, 0x05, 0x00, 0x00 });        // mov dword [rax+0x5fc], id
            code.AddRange(BitConverter.GetBytes(identity));
            code.AddRange(new byte[] { 0xeb, 0xfe });                                // park the caller
            WriteChild(process, stub, code.ToArray());
        }

        // Poll the capture buffer; on the first hit, dump the killer's frame,
        // then keep watching briefly for a second distinct exit path before
        // ending this diagnostic run.
        private static int capturedTick;
        private static long lastReturn;
        private static bool ended;

        internal static void Poll(IntPtr process, long imageBase, TraceLog log)
        {
            if (!planted || ended) return;
            byte[] marker;
            try { marker = Program.Read(process, bufferBase + 0x5f8, 4); }
            catch (Win32Exception) { return; }
            if (BitConverter.ToUInt32(marker, 0) != 0xC0FFEE00) return;
            byte[] blob = Program.Read(process, bufferBase, 0x600);
            long returnAddress = BitConverter.ToInt64(blob, 0x10);
            if (!captured)
            {
                captured = true;
                capturedTick = Environment.TickCount;
                DumpFrame(process, imageBase, blob, log);
            }
            else if (returnAddress != lastReturn)
            {
                hits++;
                log.Event("exit_hook_second_path", new {
                    hits = hits, returnAddress = "0x" + returnAddress.ToString("x") });
                DumpFrame(process, imageBase, blob, log);
            }
            if (captured && unchecked(Environment.TickCount - capturedTick) > 15000)
            {
                ended = true;
                bool stopped = Native.TerminateProcess(process, 0xE0000006);
                log.Event("exit_hook_terminated_child", new { stopped = stopped, hits = hits + 1 });
            }
        }

        private static void DumpFrame(IntPtr process, long imageBase, byte[] blob, TraceLog log)
        {
            long exitCode = BitConverter.ToInt64(blob, 0);
            long secondArg = BitConverter.ToInt64(blob, 8);
            long returnAddress = BitConverter.ToInt64(blob, 0x10);
            long rsp = BitConverter.ToInt64(blob, 0x18);
            int identity = BitConverter.ToInt32(blob, 0x5fc);
            lastReturn = returnAddress;
            bool inImage = returnAddress >= imageBase && returnAddress < imageBase + 0x5645000L;
            log.Event("exit_hook_hit", new {
                hits = hits + 1, exitCode = exitCode, secondArg = secondArg, api = identity,
                returnAddress = "0x" + returnAddress.ToString("x"), rsp = "0x" + rsp.ToString("x"),
                inImage = inImage, rva = inImage ? "0x" + (returnAddress - imageBase).ToString("x") : "" });
            List<object> frames = new List<object>();
            for (int i = 0; i < 128; ++i)
            {
                long value = BitConverter.ToInt64(blob, 0x20 + i * 8);
                if (value < 0x10000) continue;
                if (value >= imageBase && value < imageBase + 0x5645000L)
                {
                    string bytes = "";
                    try { bytes = Program.HexSpace(Program.Read(process, value, 48)); }
                    catch (Win32Exception) { }
                    frames.Add(new { qword = "0x" + value.ToString("x"), slot = i,
                        rva = "0x" + (value - imageBase).ToString("x"), bytes = bytes });
                }
                else
                {
                    frames.Add(new { qword = "0x" + value.ToString("x"), slot = i });
                }
            }
            log.Event("exit_hook_stack", frames);
            DumpWideStack(process, imageBase, rsp, log);
        }

        // The killer's own frame is often consumed by tail-jumps, but its stale
        // return addresses remain scattered up the thread stack. Sweep the
        // whole stack region for image pointers; the killer's code range shows
        // up as a cluster.
        private static void DumpWideStack(IntPtr process, long imageBase, long rsp, TraceLog log)
        {
            try
            {
                Native.MemoryBasicInformation info;
                if (Native.VirtualQueryEx(process, new IntPtr(rsp), out info,
                        (UIntPtr)Marshal.SizeOf(typeof(Native.MemoryBasicInformation))) == IntPtr.Zero) return;
                long baseAddress = info.BaseAddress.ToInt64();
                long regionEnd = baseAddress + info.RegionSize.ToInt64();
                List<object> hitsFound = new List<object>();
                HashSet<long> seen = new HashSet<long>();
                const long chunk = 0x80000;
                for (long address = Math.Max(baseAddress, rsp); address < regionEnd; address += chunk)
                {
                    long take = Math.Min(chunk + 8, regionEnd - address);
                    if (take < 8) break;
                    byte[] buffer;
                    try { buffer = Program.Read(process, address, (int)Math.Min(take, 0x800000)); }
                    catch (Win32Exception) { break; }
                    for (int i = 0; i + 8 <= buffer.Length; i += 8)
                    {
                        long value = BitConverter.ToInt64(buffer, i);
                        if (value < imageBase || value >= imageBase + 0x5645000L) continue;
                        if (!seen.Add(value)) continue;
                        string bytes = "";
                        try { bytes = Program.HexSpace(Program.Read(process, value, 48)); }
                        catch (Win32Exception) { }
                        hitsFound.Add(new { rva = "0x" + (value - imageBase).ToString("x"),
                            at = "rsp+" + (address + i - rsp).ToString("x"), bytes = bytes });
                        if (hitsFound.Count >= 60) break;
                    }
                    if (hitsFound.Count >= 60) break;
                }
                log.Event("exit_hook_stack_wide", hitsFound);
            }
            catch (Exception error)
            {
                log.Event("exit_hook_wide_failed", new { message = error.GetType().Name + ": " + error.Message });
            }
        }
    }

        /// <summary>
        /// Experiment only: wait until the child decrypts its string table, then apply the
        /// code patches. This distinguishes a one-shot early integrity scan from a
        /// continuous one, and measures how long the unpatched startup survives.
        /// </summary>
        internal static void DeferredPatchStart(IntPtr process, Plan plan, TraceLog log, int delayMilliseconds)
        {
            byte[] signature = Encoding.ASCII.GetBytes(ResourceNeutralizer.BlobSignature);
            Thread worker = new Thread(() =>
            {
                int deadline = Environment.TickCount + ResourceNeutralizer.WatchTimeoutMilliseconds;
                bool applied = false;
                try
                {
                    if (delayMilliseconds > 0)
                    {
                        Thread.Sleep(delayMilliseconds);
                        log.Event("deferred_delay_elapsed", new { delayMilliseconds = delayMilliseconds });
                    }
                    while (Environment.TickCount < deadline && !applied)
                    {
                        Thread.Sleep(200);
                        if (!ResourceNeutralizer.SignaturePresent(process, signature)) continue;
                        Native.BasicInfo basic;
                        uint returned;
                        int status = Native.NtQueryInformationProcess(process, 0, out basic,
                            (uint)Marshal.SizeOf(typeof(Native.BasicInfo)), out returned);
                        PeImage.Require(status >= 0 && basic.peb != IntPtr.Zero, "Deferred: cannot locate the PEB");
                        long imageBase = BitConverter.ToInt64(Read(process, basic.peb.ToInt64() + 0x10, 8), 0);
                        log.Event("deferred_patch_begin", new { });
                        ApplyCodePatches(process, imageBase, plan, log);
                        applied = true;
                    }
                }
                catch (Exception error)
                {
                    log.Event("deferred_patch_stopped", new { message = error.GetType().Name + ": " + error.Message });
                    return;
                }
                if (!applied) log.Event("deferred_patch_timeout", new { });
            }) { IsBackground = true, Name = "DeferredPatcher" };
            worker.Start();
        }
#endif

        internal static void ApplyCodePatches(IntPtr process, long imageBase, Plan plan, TraceLog log)
        {
            foreach (Patch patch in plan.patches)
                PeImage.Require(Equal(Read(process, imageBase + Rva(patch), Hex(patch.expected).Length), Hex(patch.expected)),
                                "Remote bytes do not match patch " + patch.id);
            foreach (Patch patch in plan.patches)
            {
                byte[] replacement = Hex(patch.replacement);
                IntPtr address = new IntPtr(imageBase + Rva(patch));
                UIntPtr length = new UIntPtr((uint)replacement.Length);
                uint previous;
                if (!Native.VirtualProtectEx(process, address, length, 0x40, out previous))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot make patch page writable");
                try
                {
                    UIntPtr written;
                    if (!Native.WriteProcessMemory(process, address, replacement, length, out written))
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "WriteProcessMemory failed");
                    PeImage.Require(written.ToUInt64() == (ulong)replacement.Length, "Partial process memory write");
                    PeImage.Require(Equal(Read(process, address.ToInt64(), replacement.Length), replacement), "Patch readback mismatch");
                }
                finally
                {
                    uint ignored;
                    if (!Native.VirtualProtectEx(process, address, length, previous, out ignored))
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "Cannot restore original page protection");
                }
                if (!Native.FlushInstructionCache(process, address, length))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "FlushInstructionCache failed");
                log.Event("patch_verified", new { id = patch.id, rva = patch.rva });
            }
        }

        [STAThread]
        private static int Main(string[] arguments)
        {
            Options options = null;
            TraceLog log = null;
            try
            {
                if (IntPtr.Size != 8) throw new PlatformNotSupportedException("Use the AMD64 build");
                options = Options.Parse(arguments);
#if CHECK_ONLY
                options.Check = true;
                options.NoUi = true;
#endif
                if (options.Help)
                {
                    Console.WriteLine("ProcessPolicyLauncher [--check] [--exe path] [--log new-file] [--no-ui] [-- browser arguments]");
                    return 0;
                }
#if NPG_FULL
                if (options.StopSignal)
                {
                    IntPtr stop = Native.OpenEventW(0x0002, false, "Local\\LDBFullBypassStop");
                    if (stop == IntPtr.Zero)
                    {
                        Console.Error.WriteLine("No live FullBypass session found");
                        return 1;
                    }
                    bool signaled = Native.SetEvent(stop);
                    Native.CloseHandle(stop);
                    return signaled ? 0 : 1;
                }
#endif
                log = new TraceLog(options.Log);
                return Run(LoadPlan(), options, log);
            }
            catch (Exception error)
            {
                string message = error.GetType().Name + ": " + error.Message;
                if (log != null) log.Event("error", new { message = message });
                Console.Error.WriteLine(message);
                if (options != null && !options.NoUi && !options.Check)
                    System.Windows.Forms.MessageBox.Show(message, "Process policy rewrite", System.Windows.Forms.MessageBoxButtons.OK,
                                                         System.Windows.Forms.MessageBoxIcon.Error);
                return 1;
            }
            finally { if (log != null) log.Dispose(); }
        }
    }
}
