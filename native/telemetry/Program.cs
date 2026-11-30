// Purpose: Collect kernel file-write events and read bounded metadata frames inside test guests.
// Works with: monitoring/helpers/kernel_telemetry.py; lab/qualification/backend_transport.py;
//   scripts/Build-KernelCollector.ps1
// Used by: monitoring/helpers/kernel_telemetry.py, which starts the collector and reads its output

// Read-only ETW collection. No injection, process modification or file writes.
// Kernel ETW authorization is required; do not weaken ACLs to grant access.
//
// ETW (Event Tracing for Windows) is the kernel's built-in event log. This program subscribes
// to its file and process events and prints one JSON object per line on standard output:
//   {"kind": "ready", ...}        the session started
//   {"kind": "file_write", ...}   a process wrote to a file (who, which file, how many bytes, when)
//   {"kind": "health", ...}       every 2 seconds: counters of events it had to skip or drop
//   {"kind": "stopped", ...}      the session ended normally
//   {"kind": "unavailable", ...}  it could not run, with the reason
// The Python side reads these lines; typing "stop" on standard input ends the session.
using System.Diagnostics;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

/// <summary>
/// Command-line entry point and the ETW file-write collector.
/// </summary>
internal static class Program
{
    // Counters reported in every health line, so the reader can tell how complete the data is.
    private static long dropped;              // events lost because the output queue was full
    private static long unresolvedPaths;      // writes whose file name could not be worked out
    private static long unresolvedIdentities; // writes whose process had already exited or was hidden
    private static long outsideProbeScope;    // writes from other processes while watching one PID
    // A bounded queue between the ETW callbacks (many writers) and the single stdout writer.
    private static readonly Channel<object> Events = Channel.CreateBounded<object>(
        new BoundedChannelOptions(1024) { SingleReader = true, SingleWriter = false, FullMode = BoundedChannelFullMode.Wait });

    /// <summary>
    /// Queue one event for output. Never blocks: if the queue is full, the event is counted as
    /// dropped instead, so a slow reader cannot stall the kernel event stream.
    /// </summary>
    private static void Publish(object value)
    {
        if (!Events.Writer.TryWrite(value)) Interlocked.Increment(ref dropped);
    }

    /// <summary>
    /// Describe the process behind an event as its id plus start time (the start time tells two
    /// processes apart when Windows reuses an id). Returns null if the process cannot be
    /// inspected or started after the event, which means the id has already been reused.
    /// </summary>
    private static object? Identity(int pid, DateTime observed)
    {
        try
        {
            using Process process = Process.GetProcessById(pid);
            DateTime started = process.StartTime.ToUniversalTime();
            if (started > observed.ToUniversalTime()) return null; // PID reuse
            return new { pid, creation = new DateTimeOffset(started).ToUnixTimeMilliseconds() / 1000.0 };
        }
        catch { return null; } // Never guess an inaccessible/exited identity.
    }

    /// <summary>
    /// Lab only: read a small piece of a result file inside the Windows Sandbox and return it
    /// through the process exit code.
    /// <para>
    /// The host can see a guest program's exit code but not its files, so results travel out
    /// three bytes at a time: offset -1 returns the file length, any other offset returns the
    /// three bytes starting there. 0x40000000 is added so a real answer can never be mistaken
    /// for an ordinary error code. <paramref name="identity"/> is "setup" or a 32-digit run id;
    /// files over 32 KiB and paths through links are refused, and it only runs as the sandbox user.
    /// </para>
    /// </summary>
    private static int ReadLabFrame(string identity, string offsetText)
    {
        if (!string.Equals(Environment.UserName, "WDAGUtilityAccount", StringComparison.OrdinalIgnoreCase) ||
            !File.Exists(@"C:\SentinelAV-Test\preflight.json"))
            throw new InvalidOperationException("Lab metadata export requires the Sandbox account and bootstrap");
        string path;
        if (identity == "setup") path = @"C:\SentinelAV-Test\TelemetrySetup\result.json";
        else if (Guid.TryParseExact(identity, "N", out _))
            path = @"C:\SentinelAV-Test\Qualification\" + identity + @"\export.bin";
        else throw new ArgumentException("Invalid lab metadata identity");
        // Refuse if the file or any folder above it is a link (junction or symbolic link).
        for (FileSystemInfo? entry = new FileInfo(path); entry is not null;
            entry = entry is FileInfo file ? file.Directory : ((DirectoryInfo)entry).Parent)
            if ((entry.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("Linked lab metadata path refused");
        byte[] bytes = File.ReadAllBytes(path);
        if (bytes.Length == 0 || bytes.Length > 32768 || !int.TryParse(offsetText, out int offset) || offset < -1 || offset >= bytes.Length)
            throw new ArgumentException("Invalid bounded metadata frame");
        if (offset == -1) return 0x40000000 + bytes.Length;
        int value = 0;
        for (int i = 0; i < 3 && offset + i < bytes.Length; i++) value |= bytes[offset + i] << (8 * i);
        return 0x40000000 + value;
    }

    /// <summary>
    /// Pick a mode from the command line:
    /// no arguments = collect from every process; <c>--probe-pid N</c> = collect from one process;
    /// <c>--self-check</c> = confirm the ETW library loads, without starting a session;
    /// <c>--lab-export</c> and <c>--lab-probe-writer</c> = lab-only helpers.
    /// Any failure is printed as an "unavailable" line and exits with 1.
    /// </summary>
    private static async Task<int> Main(string[] arguments)
    {
        try
        {
            if (arguments.Length == 3 && arguments[0] == "--lab-export")
                return ReadLabFrame(arguments[1], arguments[2]);
            if (arguments.Length == 1 && arguments[0] == "--self-check")
            {
                Console.WriteLine(JsonSerializer.Serialize(new { kind = "self_check", dependency = typeof(TraceEventSession).Assembly.GetName().Name, etw_started = false }));
                return 0;
            }
            if (arguments is ["--lab-probe-writer"]) return LabProbeWriter.Run();
            if (arguments.Length == 0) return await RunCollector(null);
            if (arguments.Length == 2 && arguments[0] == "--probe-pid" &&
                int.TryParse(arguments[1], out int probePid) && probePid > 0)
                return await RunCollector(probePid);
            throw new ArgumentException("Unknown collector argument");
        }
        catch (Exception error)
        {
            Console.WriteLine(JsonSerializer.Serialize(new { kind = "unavailable", reason = error.Message }));
            return 1;
        }
    }

    /// <summary>
    /// Start a private kernel ETW session and stream file-write events until told to stop
    /// (Ctrl+C, "stop" on standard input, or the session ending).
    /// <para>
    /// Write events often arrive without a file name, so the collector remembers which file each
    /// kernel file object was opened for (at most 4096 at a time) and fills the name in from that.
    /// If <paramref name="probePid"/> is set, only that process's writes are reported.
    /// </para>
    /// </summary>
    private static async Task<int> RunCollector(int? probePid)
    {
        Console.OutputEncoding = new System.Text.UTF8Encoding(false);
        // A unique session name, so two collectors never fight over the same session.
        string sessionName = "SentinelAV-FileIO-" + Guid.NewGuid().ToString("N");
        using var session = new TraceEventSession(sessionName);
        session.StopOnDispose = true;
        // Source access starts a session; the kernel provider must be first.
        session.EnableKernelProvider(KernelTraceEventParser.Keywords.FileIO |
            KernelTraceEventParser.Keywords.FileIOInit | KernelTraceEventParser.Keywords.Process | KernelTraceEventParser.Keywords.Thread);
        var source = session.Source;
        // Build a health line from the current counters.
        object Health(string kind) => new { kind, dropped = Interlocked.Read(ref dropped),
            unresolved_paths = Interlocked.Read(ref unresolvedPaths),
            unresolved_identities = Interlocked.Read(ref unresolvedIdentities),
            outside_probe_scope = Interlocked.Read(ref outsideProbeScope), etw_lost = source.EventsLost };
        using var heartbeat = new Timer(_ => Publish(Health("health")), null, TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(2));
        // Two ways to stop: Ctrl+C, or the parent process writing "stop".
        Console.CancelKeyPress += (_, args) => { args.Cancel = true; session.Stop(); };
        _ = Task.Run(() => { if (Console.ReadLine() == "stop") session.Stop(); });
        // The single writer that empties the queue onto standard output, one JSON object per line.
        Task writer = Task.Run(async () =>
        {
            await foreach (object value in Events.Reader.ReadAllAsync())
                Console.WriteLine(JsonSerializer.Serialize(value));
        });
        try
        {
            // Associate writes with the kernel file object from an earlier open.
            // Close and cleanup invalidate the association before object reuse.
            var openFiles = new Dictionary<ulong, (int Pid, string Path)>();
            // A file was opened: remember its name for later writes.
            source.Kernel.FileIOCreate += data =>
            {
                if (probePid.HasValue && data.ProcessID != probePid.Value) return;
                ulong fileObject = data.FileObject;
                if (fileObject == 0) return;
                openFiles.Remove(fileObject);
                string path = data.FileName ?? "";
                if (path.Length == 0 || path.Length > 32768) return;
                if (openFiles.Count >= 4096) openFiles.Clear();
                openFiles[fileObject] = (data.ProcessID, path);
            };
            // A file was closed: forget it, because Windows may reuse the file object.
            source.Kernel.FileIOCleanup += data => openFiles.Remove(data.FileObject);
            source.Kernel.FileIOClose += data => openFiles.Remove(data.FileObject);
            // A file was written: report it if we know both the file and the process.
            source.Kernel.FileIOWrite += data =>
            {
                if (probePid.HasValue && data.ProcessID != probePid.Value)
                { Interlocked.Increment(ref outsideProbeScope); return; }
                string path = data.FileName ?? "";
                if (path.Length == 0 && data.FileObject != 0 &&
                    openFiles.TryGetValue(data.FileObject, out var opened) && opened.Pid == data.ProcessID)
                    path = opened.Path;
                DateTime observed = data.TimeStamp.ToUniversalTime();
                if (path.Length == 0 || path.Length > 32768)
                { Interlocked.Increment(ref unresolvedPaths); return; }
                object? identity = Identity(data.ProcessID, observed);
                if (identity is null)
                { Interlocked.Increment(ref unresolvedIdentities); return; }
                Publish(new { kind = "file_write", identity, path, bytes = data.IoSize,
                    timestamp = new DateTimeOffset(observed).ToUnixTimeMilliseconds() / 1000.0 });
            };
            Publish(new { kind = "ready", source = "Windows kernel ETW", mutation = false, session = sessionName, probe_pid = probePid });
            // Blocks here, delivering events to the handlers above, until the session stops.
            source.Process();
            Publish(Health("stopped"));
            return 0;
        }
        catch (Exception error)
        {
            Publish(new { kind = "unavailable", reason = error.Message, dropped = Interlocked.Read(ref dropped) });
            return 1;
        }
        finally
        {
            // Stop the heartbeat, close the queue and wait until every queued line is printed.
            await heartbeat.DisposeAsync();
            Events.Writer.TryComplete();
            await writer;
        }
    }
}
