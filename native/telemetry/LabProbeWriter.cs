// Purpose: Write the dedicated harmless ETW fixture inside an owned Sandbox.
// Works with: Program.cs; lab/qualification/probe_writer.py.

using System.Text.RegularExpressions;

/// <summary>
/// Lab only: write one small harmless file at a moment the test chooses, so the lab can check
/// that the collector in <see cref="Program"/> really sees file writes.
/// <para>
/// The test and this writer take turns through marker files next to the target file:
/// the writer creates <c>.ready</c>, waits for the test to create <c>.start</c>, writes the file,
/// then waits for <c>.stop</c> before exiting. That keeps the process alive long enough for the
/// collector to identify it.
/// </para>
/// </summary>
internal static class LabProbeWriter
{
    /// <summary>
    /// Run the handshake and write the file named by SENTINELAV_PROBE_FILE.
    /// Refuses to run outside the Windows Sandbox, for a path outside the lab folder pattern, or
    /// through linked folders. Returns 0 on success and 1 if the test never sent a marker in time.
    /// </summary>
    public static int Run()
    {
        const string root = @"C:\SentinelAV-Test";
        if (!string.Equals(Environment.UserName, "WDAGUtilityAccount", StringComparison.OrdinalIgnoreCase) ||
            !File.Exists(Path.Combine(root, "preflight.json")))
            throw new InvalidOperationException("Probe writer requires the Sandbox account and bootstrap");

        // Only the exact lab path shape is allowed: ...\Qualification\<run id>\SentinelAVLabProbe-<id>.txt
        string path = Path.GetFullPath(Environment.GetEnvironmentVariable("SENTINELAV_PROBE_FILE") ?? "");
        if (!Regex.IsMatch(path, @"^C:\\SentinelAV-Test\\Qualification\\[a-f0-9]{32}\\SentinelAVLabProbe-[a-f0-9]{32}\.txt$",
                           RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
            throw new ArgumentException("Invalid harmless fixture path");
        // Refuse if any folder above the file is a link (junction or symbolic link).
        for (DirectoryInfo? directory = new FileInfo(path).Directory; directory is not null; directory = directory.Parent)
            if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("Linked harmless fixture path");

        using (FileStream ready = new(Path.ChangeExtension(path, ".ready"), FileMode.CreateNew))
            ready.Write("ready"u8);
        if (!WaitFor(Path.ChangeExtension(path, ".start"), TimeSpan.FromSeconds(25))) return 1;
        // CreateNew: never overwrite an existing file. Flush(true) pushes the write to disk now.
        using (FileStream output = new(path, FileMode.CreateNew, FileAccess.Write, FileShare.Read))
        {
            output.Write("harmless collector probe"u8);
            output.Flush(true);
        }
        return WaitFor(Path.ChangeExtension(path, ".stop"), TimeSpan.FromSeconds(100)) ? 0 : 1;
    }

    /// <summary>
    /// Check every 50 ms for the <paramref name="marker"/> file. Returns true once it exists,
    /// or false if <paramref name="budget"/> runs out first.
    /// </summary>
    private static bool WaitFor(string marker, TimeSpan budget)
    {
        long began = System.Diagnostics.Stopwatch.GetTimestamp();
        while (System.Diagnostics.Stopwatch.GetElapsedTime(began) < budget)
        {
            if (File.Exists(marker)) return true;
            Thread.Sleep(50);
        }
        return false;
    }
}
