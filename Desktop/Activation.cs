using System;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace Vault;

/// Browser links are untrusted navigation hints. The UI still checks the catalog,
/// account and user approval. No OAuth response or credential travels on this pipe.
public sealed class Activation : IDisposable
{
    private const string Scheme = "stream.flusso.vault";
    private const string Open = Scheme + "://open";
    private const int Limit = 180;
    private const string Identifier = "[a-z0-9_]{1,40}";
    private const string Id = @"([a-fA-F0-9-]{36})";
    private static readonly Regex Link = new(
        @"\Astream\.flusso\.vault://(?:open(?:\?venue=" + Identifier + "&scope=" + Identifier +
        @")?|check\?account=" + Id + "&venue=" + Identifier + "&challenge=" + Id + "(?:&scope=" + Identifier + @")?)\z",
        RegexOptions.CultureInvariant);
    private const PipeOptions Options = PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly;
    private readonly string directory;
    private readonly CancellationTokenSource stop = new();
    private NamedPipeServerStream? server;
    private FileStream? lease;

    public Activation() : this(LocalStore.Home) { }

    internal Activation(string directory) => this.directory = directory;

    internal static bool Valid(string link)
    {
        if (link.Length > Limit) return false;
        var match = Link.Match(link);
        if (!match.Success) return false;
        if (!match.Groups[1].Success) return link.Length <= 120;
        return Guid.TryParseExact(match.Groups[1].Value, "D", out var account) && account != Guid.Empty
            && Guid.TryParseExact(match.Groups[2].Value, "D", out var challenge) && challenge != Guid.Empty;
    }

    // The open handle owns the lock across awaits, including ordinary launches
    // without a URL. A crash releases it so the next owner can replace a stale socket.
    public async Task<bool> StartAsync(string[] args, Action<string> receive)
    {
        if (args.Length > 1 || (args.Length == 1 && !Valid(args[0]))) return false;
        if (!Path.IsPathFullyQualified(directory)) throw new IOException("A private data directory is required.");
        string pipe;
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(directory);
            pipe = Scheme + "." + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(directory)))[..24];
        }
        else
        {
            const UnixFileMode owner = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
            Directory.CreateDirectory(directory, owner);
            if ((File.GetUnixFileMode(directory) & ~owner) != 0)
                throw new IOException("Vault requires a private data directory.");
            pipe = Path.Combine(directory, "browser.sock");
        }

        var path = Path.Combine(directory, "instance.lock");
        if (new DirectoryInfo(directory).LinkTarget != null || new FileInfo(path).LinkTarget != null)
            throw new IOException("Vault requires a private data directory.");
        try { lease = File.Open(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
        catch (IOException)
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            using var client = new NamedPipeClientStream(".", pipe, PipeDirection.InOut, Options, TokenImpersonationLevel.Identification);
            await client.ConnectAsync(timeout.Token).ConfigureAwait(false);
            var data = Encoding.ASCII.GetBytes(args.Length == 1 ? args[0] : Open);
            await client.WriteAsync(new byte[] { (byte)data.Length }, timeout.Token).ConfigureAwait(false);
            await client.WriteAsync(data, timeout.Token).ConfigureAwait(false);
            var ack = new byte[1];
            await client.ReadExactlyAsync(ack, timeout.Token).ConfigureAwait(false);
            if (ack[0] != 1) throw new IOException("Vault could not open that link.");
            return false;
        }

        server = new NamedPipeServerStream(pipe, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            OperatingSystem.IsWindows() ? Options | PipeOptions.FirstPipeInstance : Options);
        if (args.Length > 0) receive(args[0]);
        _ = ListenAsync(server, receive, stop.Token);
        return true;
    }

    private static async Task ListenAsync(NamedPipeServerStream pipe, Action<string> receive, CancellationToken stopping)
    {
        var buffer = new byte[Limit];
        while (!stopping.IsCancellationRequested)
        {
            try
            {
                await pipe.WaitForConnectionAsync(stopping).ConfigureAwait(false);
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(stopping);
                timeout.CancelAfter(TimeSpan.FromSeconds(2));
                await pipe.ReadExactlyAsync(buffer.AsMemory(0, 1), timeout.Token).ConfigureAwait(false);
                int count = buffer[0];
                if (count is 0 or > Limit) continue;
                await pipe.ReadExactlyAsync(buffer.AsMemory(0, count), timeout.Token).ConfigureAwait(false);
                if (Array.FindIndex(buffer, 0, count, b => b > 127) >= 0) continue;
                var link = Encoding.ASCII.GetString(buffer, 0, count);
                if (!Valid(link) || stopping.IsCancellationRequested) continue;
                receive(link);
                buffer[0] = 1;
                await pipe.WriteAsync(buffer.AsMemory(0, 1), timeout.Token).ConfigureAwait(false);
            }
            catch (Exception e) when (e is IOException or OperationCanceledException or UnauthorizedAccessException or ObjectDisposedException)
            {
                // A broken, stalled or foreign client cannot authorize an action.
            }
            finally
            {
                if (!stopping.IsCancellationRequested)
                {
                    try { pipe.Disconnect(); }
                    catch (Exception e) when (e is InvalidOperationException or IOException) { }
                }
            }
        }
    }

    public void Dispose()
    {
        if (stop.IsCancellationRequested) return;
        stop.Cancel();
        server?.Dispose();
        lease?.Dispose();
        stop.Dispose();
    }

    public static void EnableBrowserLinks() => Register(true);
    public static void RemoveBrowserLinks() => Register(false);

    private static void Register(bool enable)
    {
        var exe = Environment.ProcessPath ?? throw new IOException("Vault could not locate its executable.");
        if (OperatingSystem.IsWindows()) WindowsLinks(exe, enable);
        else if (OperatingSystem.IsLinux())
        {
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string Base(string name, string fallback) => Environment.GetEnvironmentVariable(name) is { } path
                && Path.IsPathFullyQualified(path) ? path : Path.Combine(home, fallback);
            LinuxLinks(exe, Base("XDG_DATA_HOME", ".local/share"), Base("XDG_CONFIG_HOME", ".config"), enable);
        }
        else throw new PlatformNotSupportedException();
    }

    internal static string Command(string exe, bool windows)
    {
        if (!Path.IsPathFullyQualified(exe) || Path.GetFileName(exe) != (windows ? "Vault.exe" : "Vault")
            || exe.Any(char.IsControl) || exe.IndexOfAny(['"', '%']) >= 0
            || (!windows && exe.IndexOfAny(['\\', '$', (char)96, '=']) >= 0))
            throw new IOException("Move the Vault executable to a folder with a simple name and try again.");
        return windows ? $"\"{exe}\" \"%1\"" : $"\"{exe}\" %u";
    }

    private static IOException Conflict() => new("Another app or installation manages these links. Remove its registration first.");

    [SupportedOSPlatform("windows")]
    private static void WindowsLinks(string exe, bool enable)
    {
        const string path = @"Software\Classes\" + Scheme;
        const string command = @"shell\open\command";
        const string title = "URL:Vault by Flusso";
        var expected = Command(exe, true);
        using var existing = Registry.CurrentUser.OpenSubKey(path);
        if (existing != null)
        {
            using var shell = existing.OpenSubKey("shell");
            using var open = shell?.OpenSubKey("open");
            using var handler = open?.OpenSubKey("command");
            if (existing.GetValue(null) as string != title || existing.GetValue("URL Protocol") as string != ""
                || existing.ValueCount != 2 || existing.SubKeyCount != 1
                || shell is not { ValueCount: 0, SubKeyCount: 1 } || open is not { ValueCount: 0, SubKeyCount: 1 }
                || handler is not { ValueCount: 1, SubKeyCount: 0 }
                || handler.GetValue(null, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string != expected)
                throw Conflict();
            if (!enable) Registry.CurrentUser.DeleteSubKeyTree(path);
        }
        else if (enable)
        {
            using var protocol = Registry.CurrentUser.CreateSubKey(path);
            protocol.SetValue(null, title);
            protocol.SetValue("URL Protocol", "");
            using var handler = protocol.CreateSubKey(command);
            handler.SetValue(null, expected);
        }
    }

    // Write only this scheme in the user's XDG files. Never run a shell or
    // overwrite a competing handler. A moved binary cannot remove the old copy.
    internal static void LinuxLinks(string exe, string data, string config, bool enable)
    {
        const string name = Scheme + ".desktop";
        const string mime = "x-scheme-handler/" + Scheme;
        var applications = Path.Combine(data, "applications");
        var desktop = Path.Combine(applications, name);
        var entry = "[Desktop Entry]\nType=Application\nName=Vault by Flusso\nNoDisplay=true\nTerminal=false\nExec="
            + Command(exe, false) + "\nMimeType=" + mime + ";\n";
        if (!Path.IsPathFullyQualified(data) || !Path.IsPathFullyQualified(config)
            || new FileInfo(desktop).LinkTarget != null) throw Conflict();
        var exists = File.Exists(desktop);
        if (exists && File.ReadAllText(desktop) != entry) throw Conflict();
        if (!enable && !exists) return;
        var list = Path.Combine(config, "mimeapps.list");
        if (new FileInfo(list).LinkTarget != null) throw Conflict();
        var previous = File.Exists(list) ? File.ReadAllText(list, new UTF8Encoding(false, true)) : "";
        var updated = Associations(previous, mime + "=" + name + ";", enable);
        Directory.CreateDirectory(applications);
        Directory.CreateDirectory(config);
        if (!exists)
        {
            using var file = new FileStream(desktop, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            file.Write(Encoding.UTF8.GetBytes(entry));
        }
        if (previous != updated)
        {
            var temporary = list + "." + Guid.NewGuid().ToString("N");
            try
            {
                var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
                if (!OperatingSystem.IsWindows()) options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                using (var file = new FileStream(temporary, options))
                    file.Write(Encoding.UTF8.GetBytes(updated));
                if (File.Exists(list) && File.ReadAllText(list) != previous) throw Conflict();
                File.Move(temporary, list, true);
            }
            finally { File.Delete(temporary); }
        }
        if (!enable) File.Delete(desktop);
    }

    private static string Associations(string text, string binding, bool enable)
    {
        var lines = text.Split('\n').ToList();
        var mime = binding[..binding.IndexOf('=')];
        foreach (var section in new[] { "[Default Applications]", "[Added Associations]" })
        {
            int start = lines.FindIndex(line => line.Trim() == section);
            if (start < 0)
            {
                if (!enable) continue;
                start = lines.Count;
                lines.Add(section);
                lines.Add("");
            }
            int index = start + 1;
            while (index < lines.Count && !lines[index].TrimStart().StartsWith('['))
            {
                var line = lines[index].Trim();
                if (line.Split('=', 2)[0].Trim() == mime)
                {
                    if (line == binding) { if (!enable) lines.RemoveAt(index); break; }
                    if (enable) throw Conflict();
                }
                index++;
            }
            if (enable && (index == lines.Count || lines[index].Trim() != binding))
                lines.Insert(start + 1, binding);
        }
        return string.Join('\n', lines);
    }
}
