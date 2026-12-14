using System;
using System.Collections.Concurrent;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace Vault.Tests;

public sealed class ActivationTests : IDisposable
{
    private readonly DirectoryInfo folder = Directory.CreateTempSubdirectory("vault-");
    private const string Open = "stream.flusso.vault://open";
    private static readonly string Check = $"stream.flusso.vault://check?account={Guid.NewGuid():D}&venue=kraken&challenge={Guid.NewGuid():D}";

    public void Dispose() => folder.Delete(recursive: true);

    [Fact]
    public void OnlyStagingAndFocusHintsAreAccepted()
    {
        Assert.True(Activation.Valid(Open));
        Assert.True(Activation.Valid(Open + "?venue=kraken&scope=spot"));
        Assert.True(Activation.Valid(Check));
        Assert.True(Activation.Valid(Check + "&scope=futures"));
        foreach (var bad in new[] {
            "", "--help", Open + "/", Open + "\n", Open + "\0", Open + "?venue=foo", Open + "?scope=spot&venue=kraken",
            Open + "?venue=x&scope=" + new string('x', 200), Open + "?venue=x&scope=../etc", Open + "?code=x",
            Check + "&action=remove", Check + "&scope=%2F", Check + "&scope=x&scope=x", Check + "#fragment",
            Check.Replace("kraken", "kraken\" --flag"), Check.Replace("kraken", "x;sh"), Check.Replace("kraken", "x\nExec=bad"),
            Check.Replace("check?", "host@check?"), Check.Replace("check?", "check/?"), Check.Replace("check", "sign"),
            Check[..^36] + Guid.Empty, Check[..^36] + "invalid", Check + "&callback=https://example.invalid"
        }) Assert.False(Activation.Valid(bad));
    }

    [Fact]
    public async Task OneOwnerReceivesLinksAndOrdinaryLaunchesThenReleasesTheLock()
    {
        var received = new ConcurrentQueue<string>();
        using (var owner = new Activation(folder.FullName))
        {
            Assert.True(await owner.StartAsync([Check], received.Enqueue));
            foreach (var arguments in new[] { new[] { Open, "--extra" }, new[] { Open + "#other" }, Array.Empty<string>(), new[] { Check + "&scope=futures" } })
            {
                using var secondary = new Activation(folder.FullName);
                Assert.False(await secondary.StartAsync(arguments, _ => Assert.Fail("A second owner started.")));
            }
            Assert.Equal(new[] { Check, Open, Check + "&scope=futures" }, received.ToArray());
        }
        using var restarted = new Activation(folder.FullName);
        Assert.True(await restarted.StartAsync([], received.Enqueue));
        Assert.Equal(3, received.Count);
    }

    [Fact]
    public async Task InvalidAndTruncatedPipeFramesDoNotReachTheUi()
    {
        if (OperatingSystem.IsWindows()) return;
        var received = new ConcurrentQueue<string>();
        using var owner = new Activation(folder.FullName);
        Assert.True(await owner.StartAsync([], received.Enqueue));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        // ASCII decoding must not turn invalid bytes into a query separator.
        var disguised = Encoding.ASCII.GetBytes(" " + Open + "?venue=kraken&scope=spot");
        disguised[0] = (byte)(disguised.Length - 1);
        disguised[Open.Length + 1] = 255;
        foreach (var frame in new[] { new byte[] { 0 }, new byte[] { 255 }, new byte[] { 4, 1 }, disguised })
        {
            using var client = new NamedPipeClientStream(".", Path.Combine(folder.FullName, "browser.sock"),
                PipeDirection.InOut, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            await client.ConnectAsync(timeout.Token);
            await client.WriteAsync(frame, timeout.Token);
        }
        using var secondary = new Activation(folder.FullName);
        Assert.False(await secondary.StartAsync([Check], received.Enqueue));
        Assert.Equal(Check, Assert.Single(received));
    }

    [Fact]
    public async Task SharedFoldersAndLinkedLockFilesAreRejected()
    {
        if (OperatingSystem.IsWindows()) return;
        using var owner = new Activation(folder.FullName);
        var mode = File.GetUnixFileMode(folder.FullName);
        File.SetUnixFileMode(folder.FullName, mode | UnixFileMode.GroupRead);
        await Assert.ThrowsAsync<IOException>(() => owner.StartAsync([], _ => Assert.Fail()));
        File.SetUnixFileMode(folder.FullName, mode);
        var destination = Path.Combine(folder.FullName, "other");
        File.CreateSymbolicLink(Path.Combine(folder.FullName, "instance.lock"), destination);
        await Assert.ThrowsAsync<IOException>(() => owner.StartAsync([], _ => Assert.Fail()));
        Assert.False(File.Exists(destination));
    }

    [Fact]
    public void RegistrationUsesOnlyTheExactVaultExecutableAndOneQuotedArgument()
    {
        var path = Path.Combine(folder.FullName, "Vault by Flusso", "Vault");
        Assert.Equal($"\"{path}.exe\" \"%1\"", Activation.Command(path + ".exe", true));
        if (!OperatingSystem.IsWindows()) Assert.Equal($"\"{path}\" %u", Activation.Command(path, false));
        foreach (var untrusted in new[] { "Vault", path + ".sh", path + "\"\nExec=bad/Vault", path + "/%u/Vault", path + "/$HOME/Vault", path + "/a=b/Vault" })
            Assert.Throws<IOException>(() => Activation.Command(untrusted, false));
        Assert.Throws<IOException>(() => Activation.Command(path + "/%1/Vault.exe", true));
    }

    [Fact]
    public void LinuxRegistrationIsOptInIdempotentAndOnlyRemovesOwnFiles()
    {
        if (OperatingSystem.IsWindows()) return;
        var root = folder.FullName;
        var desktop = Path.Combine(root, "applications", "stream.flusso.vault.desktop");
        var list = Path.Combine(root, "mimeapps.list");
        var exe = Path.Combine(root, "Vault by Flusso", "Vault");
        const string before = "[Default Applications]\ntext/plain=editor.desktop;\n[Added Associations]\ntext/html=browser.desktop;\n";
        File.WriteAllText(list, before);
        Activation.LinuxLinks(exe, root, root, false);
        Assert.False(File.Exists(desktop));
        Activation.LinuxLinks(exe, root, root, true);
        var registered = File.ReadAllText(list);
        Assert.Contains("x-scheme-handler/stream.flusso.vault=stream.flusso.vault.desktop;", registered);
        Assert.Contains($"Exec=\"{exe}\" %u\n", File.ReadAllText(desktop));
        Activation.LinuxLinks(exe, root, root, true);
        Assert.Equal(registered, File.ReadAllText(list));
        Assert.Throws<IOException>(() => Activation.LinuxLinks("/other/Vault", root, root, false));
        Assert.True(File.Exists(desktop));
        Activation.LinuxLinks(exe, root, root, false);
        Assert.False(File.Exists(desktop));
        Assert.Equal(before, File.ReadAllText(list));
    }

    [Fact]
    public void LinuxRegistrationRejectsExistingOwnersAndSymlinkTargets()
    {
        if (OperatingSystem.IsWindows()) return;
        var root = folder.FullName;
        var list = Path.Combine(root, "mimeapps.list");
        var exe = Path.Combine(root, "Vault");
        const string foreign = "[Default Applications]\nx-scheme-handler/stream.flusso.vault=someone-else.desktop;\n";
        File.WriteAllText(list, foreign);
        Assert.Throws<IOException>(() => Activation.LinuxLinks(exe, root, root, true));
        Assert.Equal(foreign, File.ReadAllText(list));
        var applications = Directory.CreateDirectory(Path.Combine(root, "applications"));
        File.CreateSymbolicLink(Path.Combine(applications.FullName, "stream.flusso.vault.desktop"), list);
        Assert.Throws<IOException>(() => Activation.LinuxLinks(exe, root, root, false));
        Assert.Equal(foreign, File.ReadAllText(list));
    }
}
