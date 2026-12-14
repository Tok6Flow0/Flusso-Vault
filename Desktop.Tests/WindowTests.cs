using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Interactivity;
using Avalonia.LogicalTree;
using System.Security.Cryptography;

[assembly: AvaloniaTestApplication(typeof(Vault.Tests.WindowTests))]

namespace Vault.Tests;

public class WindowTests
{
    public static AppBuilder BuildAvaloniaApp() => AppBuilder.Configure<App>().UseSkia()
        .UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false });

    [AvaloniaFact]
    public void OnlyABoundEntryWithCurrentAccessShowsLinked()
    {
        var local = new Entry(new());
        var bound = local with { Account = Guid.NewGuid() };
        string Badge(Entry entry, VaultWindow.LinkState state) =>
            VaultWindow.EntryBadge(entry, state).GetLogicalDescendants().OfType<TextBlock>().Single().Text!;
        Assert.Equal("On device", Badge(local, VaultWindow.LinkState.Linked));
        Assert.Equal("Linked", Badge(bound, VaultWindow.LinkState.Linked));
        Assert.Equal("Linked", Badge(bound with { Trading = true, Linked = true }, VaultWindow.LinkState.Linked));
        Assert.Equal("Check link", Badge(bound, VaultWindow.LinkState.Check));
        Assert.Equal("Link expired", Badge(bound, VaultWindow.LinkState.Expired));
    }

    [AvaloniaTheory]
    [InlineData("linked")]
    [InlineData("denied")]
    [InlineData("expired")]
    [InlineData("offline")]
    public async Task UnlockUpgradesLegacyGrantsAndKeepsIdentityPrivate(string outcome)
    {
        var directory = Directory.CreateTempSubdirectory("vault-profile-");
        var path = Path.Combine(directory.FullName, "vault.bin");
        var phrase = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        var now = DateTimeOffset.UtcNow;
        var legacy = new Grant(Guid.NewGuid(), outcome == "expired" ? now.AddDays(-1) : null, now.AddMinutes(30),
            "client", "mock", "before");
        using (var vault = LocalStore.Open(path, phrase, true))
            vault.Save(new(new() { ["ledger~wallet"] = new(new() { ["apiKey"] = "0x" + new string('1', 40) }) },
                legacy, Signing.NewKey()));
        const string name = "Avery Lane", email = "avery@example.test";
        var calls = 0;
        var window = new VaultWindow(path, async (grant, ct) =>
        {
            calls++;
            await Task.Delay(20, ct);
            if (outcome == "denied") throw new Flusso.AccessDenied();
            if (outcome == "offline") throw new HttpRequestException();
            return grant with { RefreshToken = "after", Profile = new(name, email), ProfileRequested = true };
        }) { Width = 420, Height = 500 };
        IEnumerable<T> Controls<T>() where T : Control => window.GetLogicalDescendants().OfType<T>();
        bool Has(string text) => Controls<TextBlock>().Any(x => x.Text == text);
        void Click(string title) => Controls<Button>().Single(b => b.Content as string == title)
            .RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        async Task Unlock()
        {
            Controls<TextBox>().Single(x => x.Watermark == "Vault passphrase").Text = phrase;
            Click("Unlock");
            for (int i = 0; i < 200 && !Controls<Button>().Any(b => b.Content as string == "Add connection" && b.IsEffectivelyEnabled); i++)
                await Task.Delay(25);
            Assert.True(Has("On device"));
        }
        try
        {
            window.Show();
            await Unlock();
            Assert.Equal(outcome == "expired" ? 0 : 1, calls);
            if (outcome != "linked")
            {
                Assert.True(Has(outcome == "expired" ? "Link expired" : "Check link"));
                Assert.False(Has("Linked"));
            }
            else
            {
                Assert.True(Has(name) && Has(email));
                Click("Refresh");
                Click("Lock");
                Assert.False(Has(name) || Has(email));
                await Unlock();
                Assert.Equal(1, calls);
                Assert.True(Has(name) && Has(email));
                using (var check = LocalStore.Open(path, phrase, false))
                    Assert.Equal("after", check.Data.Grant!.RefreshToken);
            }
            Click("Settings");
            Click("Unlink this device…");
            Click("Unlink");
            Assert.False(Has(name) || Has(email));
            Assert.True(Has("On device"));
            Assert.Contains(Controls<Button>(), b => b.Content as string == "Link with Flusso");
        }
        finally
        {
            window.Close();
            directory.Delete(true);
        }
    }

    [AvaloniaFact]
    public async Task LateProfileCannotReopenALockedWindow()
    {
        var directory = Directory.CreateTempSubdirectory("vault-lock-");
        var path = Path.Combine(directory.FullName, "vault.bin");
        var phrase = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        var grant = new Grant(Guid.NewGuid(), null, DateTimeOffset.UtcNow.AddMinutes(10), "client", "mock", "before");
        using (var vault = LocalStore.Open(path, phrase, true))
            vault.Save(new(new(), grant, Signing.NewKey()));
        var started = new TaskCompletionSource<CancellationToken>(TaskCreationOptions.RunContinuationsAsynchronously);
        var reply = new TaskCompletionSource<Grant>();
        var window = new VaultWindow(path, (_, ct) => { started.SetResult(ct); return reply.Task; });
        void Click(string title) => window.GetLogicalDescendants().OfType<Button>().Single(b => b.Content as string == title)
            .RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        try
        {
            window.Show();
            window.GetLogicalDescendants().OfType<TextBox>().Single(x => x.Watermark == "Vault passphrase").Text = phrase;
            Click("Unlock");
            var token = await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Click("Lock");
            Assert.True(token.IsCancellationRequested);
            reply.SetResult(grant with { Profile = new("Avery", "avery@example.test"), RefreshToken = "after" });
            await Task.Yield();
            Assert.DoesNotContain(window.GetLogicalDescendants().OfType<TextBlock>(), x => x.Text is "Avery" or "avery@example.test");
            Assert.Contains(window.GetLogicalDescendants().OfType<Button>(), b => b.Content as string == "Unlock");
            using var check = LocalStore.Open(path, phrase, false);
            Assert.Equal(grant, check.Data.Grant);
        }
        finally
        {
            window.Close();
            directory.Delete(true);
        }
    }

    [AvaloniaFact]
    public async Task CreateBrowseSaveLockAndReopenWithoutNetwork()
    {
        var directory = Directory.CreateTempSubdirectory("vault-ui-");
        var path = Path.Combine(directory.FullName, "vault.bin");
        var window = new VaultWindow(path) { Width = 420, Height = 500 };
        IEnumerable<T> Controls<T>() where T : Control => window.GetLogicalDescendants().OfType<T>();
        Button? Find(string title) => Controls<Button>().SingleOrDefault(b => b.Content as string == title);
        void Click(string title)
        {
            var button = Find(title);
            Assert.NotNull(button);
            Assert.True(button.IsEffectivelyEnabled);
            button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        }
        async Task Ready()
        {
            for (int i = 0; i < 200 && Find("Add connection") == null; i++) await Task.Delay(25);
            Assert.NotNull(Find("Add connection"));
        }
        var phrase = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        try
        {
            window.Show();
            foreach (var input in Controls<TextBox>()) input.Text = phrase;
            Click("Create vault");
            await Ready();
            Click("Settings");
            Controls<ComboBox>().Single().SelectedIndex = 2;
            Controls<CheckBox>().Single().IsChecked = false;
            Click("Save settings");
            Click("Add connection");
            Controls<TextBox>().Single().Text = "Ledger";
            await Task.Delay(75);
            Click("Public address  ·  Storage");
            Controls<TextBox>().Single().Text = "0x" + new string('1', 40);
            Click("Save");
            Assert.NotNull(Find("View fields"));
            Click("Lock");
            using (var check = LocalStore.Open(path, phrase, false)) Assert.Single(check.Data.Entries);
            Assert.Null(Find("View fields"));
            Controls<TextBox>().Single(x => x.Watermark == "Vault passphrase").Text = phrase;
            Click("Unlock");
            await Ready();
            Assert.NotNull(Find("View fields"));
            Click("Settings");
            Assert.Equal(2, Controls<ComboBox>().Single().SelectedIndex);
            Assert.False(Controls<CheckBox>().Single().IsChecked);
            Click("Back");
            Click("Remove…");
            Click("Remove");
            Assert.Null(Find("View fields"));
        }
        finally
        {
            window.Close();
            directory.Delete(true);
        }
    }
}
