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
