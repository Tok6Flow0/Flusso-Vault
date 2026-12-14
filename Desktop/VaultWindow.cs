using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using System.Runtime.InteropServices;

namespace Vault;

internal sealed partial class VaultWindow : Window
{
    private static readonly IBrush Ink = Brush.Parse("#211E19"), Muted = Brush.Parse("#64615B"),
        Teal = Brush.Parse("#0E6F66"), Line = Brush.Parse("#E5E1DA"), Paper = Brush.Parse("#FBFAF6"),
        Green = Brush.Parse("#21663C"), Mint = Brush.Parse("#E6F4E9");
    private readonly StackPanel page = Column(), actions = Row();
    private readonly ContentControl identity = new() { Margin = new Thickness(8,0), HorizontalContentAlignment = HorizontalAlignment.Right,
        VerticalContentAlignment = VerticalAlignment.Center };
    private readonly ScrollViewer scroll = new();
    private readonly TextBlock notice = Label("");
    private readonly DispatcherTimer clock = new() { Interval = TimeSpan.FromSeconds(1) };
    private LocalStore? store;
    private VaultData Data => store!.Data;
    private CancellationTokenSource life = new();
    private bool busy, home;
    private long started, nextRead, hideAt;
    private DateTimeOffset lastTick = DateTimeOffset.UtcNow;
    private Check? pending;
    private TextBox? revealed;
    private readonly Dictionary<string, Bitmap> icons = new();

    private readonly string file;
    private readonly Func<Grant, CancellationToken, Task<Grant>> renew;
    internal VaultWindow(string? path = null, Func<Grant, CancellationToken, Task<Grant>>? renew = null)
    {
        file = path ?? LocalStore.DefaultPath;
        this.renew = renew ?? Flusso.RenewAsync;
        Title = "Vault by Flusso";
        Width = 520;
        Height = 660;
        MinWidth = 420;
        MinHeight = 450;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        Background = Paper;
        Foreground = Ink;
        using var icon = Resource("Vault.Vault.png");
        Icon = new WindowIcon(icon);
        var header = new DockPanel { Margin = new Thickness(0,0,0,18) };
        DockPanel.SetDock(actions, Dock.Right);
        header.Children.Add(actions);
        var brand = Row(Mark("Vault.Vault.png", 38),
            Column(Label("Vault", 22, true), Label("by Flusso", 12, color: Muted), spacing: 0));
        DockPanel.SetDock(brand, Dock.Left);
        header.Children.Add(brand);
        header.Children.Add(identity);
        notice.IsVisible = false;
        notice.Margin = new Thickness(0,0,0,12);
        var top = Column(header, notice, spacing: 0);
        DockPanel.SetDock(top, Dock.Top);
        scroll.Content = page;
        scroll.HorizontalScrollBarVisibility = Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled;
        Content = new DockPanel { Margin = new Thickness(22), Children = { top, scroll } };
        clock.Tick += (_, _) => Tick();
        clock.Start();
        KeyDown += (_, e) => { if (e.Key == Key.L && e.KeyModifiers == KeyModifiers.Control) Lock(); };
        Deactivated += (_, _) => HideValue();
        PropertyChanged += (_, e) => { if (e.Property == WindowStateProperty && WindowState == WindowState.Minimized) Lock(); };
        if (OperatingSystem.IsWindows())
        {
            Win32Properties.AddWndProcHookCallback(this, SessionChange);
            Opened += (_, _) => { if (TryGetPlatformHandle() is { } h) WTSRegisterSessionNotification(h.Handle, 0); };
            Closing += (_, _) => { if (TryGetPlatformHandle() is { } h) WTSUnRegisterSessionNotification(h.Handle); };
        }
        Closed += (_, _) =>
        {
            clock.Stop();
            Lock();
            foreach (var image in icons.Values) image.Dispose();
        };
        Welcome();
    }

    [DllImport("Wtsapi32.dll")] private static extern bool WTSRegisterSessionNotification(nint window, int flags);
    [DllImport("Wtsapi32.dll")] private static extern bool WTSUnRegisterSessionNotification(nint window);
    private nint SessionChange(nint window, uint msg, nint wParam, nint lParam, ref bool handled)
    {
        // Windows session lock, console or remote disconnect, and power suspend.
        if ((msg == 0x02B1 && wParam is 2 or 4 or 7) || (msg == 0x218 && wParam == 4)) Lock();
        return 0;
    }

    private static Stream Resource(string id) => typeof(App).Assembly.GetManifestResourceStream(id)!;
    private Image Mark(string id, int size = 26)
    {
        if (!icons.TryGetValue(id, out var bitmap))
        {
            using var resource = Resource(id);
            icons[id] = bitmap = Bitmap.DecodeToWidth(resource, size * 2);
        }
        return new Image { Source = bitmap, Width = size, Height = size };
    }

    private static TextBlock Label(string text, int size = 14, bool bold = false, IBrush? color = null) => new()
    {
        Text = text, FontSize = size, FontWeight = bold ? FontWeight.SemiBold : FontWeight.Normal,
        Foreground = color ?? Ink, TextWrapping = TextWrapping.Wrap, VerticalAlignment = VerticalAlignment.Center
    };
    private static TextBlock Hint(string text) => Label(text, 13, color: Muted);
    private static StackPanel Column(params Control[] children)
    {
        var column = new StackPanel { Spacing = 10 };
        column.Children.AddRange(children);
        return column;
    }
    private static StackPanel Column(Control a, Control b, double spacing)
    {
        var column = Column(a, b);
        column.Spacing = spacing;
        return column;
    }
    private static StackPanel Row(params Control[] children)
    {
        var row = Column(children);
        row.Orientation = Orientation.Horizontal;
        row.Spacing = 8;
        row.VerticalAlignment = VerticalAlignment.Center;
        return row;
    }
    private static Border Card(params Control[] children) => new()
    {
        Background = Brushes.White, BorderBrush = Line, BorderThickness = new Thickness(1),
        CornerRadius = new CornerRadius(12), Padding = new Thickness(15), Child = Column(children)
    };
    private static Button Btn(string title, Action action, bool primary = false)
    {
        var button = new Button
        {
            Content = title, Background = primary ? Teal : Brushes.White, Foreground = primary ? Brushes.White : Ink,
            CornerRadius = new CornerRadius(7), BorderBrush = primary ? Teal : Line, BorderThickness = new Thickness(1),
            FontSize = 13, Padding = new Thickness(12,7), MinHeight = 34
        };
        button.Click += (_, _) => action();
        return button;
    }
    private static TextBox Secret(string label, int max = 256) => new()
    {
        Watermark = label, PasswordChar = '●', MaxLength = max,
        IsUndoEnabled = false, CornerRadius = new CornerRadius(6)
    };

    private void Message(string text, bool error = false)
    {
        notice.Foreground = error ? Brush.Parse("#9C342C") : Teal;
        notice.Text = text;
        notice.IsVisible = text.Length > 0;
    }

    internal enum LinkState { None, Linked, Check, Expired }
    private LinkState shownState;
    private bool linkIssue;
    private LinkState LinkStatus => store?.Data.Grant is not { } grant ? LinkState.None
        : grant.ConnectionExpiresAt <= DateTimeOffset.UtcNow ? LinkState.Expired
        : linkIssue || grant.Rejected || grant.ExpiresAt <= DateTimeOffset.UtcNow ? LinkState.Check : LinkState.Linked;

    private static string LinkLabel(LinkState state) => state switch
    {
        LinkState.Linked => "Linked", LinkState.Expired => "Link expired",
        LinkState.Check => "Check link", _ => "On device"
    };

    private static TextBlock SingleLine(string text, bool bold, IBrush color) => new()
    {
        Text = text, FontSize = bold ? 13 : 12, Foreground = color,
        FontWeight = bold ? FontWeight.SemiBold : FontWeight.Normal,
        TextTrimming = TextTrimming.CharacterEllipsis, TextAlignment = TextAlignment.Right
    };

    private static Control CheckedLabel(string text, bool linked)
    {
        var line = new DockPanel { HorizontalAlignment = HorizontalAlignment.Right };
        if (linked) line.Children.Add(new Avalonia.Controls.Shapes.Path
        {
            Data = Geometry.Parse("M1 6 L5 10 L12 2"), Stroke = Green, StrokeThickness = 2,
            Width = 13, Height = 12, Margin = new Thickness(0,0,5,0), VerticalAlignment = VerticalAlignment.Center
        });
        line.Children.Add(SingleLine(text, true, linked ? Green : Muted));
        return line;
    }

    private void ShowIdentity()
    {
        shownState = LinkStatus;
        if (store?.Data.Grant is not { } grant) { identity.Content = null; return; }
        var profile = grant.Profile;
        var current = shownState == LinkState.Linked;
        var title = current && profile?.FullName.Length > 0 ? profile.FullName : LinkLabel(shownState);
        identity.Content = Column(CheckedLabel(title, current), SingleLine(profile?.Email ?? "Flusso", false, Muted), spacing: 1);
    }

    private Control AccountSettings()
    {
        var title = Label("Flusso account", 15, true);
        if (Data.Grant is not { } grant) return Card(title, Btn("Link with Flusso", Link));
        var details = Column(title);
        if (grant.Profile is { } profile)
        {
            if (profile.FullName.Length > 0) details.Children.Add(Label(profile.FullName));
            details.Children.Add(Hint(profile.Email));
        }
        else details.Children.Add(Hint("Account details unavailable."));
        if (grant.Rejected) details.Children.Add(Hint("Flusso declined access. Check the link or unlink this device and sign in again."));
        var buttons = Row(Btn("Unlink this device…", Unlink));
        if (LinkStatus == LinkState.Expired) details.Children.Add(Hint("Unlink this device and sign in again to renew access."));
        else buttons.Children.Insert(0, Btn("Check link", () => Run(async ct =>
        {
            await CurrentGrant(ct, force: true);
            Settings();
            Message("Flusso confirmed your account.");
        }, "Checking your account…", "Could not check the link. Your local entries are still available.")));
        details.Children.Add(buttons);
        return Card(details);
    }

    private void ShowPage(params Control[] controls)
    {
        HideValue();
        Message("");
        ShowIdentity();
        home = false;
        page.Children.Clear();
        page.Children.AddRange(controls);
        scroll.Offset = default;
        actions.Children.Clear();
        if (store != null)
        {
            if (signer == null) actions.Children.Add(Btn("Settings", Settings));
            actions.Children.Add(Btn("Lock", Lock));
        }
        SetBusy(busy);
    }
    private void SetBusy(bool value)
    {
        busy = value;
        page.IsEnabled = !value;
        if (actions.Children.Count > 1) actions.Children[0].IsEnabled = !value;
    }
    private async void Run(Func<CancellationToken,Task> operation, string progress, string failure)
    {
        if (busy) return;
        var ct = life.Token;
        SetBusy(true);
        Message(progress);
        try { await operation(ct); }
        catch (Exception) when (ct.IsCancellationRequested) { }
        catch (Flusso.AccessDenied) when (store?.Data.Grant != null)
        {
            MarkDenied();
            Home();
            Message("Flusso access could not be verified. Check the link in Settings.", true);
        }
        catch { Message(failure, true); }
        finally { if (!ct.IsCancellationRequested) SetBusy(false); }
    }

    private void Welcome()
    {
        var create = !File.Exists(file);
        var password = Secret("Vault passphrase");
        var confirm = Secret("Repeat passphrase");
        confirm.IsVisible = create;
        var submit = Btn(create ? "Create vault" : "Unlock", () =>
        {
            var phrase = password.Text ?? "";
            var matches = !create || phrase == confirm.Text;
            password.Clear();
            confirm.Clear();
            if (phrase.Length < 12 || string.IsNullOrWhiteSpace(phrase) || !matches)
            {
                Message(create ? "Use at least 12 characters and make sure both entries match." : "Check your passphrase.", true);
                return;
            }
            Run(async ct =>
            {
                var opened = await Task.Run(() => LocalStore.Open(file, phrase, create), ct);
                if (ct.IsCancellationRequested) { opened.Dispose(); return; }
                store = opened;
                started = Environment.TickCount64;
                lastTick = DateTimeOffset.UtcNow;
                var accountCheck = RestoreLink(ct);
                Home();
                await Task.WhenAll(accountCheck, Refresh(ct));
                ct.ThrowIfCancellationRequested();
                if (shownState != LinkStatus) Home();
            }, "Opening your vault…", create ? "Could not create Vault. Check the app data folder." : "Check your passphrase and vault file.");
        }, true);
        submit.IsDefault = true;
        ShowPage(Card(Label(create ? "Create your vault" : "Welcome back", 22, true),
            Hint(create ? "Choose a unique passphrase of at least 12 characters. It protects the credentials on this device. Flusso cannot reset it."
                : "Unlock to see your connections and balances on this device."), password, confirm, submit),
            Hint("Only enter credentials here. Never share them with an AI or in chat."));
        Dispatcher.UIThread.Post(() => password.Focus());
    }

    private void Lock()
    {
        life.Cancel();
        life.Dispose();
        life = new();
        signer?.Cancel();
        signer = null;
        store?.Dispose();
        store = null;
        linkIssue = false;
        pending = null;
        readings.Clear();
        SetBusy(false);
        Welcome();
    }
    private void Tick()
    {
        var now = DateTimeOffset.UtcNow;
        var gap = (now - lastTick).TotalSeconds;
        lastTick = now;
        if (store == null) return;
        var tick = Environment.TickCount64;
        if (gap is < -1 or > 7 || Data.LockMinutes > 0 && tick - started >= Data.LockMinutes * 60_000L)
        {
            Lock();
            return;
        }
        if (revealed != null && tick >= hideAt) HideValue();
        if (shownState != LinkStatus)
        {
            if (home && !busy) Home();
            else if (!home) ShowIdentity();
        }
        if (!busy && home && Data.AutoRefresh && tick >= nextRead)
            Run(Refresh, "Refreshing…", "Could not refresh balances.");
    }

    private void Settings()
    {
        var minutes = new[] { 5, 10, 20, 0 };
        var timer = new ComboBox { ItemsSource = new[] { "5 minutes", "10 minutes", "20 minutes", "Never" },
            SelectedIndex = Array.IndexOf(minutes, Data.LockMinutes), MinWidth = 150 };
        var refresh = new CheckBox { Content = "Refresh every 60 seconds", IsChecked = Data.AutoRefresh };
        void Register(bool enable)
        {
            try
            {
                if (enable) Activation.EnableBrowserLinks();
                else Activation.RemoveBrowserLinks();
                Message(enable ? "Browser links enabled." : "Browser links removed.");
            }
            catch { Message("Could not update browser links. Check for another installation and use a permanent folder.", true); }
        }
        ShowPage(Row(Btn("Back", Home), Label("Settings", 20, true)),
            Card(Label("Lock after", 15, true), timer, Hint("Never keeps Vault unlocked until you lock, minimize or close it. Lock before leaving your device."),
                refresh, Btn("Save settings", () => Run(_ =>
                {
                    store!.Save(Data with { LockMinutes = minutes[timer.SelectedIndex], AutoRefresh = refresh.IsChecked == true });
                    started = Environment.TickCount64;
                    Home();
                    return Task.CompletedTask;
                }, "", "Could not save your settings."), true)),
            Card(Label("Browser links", 15, true), Hint("Let Flusso open this installation for a connection check. Choose its permanent location first."),
                Row(Btn("Enable links", () => Register(true)), Btn("Remove links", () => Register(false)))),
            AccountSettings());
    }
}
