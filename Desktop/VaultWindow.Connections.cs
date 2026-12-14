using Avalonia;
using Avalonia.Controls;
using Avalonia.Layout;
using Avalonia.Media;

namespace Vault;

internal sealed partial class VaultWindow
{
    private sealed record Snapshot(DateTime Time, IReadOnlyList<Balance> Assets);
    private sealed class History
    {
        public readonly List<Snapshot> Samples = [];
        public bool Failed;
        public void Record(IReadOnlyList<Balance> assets)
        {
            Failed = false;
            Samples.Add(new(DateTime.Now, assets));
            if (Samples.Count > 30) Samples.RemoveAt(0);
        }
    }
    private readonly Dictionary<string, History> readings = new();

    private void Home()
    {
        ShowPage(Row(Btn("Add connection", DirectoryPage, true),
            Btn("Refresh", () => Run(Refresh, "Refreshing…", "Check your network and permissions."))));
        home = true;
        if (pending is { } check && (check.Current || check.IsOpen)) page.Children.Add(RequestCard(check));
        else pending = null;
        if (Data.Entries.Count == 0)
            page.Children.Add(Card(Label("Your connections", 18, true),
                Hint("Add a connection to keep its credentials on this device. Where supported, you can check your balance here.")));
        foreach (var id in Data.Entries.Keys.Order()) page.Children.Add(Details(Provider.Find(id)!));
        if (Data.Grant == null) page.Children.Add(Btn("Link with Flusso", Link));
        else if (LinkStatus != LinkState.Linked) page.Children.Add(Hint("Check your Flusso account in Settings. Local connections are still available."));
    }

    internal static Control EntryBadge(Entry entry, LinkState state)
    {
        // The device grant alone says nothing about which saved keys have been paired.
        if (entry.Account == null) state = LinkState.None;
        var linked = state == LinkState.Linked;
        return new Border
        {
            CornerRadius = new CornerRadius(12), Padding = new Thickness(9,4),
            Background = linked ? Mint : Paper, VerticalAlignment = VerticalAlignment.Center,
            Child = CheckedLabel(LinkLabel(state), linked)
        };
    }

    private Control Details(Connection c)
    {
        var entry = Data.Entries[c.Id];
        var badge = EntryBadge(entry, LinkStatus);
        DockPanel.SetDock(badge, Dock.Right);
        var mark = Mark("Logo." + c.Venue.Id);
        mark.Margin = new Thickness(0,0,8,0);
        var heading = new DockPanel { Children = { badge, mark, Label(c.Venue.Name, 16, true) } };
        var info = Column(heading, Hint(c.Scope.Label));
        if (!c.CanRead) info.Children.Add(Hint("No balance check available"));
        if (readings.TryGetValue(c.Id, out var history))
        {
            if (history.Failed) info.Children.Add(Label("Refresh failed. Check your network and permissions.", color: Brushes.Maroon));
            if (history.Samples.LastOrDefault() is { } latest)
            {
                info.Children.Add(Hint($"{c.Measure}  ·  Last read {latest.Time:g}"));
                if (latest.Assets.Count == 0) info.Children.Add(Hint("No holdings returned."));
                foreach (var balance in latest.Assets.OrderBy(b => b.Asset))
                {
                    var text = Label($"{balance.Asset}    {balance.Amount:0.############################}", 14, true);
                    var trend = new DockPanel();
                    var points = history.Samples.AsEnumerable().Reverse()
                        .Select(s => s.Assets.FirstOrDefault(a => a.Asset == balance.Asset))
                        .TakeWhile(a => a != null).Select(a => (double)a!.Amount).Reverse().ToArray();
                    if (points.Length >= 2)
                    {
                        var lo = points.Min();
                        var span = points.Max() - lo;
                        var chart = new Avalonia.Controls.Shapes.Polyline
                        {
                            Width = 74, Height = 22, Stroke = Teal, StrokeThickness = 1.5,
                            Points = points.Select((x,i) => new Point(2 + i * 70d / (points.Length - 1),
                                span == 0 ? 11 : 20 - 18 * (x - lo) / span)).ToList()
                        };
                        DockPanel.SetDock(chart, Dock.Right);
                        trend.Children.Add(chart);
                    }
                    trend.Children.Add(text);
                    info.Children.Add(trend);
                }
            }
        }
        var menu = Row(Btn("View fields", () => ViewEntry(c)), Btn("Remove…", () => Remove(c)));
        if (c.CanRead) menu.Children.Insert(0, Btn("Test", () => Run(ct => Retest(c,ct), "Testing…", "Could not verify the connection.")));
        info.Children.Add(menu);
        if (entry.Linked)
        {
            info.Children.Add(Hint("Signing is off. Finish the trading link in Flusso before starting."));
            if (LinkStatus != LinkState.Expired && Data.Grant?.Rejected == false)
                info.Children.Add(Btn("Start signing…", () => ConfirmSigning(entry), true));
        }
        return Card(info);
    }

    private static async Task<IReadOnlyList<Balance>> Read(Connection c, Entry entry, CancellationToken ct, bool test)
    {
        if (test && c.Kraken) await Balances.VerifyKrakenAsync(entry.Fields, entry.Trading, ct);
        return await Balances.ReadAsync(c.Venue.Id, c.Scope.Id, entry.Fields, ct);
    }

    private History Samples(Connection c)
    {
        if (!readings.TryGetValue(c.Id, out var value)) readings[c.Id] = value = new History();
        return value;
    }
    private async Task Retest(Connection c, CancellationToken ct)
    {
        var assets = await Read(c, Data.Entries[c.Id], ct, true);
        ct.ThrowIfCancellationRequested();
        Samples(c).Record(assets);
        Home();
        Message("Connection verified.");
    }
    private async Task Refresh(CancellationToken ct)
    {
        foreach (var id in Data.Entries.Keys)
        {
            var c = Provider.Find(id)!;
            if (!c.CanRead) continue;
            try
            {
                var assets = await Read(c, Data.Entries[id], ct, false);
                ct.ThrowIfCancellationRequested();
                Samples(c).Record(assets);
            }
            catch
            {
                ct.ThrowIfCancellationRequested();
                Samples(c).Failed = true;
            }
        }
        nextRead = Environment.TickCount64 + 60_000;
        var offset = scroll.Offset;
        Home();
        scroll.Offset = offset;
    }

    private void DirectoryPage()
    {
        var search = new TextBox { Watermark = "Search providers or account types" };
        var results = Column();
        void Filter()
        {
            results.Children.Clear();
            var query = search.Text?.Trim() ?? "";
            foreach (var p in Provider.All)
            {
                var match = p.Name.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                    p.Id.Contains(query, StringComparison.OrdinalIgnoreCase);
                var types = p.Scopes.Where(s => match || s.Label.Contains(query, StringComparison.OrdinalIgnoreCase)).ToArray();
                if (!match && types.Length == 0) continue;
                var group = Column(Row(Mark("Logo." + p.Id), Label(p.Name, 15, true)));
                foreach (var type in types)
                {
                    var c = new Connection(p, type);
                    var saved = Data.Entries.ContainsKey(c.Id);
                    var option = Btn(type.Label + "  ·  " + (saved ? "Saved" : c.CanRead ? "Balance" : "Storage"), () => Add(c));
                    option.IsEnabled = !saved;
                    group.Children.Add(option);
                }
                if (p.Scopes.Length == 0) group.Children.Add(Hint("No local credential required."));
                results.Children.Add(Card(group));
            }
            if (results.Children.Count == 0) results.Children.Add(Hint("No matches."));
        }
        search.TextChanged += (_, _) => Filter();
        ShowPage(Row(Btn("Back", Home), Label("Add connection", 20, true)), search, results);
        Filter();
        search.Focus();
    }

    private void Add(Connection c)
    {
        if (Data.Entries.ContainsKey(c.Id)) { Home(); return; }
        var form = Column(Label(c.Label, 18, true),
            Hint(c.Wallet ? "Public address only. Never enter a private key or recovery phrase."
                : c.CanRead ? "Test with a direct request to your provider." : "Storage only. Vault can check the format locally."));
        var tip = c.Venue.Id switch
        {
            "bitmart" => "BitMart tests the public key alone.",
            "upbit" => "This uses the Korean Upbit API.",
            "coinbase" => "Paste the complete ES256 PEM including the header and footer.",
            "luno" => "Luno receives your key ID and secret directly over HTTPS.",
            "bitget" => "Enter either an API secret or an RSA key.",
            _ => null
        };
        if (tip != null) form.Children.Add(Hint(tip));
        var inputs = new Dictionary<string, TextBox>();
        foreach (var f in c.Fields)
        {
            var label = f.Label + (f.Optional ? " (optional)" : "");
            var box = Secret(label, f.Id == "privateKey" ? 16385 : 4097);
            if (f.Id == "privateKey") { box.AcceptsReturn = true; box.MaxHeight = 92; }
            if (f.Id == "keyVersion") { box.PasswordChar = '\0'; box.Text = "2"; }
            form.Children.Add(Label(label, 13, true));
            form.Children.Add(box);
            inputs[f.Id] = box;
        }
        var ack = new CheckBox { Content = "Trading and withdrawals are disabled", IsVisible = c.CanRead && !c.Wallet };
        var trade = new CheckBox { Content = "Allow limit orders and cancellations", IsVisible = c.Kraken };
        var rules = Hint("Enable only Query funds.");
        rules.IsVisible = c.Kraken;
        trade.IsCheckedChanged += (_, _) =>
        {
            ack.IsChecked = false;
            ack.Content = trade.IsChecked == true ? "Withdrawals are disabled" : "Trading and withdrawals are disabled";
            rules.Text = trade.IsChecked == true
                ? "Enable only Query funds, Query open and closed orders, Create & modify orders and Cancel & close orders."
                : "Enable only Query funds.";
        };
        form.Children.AddRange([trade, rules, ack]);
        void Test(bool save) => Run(async ct =>
        {
            var fields = inputs.Where(x => !string.IsNullOrEmpty(x.Value.Text)).ToDictionary(x => x.Key, x => x.Value.Text!);
            if (!c.Accepts(fields) || c.CanRead && !c.Wallet && ack.IsChecked != true)
            {
                Message("Check the required fields, format and permissions.", true);
                return;
            }
            var entry = new Entry(fields, trade.IsChecked == true);
            var assets = c.CanRead ? await Read(c, entry, ct, true) : null;
            ct.ThrowIfCancellationRequested();
            if (save)
            {
                store!.Save(Data with { Entries = new(Data.Entries) { [c.Id] = entry } });
                if (assets != null) Samples(c).Record(assets);
                foreach (var input in inputs.Values) input.Clear();
                Home();
            }
            Message((save ? "Saved. " : "") + (c.CanRead ? "Connection verified." : "Local format checked."));
        }, "Checking…", "Check your credentials, permissions, network and local file access.");
        form.Children.Add(Row(Btn(c.CanRead ? "Test connection" : "Check format", () => Test(false)),
            Btn(c.CanRead ? "Test and save" : "Save", () => Test(true), true)));
        ShowPage(Btn("Back", Home), Card(form));
    }

    private void Remove(Connection c)
    {
        ShowPage(Card(Label("Remove " + c.Label + "?", 17, true),
            Hint("This removes the local entry. Revoke the key with your provider and any trading link in Flusso separately."),
            Row(Btn("Cancel", Home), Btn("Remove", () => Run(_ =>
            {
                var entries = new Dictionary<string,Entry>(Data.Entries);
                entries.Remove(c.Id);
                store!.Save(Data with { Entries = entries });
                readings.Remove(c.Id);
                Home();
                return Task.CompletedTask;
            }, "", "Could not remove this entry.")))));
    }

    private void HideValue()
    {
        if (revealed == null) return;
        revealed.Clear();
        revealed.IsVisible = false;
        revealed = null;
    }

    private void ViewEntry(Connection c)
    {
        var entry = Data.Entries[c.Id];
        var fields = c.Fields.Where(f => entry.Fields.ContainsKey(f.Id)).ToArray();
        var picker = new ComboBox { ItemsSource = fields.Select(f => f.Label).ToArray(), SelectedIndex = 0 };
        var password = Secret("Vault passphrase");
        var value = new TextBox { IsReadOnly = true, IsVisible = false, TextWrapping = TextWrapping.Wrap, IsUndoEnabled = false };
        picker.SelectionChanged += (_, _) => HideValue();
        ShowPage(Btn("Back", Home), Card(Label(c.Label, 18, true), Hint("Authenticate to reveal one field for 30 seconds."),
            picker, password, Btn("Reveal", () => Run(async ct =>
            {
                HideValue();
                var vault = store!;
                var phrase = password.Text ?? "";
                password.Clear();
                if (!await Task.Run(() => vault.Authenticate(phrase),ct) || !IsActive) throw new UnauthorizedAccessException();
                ct.ThrowIfCancellationRequested();
                revealed = value;
                value.Text = entry.Fields[fields[picker.SelectedIndex].Id];
                value.IsVisible = true;
                hideAt = Environment.TickCount64 + 30_000;
                Message("");
            }, "Checking…", "Return to Vault and check your passphrase."), true), value));
    }
}
