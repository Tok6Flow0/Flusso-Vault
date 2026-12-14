using Avalonia.Controls;
using System.Security.Cryptography;

namespace Vault;

internal sealed partial class VaultWindow
{
    private CancellationTokenSource? signer;

    internal void Receive(string url)
    {
        if (Check.Parse(url) is not { } check) return;
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
        if (signer != null || check.IsOpen && check.Venue == "" || pending is { Current: true }) return;
        pending = check;
        if (home && !busy) Home();
    }

    private void Link() => Run(async ct =>
    {
        var key = Signing.NewKey();
        try
        {
            var grant = await Flusso.ConnectAsync(key, ct);
            ct.ThrowIfCancellationRequested();
            store!.Save(Data with { DeviceKey = key, Grant = grant });
            linkIssue = false;
        }
        catch { CryptographicOperations.ZeroMemory(key); throw; }
        Home();
        Message("Enable browser links in Settings, then open Connections in Flusso.");
    }, "Finish signing in through your browser. Lock to cancel.", "Could not link this device. Check your browser and try again.");

    private void Unlink()
    {
        ShowPage(Card(Label("Unlink this device?", 17, true),
            Hint("Your local credentials stay here. Revoke Vault access in Flusso Settings and any signing link in Connections separately."),
            Row(Btn("Cancel", Home), Btn("Unlink", () => Run(_ =>
            {
                var key = Data.DeviceKey!;
                var entries = Data.Entries.ToDictionary(x => x.Key, x => x.Value with { Linked = false, Account = null });
                store!.Save(Data with { Grant = null, DeviceKey = null, Entries = entries });
                linkIssue = false;
                CryptographicOperations.ZeroMemory(key);
                pending = null;
                Home();
                return Task.CompletedTask;
            }, "", "Could not save your change.")))));
    }

    private void MarkDenied()
    {
        linkIssue = true;
        if (store?.Data.Grant is not { Rejected: false } grant) return;
        // Keep the local keys and account bindings until the owner explicitly unlinks.
        try { store.Save(Data with { Grant = grant with { Rejected = true, Profile = null } }); }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
    }

    private async Task RestoreLink(CancellationToken ct)
    {
        if (Data.Grant?.NeedsRefresh(DateTimeOffset.UtcNow) != true) return;
        try { await CurrentGrant(ct, force: true); }
        catch (Exception) when (ct.IsCancellationRequested) { }
        catch (Flusso.AccessDenied) { MarkDenied(); }
        catch { linkIssue = true; } // A connection outage must not block local use.
    }

    private async Task<Grant> CurrentGrant(CancellationToken ct, bool force = false)
    {
        ct.ThrowIfCancellationRequested();
        var grant = Data.Grant!;
        var now = DateTimeOffset.UtcNow;
        if (grant.ConnectionExpiresAt <= now || grant.Rejected && !force) throw new UnauthorizedAccessException();
        if (!force && !linkIssue && grant.ExpiresAt > now.AddMinutes(1)) return grant;
        linkIssue = true;
        var renewed = await renew(grant, ct);
        ct.ThrowIfCancellationRequested();
        store!.Save(Data with { Grant = renewed });
        linkIssue = false;
        if (!home) ShowIdentity();
        return renewed;
    }

    private Control RequestCard(Check check)
    {
        var c = Provider.Find(check.Venue + "~" + check.Scope)!;
        var card = Column(Label(c.Label, 16, true));
        var menu = Row(Btn("Dismiss", () => { pending = null; Home(); }));
        card.Children.Add(Hint("Continue only if you just started this request in Flusso."));
        if (!Data.Entries.TryGetValue(c.Id, out var entry)) menu.Children.Add(Btn("Add connection", () => Add(c)));
        else if (check.IsOpen) card.Children.Add(Hint("Already saved on this device."));
        else if (Data.Grant == null) menu.Children.Add(Btn("Link with Flusso", Link));
        else if (Data.Grant.Rejected || LinkStatus == LinkState.Expired)
            card.Children.Add(Hint("Reconnect your Flusso account in Settings first."));
        else if (entry.Account != null && entry.Account != check.Account)
            card.Children.Add(Hint("This connection is already paired with another account."));
        else
        {
            card.Children.Add(Hint("Reviewing the account uses one Flow Credit if available. Local checks are free."));
            menu.Children.Add(Btn("Review account", () => Run(async ct =>
            {
                if (!check.Current) throw new InvalidOperationException();
                var grant = await CurrentGrant(ct);
                var accounts = await Flusso.AccountsAsync(grant, ct);
                ct.ThrowIfCancellationRequested();
                if (!check.Current) throw new InvalidOperationException();
                Review(check, c, entry, accounts.Single(a => a.Id == check.Account));
            }, "Verifying your Flusso account…", "Could not verify the account. Restart the check from Connections."), true));
        }
        card.Children.Add(menu);
        return Card(card);
    }

    private void Review(Check check, Connection c, Entry entry, VaultAccount account)
    {
        void Send(bool trade) => Run(async ct =>
        {
            if (!check.Current || trade && !(c.Kraken && entry.Trading)) throw new InvalidOperationException();
            var grant = await CurrentGrant(ct);
            var assets = await Read(c, entry, ct, true);
            ct.ThrowIfCancellationRequested();
            var key = Data.DeviceKey!;
            Signing.Owner(grant, key, account.Id);
            var url = Signing.Receipt(key, check, account.Id, c.Venue.Id, c.Scope.Id, grant.ConnectionId,
                trade ? entry.Fields["apiKey"] : null);
            var updated = entry with { Account = account.Id, Linked = trade || entry.Linked };
            store!.Save(Data with { Entries = new(Data.Entries) { [c.Id] = updated } });
            Samples(c).Record(assets);
            pending = null;
            Home();
            Flusso.OpenUrl(url);
            Message("Finish the check in the original Connections tab.");
        }, "Checking the provider…", "Could not complete the check. Start again from Connections.");
        var review = Column(Label(c.Label, 18, true), Label(account.Name, 16, true), Hint(account.Id.ToString()),
            Hint("Check the balance and send a signed confirmation to Flusso. The balance stays here."),
            Btn("Check balance only", () => Send(false), true));
        if (c.Kraken && entry.Trading)
        {
            review.Children.Add(Hint("A trading link also sends a fingerprint of your public API identifier. Finish the switch in Flusso before starting signing."));
            review.Children.Add(Btn("Link for Kraken Spot trading", () => Send(true)));
        }
        ShowPage(Btn("Cancel", () => { pending = null; Home(); }), Card(review));
    }

    private void ConfirmSigning(Entry entry)
    {
        ShowPage(Card(Label("Kraken Spot signing", 18, true), Hint("Flusso account"), Label(entry.Account!.Value.ToString()),
            Hint("While signing is on, Flusso can check funds and order status. Each request sends the public API identifier and a single signature. Your private secret stays here."),
            Hint("You must approve each limit order or cancellation. Local refresh pauses while signing."),
            Row(Btn("Cancel", Home), Btn("Start signing", () => StartSigning(entry), true))));
    }

    private async Task<bool> Decision(VaultChallenge challenge, StackPanel request, CancellationToken ct)
    {
        var decision = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var order = challenge.Operation == "AddOrder";
        var details = Column(Label(order ? "Review limit order" : "Review cancellation", 18, true));
        foreach (var (name, value) in challenge.Parameters.OrderBy(x => x.Key))
            details.Children.Add(Label($"{name}   {value}"));
        details.Children.Add(Hint($"Review by {challenge.ReviewUntil.LocalDateTime:T}"));
        details.Children.Add(Row(Btn("Decline", () => decision.TrySetResult(false)),
            Btn(order ? "Approve order" : "Approve cancellation", () => decision.TrySetResult(true), true)));
        request.Children.Add(Card(details));
        var remaining = challenge.ReviewUntil - DateTimeOffset.UtcNow;
        try
        {
            return remaining > TimeSpan.Zero && await decision.Task.WaitAsync(remaining, ct)
                && DateTimeOffset.UtcNow < challenge.ReviewUntil;
        }
        catch (TimeoutException) { return false; }
        finally { request.Children.Clear(); }
    }

    private async void StartSigning(Entry entry)
    {
        if (signer != null || !entry.Linked || !entry.Trading || entry.Account is not Guid account) return;
        using var session = CancellationTokenSource.CreateLinkedTokenSource(life.Token);
        signer = session;
        var ct = session.Token;
        var status = Hint("Checking key permissions…");
        var request = Column();
        var failed = false;
        ShowPage(Card(Label("Kraken Spot", 18, true), Hint(account.ToString()), status, Btn("Stop signing", session.Cancel)), request);
        try
        {
            await Balances.VerifyKrakenAsync(entry.Fields, true, ct);
            ct.ThrowIfCancellationRequested();
            status.Text = "Checking the Flusso link…";
            var first = true;
            while (true)
            {
                var grant = await CurrentGrant(ct);
                ct.ThrowIfCancellationRequested();
                var key = Data.DeviceKey!;
                var challenge = await Signing.PollAsync(grant, key, account, ct);
                ct.ThrowIfCancellationRequested();
                if (first) { status.Text = "Signing is on. Waiting for Flusso…"; first = false; }
                if (challenge == null) { await Task.Delay(500, ct); continue; }
                var approve = !challenge.RequiresDecision || await Decision(challenge, request, ct);
                ct.ThrowIfCancellationRequested();
                await Signing.ReplyAsync(grant, key, account, challenge, entry.Fields, approve, ct);
                ct.ThrowIfCancellationRequested();
                if (challenge.RequiresDecision)
                    status.Text = approve ? "Signature sent. Check Kraken for the outcome." : "Request declined.";
            }
        }
        catch (Exception) when (ct.IsCancellationRequested) { }
        catch (Flusso.AccessDenied) { MarkDenied(); failed = true; }
        catch { failed = true; }
        finally
        {
            if (signer == session)
            {
                signer = null;
                Home();
                Message(failed ? "Signing interrupted. Verify the link and check Kraken before retrying." :
                    "Signing stopped. Open orders can still fill.", failed);
            }
        }
    }
}
