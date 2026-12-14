using System.Security.Cryptography;
using System.Text;

namespace Vault.Tests;

public sealed class LocalStoreTests : IDisposable
{
    private readonly DirectoryInfo root = Directory.CreateTempSubdirectory("vault-store-test-");
    private readonly string passphrase = RandomText();
    private string FileName => Path.Combine(root.FullName, "private", "vault.bin");

    public void Dispose() => root.Delete(recursive: true);

    private static string RandomText() => Convert.ToHexString(RandomNumberGenerator.GetBytes(24));

    private static VaultData Fixture()
    {
        var grant = new Grant(Guid.NewGuid(), DateTimeOffset.UtcNow.AddDays(1), DateTimeOffset.UtcNow.AddMinutes(15),
            RandomText(), RandomText(), RandomText(), new("Avery Lane", "avery@example.test"), ProfileRequested: true);
        var entry = new Entry(new()
        {
            ["apiKey"] = RandomText(), ["apiSecret"] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(64))
        }, Trading: true, Account: Guid.NewGuid(), Linked: true);
        return new(new() { ["kraken~spot"] = entry }, grant, Signing.NewKey(), LockMinutes: 20, AutoRefresh: false);
    }

    [Fact]
    public void FreshUnlinkedVaultReopensWithoutCreatingADeviceKey()
    {
        using (LocalStore.Open(FileName, passphrase, create: true)) { }
        using var reopened = LocalStore.Open(FileName, passphrase, create: false);
        Assert.Null(reopened.Data.Grant);
        Assert.Null(reopened.Data.DeviceKey);
        Assert.Equal(5, reopened.Data.LockMinutes);
        Assert.True(reopened.Data.AutoRefresh);
        Assert.Empty(reopened.Data.Entries);
    }

    [Fact]
    public void RoundTripEncryptsCredentialsGrantAndSettingsAndErasesTheDeviceKeyOnLock()
    {
        var expected = Fixture();
        var entry = expected.Entries["kraken~spot"];
        var device = expected.DeviceKey!.ToArray();
        var store = LocalStore.Open(FileName, passphrase, create: true);
        using (store)
        {
            Assert.Empty(store.Data.Entries);
            Assert.True(store.Authenticate(passphrase));
            Assert.False(store.Authenticate(RandomText()));
            store.Save(expected);
            var first = File.ReadAllBytes(FileName);
            store.Save(expected);
            var second = File.ReadAllBytes(FileName);
            Assert.True(first.AsSpan(8, 16).SequenceEqual(second.AsSpan(8, 16)));
            Assert.False(first.AsSpan(24, 12).SequenceEqual(second.AsSpan(24, 12)));
            Assert.False(first.AsSpan(52).SequenceEqual(second.AsSpan(52)));
            foreach (var raw in new[] { first, second })
            {
                Assert.Equal(-1, raw.AsSpan().IndexOf(device));
                foreach (var text in entry.Fields.Values.Concat(new[] { passphrase, expected.Grant!.ClientId,
                    expected.Grant.AccessToken, expected.Grant.RefreshToken, Convert.ToBase64String(device),
                    expected.Grant.ConnectionId.ToString(), expected.Grant.Profile!.FullName, expected.Grant.Profile.Email,
                    entry.Account.ToString()!, "kraken~spot", "LockMinutes" }))
                    Assert.Equal(-1, raw.AsSpan().IndexOf(Encoding.UTF8.GetBytes(text)));
            }
            if (!OperatingSystem.IsWindows())
            {
                const UnixFileMode owner = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                Assert.Equal((UnixFileMode)0, File.GetUnixFileMode(FileName) & ~owner);
                Assert.Equal((UnixFileMode)0, File.GetUnixFileMode(Path.GetDirectoryName(FileName)!) & ~(owner | UnixFileMode.UserExecute));
            }
        }
        Assert.Empty(store.Data.Entries);
        Assert.Null(store.Data.Grant);
        Assert.Null(store.Data.DeviceKey);
        Assert.True(expected.DeviceKey!.All(b => b == 0));
        Assert.False(store.Authenticate(passphrase));
        Assert.Throws<ObjectDisposedException>(() => store.Save(new VaultData(new())));
        using var reopened = LocalStore.Open(FileName, passphrase, create: false);
        Assert.Equal(expected.Grant, reopened.Data.Grant);
        Assert.True(device.SequenceEqual(reopened.Data.DeviceKey!));
        Assert.Equal(20, reopened.Data.LockMinutes);
        Assert.False(reopened.Data.AutoRefresh);
        var loaded = reopened.Data.Entries["kraken~spot"];
        Assert.True(loaded.Trading && loaded.Linked);
        Assert.Equal(entry.Account, loaded.Account);
        Assert.True(entry.Fields.All(x => loaded.Fields.GetValueOrDefault(x.Key) == x.Value));
    }

    [Fact]
    public void InvalidWritesAndDuplicateCreationLeaveTheOriginalFileUntouched()
    {
        using var store = LocalStore.Open(FileName, passphrase, create: true);
        store.Save(Fixture());
        var original = File.ReadAllBytes(FileName);
        Assert.ThrowsAny<IOException>(() => LocalStore.Open(FileName, RandomText(), create: true));
        Assert.ThrowsAny<CryptographicException>(() => LocalStore.Open(FileName, RandomText(), create: false));
        Assert.Throws<InvalidDataException>(() => store.Save(store.Data with { LockMinutes = -1 }));
        Assert.Equal(20, store.Data.LockMinutes);
        Assert.Equal(original, File.ReadAllBytes(FileName));
        Assert.Single(Directory.EnumerateFiles(Path.GetDirectoryName(FileName)!));
        using var reopened = LocalStore.Open(FileName, passphrase, create: false);
        Assert.Equal(store.Data.Grant, reopened.Data.Grant);
    }

    [Fact]
    public void AlteredSaltNonceTagOrCiphertextAndTruncatedOrOversizedFilesFailClosed()
    {
        using (var created = LocalStore.Open(FileName, passphrase, create: true)) created.Save(Fixture());
        var original = File.ReadAllBytes(FileName);
        LocalStore Open() => LocalStore.Open(FileName, passphrase, create: false);
        foreach (var index in new[] { 8, 24, 36, 52, original.Length - 1 })
        {
            var altered = original.ToArray();
            altered[index] ^= 1;
            File.WriteAllBytes(FileName, altered);
            Assert.ThrowsAny<CryptographicException>(Open);
        }
        File.WriteAllBytes(FileName, original[..^1]);
        Assert.ThrowsAny<CryptographicException>(Open);
        original[0] ^= 1;
        foreach (var invalid in new[] { original, original[..52], Array.Empty<byte>() })
        {
            File.WriteAllBytes(FileName, invalid);
            Assert.Throws<InvalidDataException>(Open);
        }
        using (var oversized = File.OpenWrite(FileName)) oversized.SetLength(4 * 1024 * 1024 + 1);
        Assert.Throws<InvalidDataException>(Open);
    }

    [Fact]
    public void CreationRejectsInvalidPassphrasesAndSymbolicDestinations()
    {
        foreach (var invalid in new[] { "", "short", new string(' ', 20), new string('a', 257) })
            Assert.Throws<ArgumentException>(() => LocalStore.Open(FileName, invalid, create: true));
        Assert.False(File.Exists(FileName));
        if (OperatingSystem.IsWindows()) return;
        var target = Path.Combine(root.FullName, "untouched");
        File.WriteAllText(target, "fixture");
        File.CreateSymbolicLink(FileName, target);
        Assert.Throws<IOException>(() => LocalStore.Open(FileName, passphrase, create: true));
        Assert.Throws<IOException>(() => LocalStore.Open(FileName, passphrase, create: false));
        Assert.Equal("fixture", File.ReadAllText(target));
    }

    [Fact]
    public void InvalidTradeModesAccountBindingsAndSecretFieldsAreRejected()
    {
        var valid = Fixture();
        var spot = valid.Entries["kraken~spot"];
        valid.Validate();
        VaultData With(string id, Entry entry) => valid with { Entries = new() { [id] = entry } };
        var wallet = new Entry(new() { ["apiKey"] = "0x" + new string('a', 40) });
        With("ledger~wallet", wallet).Validate();
        foreach (var invalid in new[]
        {
            valid with { Grant = null }, valid with { DeviceKey = null }, valid with { DeviceKey = new byte[10] },
            valid with { Grant = valid.Grant! with { ConnectionId = Guid.Empty } },
            valid with { Grant = null, DeviceKey = null }, valid with { LockMinutes = 99 },
            With("kraken~spot", spot with { Account = Guid.Empty }), With("kraken~spot", spot with { Account = null }),
            With("kraken~spot", spot with { Trading = false }), With("kraken~futures", spot), With("binance~spot", spot),
            With("unknown~spot", spot), With("kraken~spot_vault", spot),
            With("ledger~wallet", wallet with { Account = Guid.NewGuid() }),
            With("ledger~wallet", wallet with { Fields = new(wallet.Fields) { ["privateKey"] = RandomText() } }),
            With("kraken~spot", spot with { Fields = new(spot.Fields) { ["withdrawKey"] = RandomText() } }),
            With("kraken~spot", spot with { Fields = new() { ["apiKey"] = RandomText() } }),
            With("kraken~spot", spot with { Fields = new(spot.Fields) { ["apiSecret"] = "line\nbreak" } })
        }) Assert.Throws<InvalidDataException>(invalid.Validate);
    }
}
