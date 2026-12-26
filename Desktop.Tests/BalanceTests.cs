using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Ed25519 = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;
using Xunit;

namespace Vault.Tests;

// Synthetic data only. No test contacts a provider or reads local account data.
public sealed class BalanceTests
{
    private const long Time = 1712345678901;
    private const string Secret = "synthetic-secret";
    private static readonly byte[] Seed = Enumerable.Range(0, 64).Select(i => (byte)i).ToArray();

    private static Dictionary<string, string> Key(string venue)
    {
        var fields = new Dictionary<string, string> { ["apiKey"] = "fixture" };
        if (venue is not ("tradier" or "oanda"))
            fields["apiSecret"] = venue is "kraken" or "btcturk" ? Convert.ToBase64String(Seed) : Secret;
        if (venue is "kucoin" or "bitget" or "bitmart" or "okx") fields["passphrase"] = "synthetic-passphrase";
        if (venue == "kucoin") fields["keyVersion"] = "3";
        return fields;
    }

    private static string Header(HttpRequestMessage request, string name) => Assert.Single(request.Headers.GetValues(name));
    private static byte[] DecodeUrl(string part)
    {
        var raw = part.Replace('-', '+').Replace('_', '/');
        return Convert.FromBase64String(raw.PadRight((raw.Length + 3) / 4 * 4, '='));
    }

    // Exact signatures from the Mac suite, independently generated with Python hmac.
    [Theory]
    [InlineData("bitfinex", "margin", "api.bitfinex.com/v2/auth/r/wallets", "bfx-signature",
        "3323c34dd938cc91379a9e592c5c306c44c2c3a25dedbbc6a70f7b3fc3a087e7758b967f107a2a57815c1a4fd8fe6f91")]
    [InlineData("btcturk", "spot", "api.btcturk.com/api/v1/users/balances", "X-Signature",
        "H+TDUXSjgJNndhuA6r7oTyHAQO5lyqXjQH/YwFjhfSM=")]
    [InlineData("bitflyer", "all", "api.bitflyer.com/v1/me/getbalance", "ACCESS-SIGN",
        "2f39be1c9ce35f4e33c3a4cf6a923bf4e986540b796eab5045fc05146cb3e1c9")]
    [InlineData("bitvavo", "all", "api.bitvavo.com/v2/balance", "Bitvavo-Access-Signature",
        "0c1dbe5aabf049b9325f24a7ad5fdb1635e1e0e8cd637127c52b5387165c9839")]
    [InlineData("poloniex", "spot", "api.poloniex.com/accounts/balances", "signature",
        "Qh53EpGmUHpv8x+b7iX6AvWi/DN8pJMUgpzYITfZY6c=")]
    [InlineData("poloniex", "futures", "api.poloniex.com/v3/account/balance", "signature",
        "1ta8D8p1NeZkZcMHY5rfa3paRBVzc60cppDpYRq+7Ns=")]
    [InlineData("kraken", "futures", "futures.kraken.com/derivatives/api/v3/accounts", "Authent",
        "YBhCDOIA6RE16YWpeLkrbW7hyZ1JtE/7OIbYNbjXW4gwrqjPj452wHdRlpQdXbgab2/e0T+72uvsz8rtJPIO8g==")]
    [InlineData("kucoin", "all", "api.kucoin.com/api/v1/accounts", "KC-API-SIGN",
        "4FqlNcyPl5DSphiD5y5+uRQnPp4c9vuZDlFm8A0RBjg=")]
    [InlineData("bybit", "all", "api.bybit.com/v5/account/wallet-balance?accountType=UNIFIED", "X-BAPI-SIGN",
        "72cf2552e519694faa95afd7839b1a445e0a84beee3b87de80b6620f6b40ee86")]
    [InlineData("okx", "spot", "openapi.okx.com/api/v5/account/balance", "OK-ACCESS-SIGN",
        "iXLb36Qcj3v4Yq78CawUKnmoaPm8x18/EQVj4icQ298=")]
    [InlineData("gate", "spot", "api.gateio.ws/api/v4/spot/accounts", "SIGN",
        "a4442f1462f1edb9bdce7e1138e28acc95cd38429e29bf8dfeb4acf230579b6fa57f0ae583c9a2f61650c99bd16e625873885114a49805468d01ff9361b0d954")]
    [InlineData("mexc", "futures", "api.mexc.com/api/v1/private/account/assets", "Signature",
        "d5b9003727dd9c8a9afc7b54616716ec0edf8498b00bcbbb6b536a3a36d7286b")]
    [InlineData("bitget", "spot", "api.bitget.com/api/v2/spot/account/assets", "ACCESS-SIGN",
        "V7DjwDafpVCwIfvTHlEpgvPNxQWqV8kWZCbaBSTstT0=")]
    [InlineData("bitget", "futures", "api.bitget.com/api/v2/mix/account/accounts?productType=USDT-FUTURES", "ACCESS-SIGN",
        "FMTwe3xIh5vTiUFpSvDl3SZsimUXpsPAgdGrukSIe5w=")]
    [InlineData("gemini", "spot", "api.gemini.com/v1/balances", "X-GEMINI-SIGNATURE",
        "25c273c9b8057075fa60e595bcaacde1ad4dbc8069d973c32a42e5827218ea3914be25ebe29e32007f2bd6147289671d")]
    [InlineData("kraken", "spot", "api.kraken.com/0/private/Balance", "API-Sign",
        "n+HinHSvzFE3cxY2oPBhbGO38QGl5gI8quRgnHLcMmwOw3dbHlK9/s43lzE2MVooB2y4OsNBgokR3eMy9mbR/g==")]
    public void MacSignaturesMatch(string venue, string scope, string address, string header, string expected)
    {
        using var request = Balances.Request(venue, scope, Key(venue), Time);
        Assert.Equal("https://" + address, request.RequestUri!.AbsoluteUri);
        Assert.Equal(venue is "gemini" or "bitfinex" || (venue, scope) == ("kraken", "spot")
            ? HttpMethod.Post : HttpMethod.Get, request.Method);
        Assert.Equal(expected, Header(request, header));
        if (venue == "kucoin")
        {
            Assert.Equal("3", Header(request, "KC-API-KEY-VERSION"));
            Assert.Equal("aWH6nW60qqIau5Ixj+9pmQDNYO0W9wZzskMM/CYZl0o=", Header(request, "KC-API-PASSPHRASE"));
        }
    }

    [Fact]
    public void AllSupportedScopesBuildOnlyTheirIntendedRead()
    {
        using var rsa = RSA.Create(2048);
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var seed = RandomNumberGenerator.GetBytes(32);
        byte[] prefix = [0x30,0x2e,0x02,0x01,0x00,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x04,0x22,0x04,0x20];
        var pem = PemEncoding.WriteString("PRIVATE KEY", [.. prefix, .. seed]);
        var publicKey = new byte[32];
        Ed25519.GeneratePublicKey(seed, 0, publicKey, 0);
        var entries = Provider.Connections.Where(c => c.CanRead).ToArray();
        Assert.Equal(52, entries.Length);
        foreach (var entry in entries)
        {
            var venue = entry.Venue.Id;
            var scope = entry.Scope.Id;
            var fields = Key(venue);
            if (entry.Fields.Any(f => f.Id == "privateKey"))
            {
                fields.Remove("apiSecret");
                fields["privateKey"] = venue == "coinbase" ? ec.ExportPkcs8PrivateKeyPem()
                    : scope.EndsWith("_ed25519", StringComparison.Ordinal) ? pem : rsa.ExportPkcs8PrivateKeyPem();
            }
            Assert.True(entry.Accepts(fields), entry.Id);
            using var request = Balances.Request(venue, scope, fields, Time);
            var uri = request.RequestUri!;
            Assert.Equal("https", uri.Scheme);
            Assert.True(uri.IsDefaultPort);
            Assert.True(request.Headers.CacheControl?.NoStore);
            Assert.DoesNotContain("fixture", uri.AbsoluteUri);
            Assert.DoesNotContain(Secret, uri.AbsoluteUri);
            Assert.DoesNotContain("PRIVATE KEY", request.ToString());
            Assert.Equal(entry.Kraken || venue is "gemini" or "bitfinex" ? HttpMethod.Post : HttpMethod.Get, request.Method);

            if (venue == "binance")
            {
                var parts = uri.Query[1..].Split("&signature=");
                Assert.Equal(2, parts.Length);
                var query = Encoding.ASCII.GetBytes(parts[0]);
                var signature = Uri.UnescapeDataString(parts[1]);
                if (scope.EndsWith("_rsa", StringComparison.Ordinal))
                    Assert.True(rsa.VerifyData(query, Convert.FromBase64String(signature), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
                else if (scope.EndsWith("_ed25519", StringComparison.Ordinal))
                    Assert.True(Ed25519.Verify(Convert.FromBase64String(signature), 0, publicKey, 0, query, 0, query.Length));
                else
                    Assert.Equal(scope == "spot" ? "3fbf2fcf509277430a691fd2311322a9a598046b662031c02519c6ce3dce7b52"
                        : "151d1fb86d139f70d0221eeb20d7ee8c3e75f31d287c879f10a4fa15a749148b", signature);
            }
            if (venue == "kalshi")
                Assert.True(rsa.VerifyData("1712345678901GET/trade-api/v2/portfolio/balance"u8,
                    Convert.FromBase64String(Header(request, "KALSHI-ACCESS-SIGNATURE")), HashAlgorithmName.SHA256, RSASignaturePadding.Pss));
            if (venue is "coinbase" or "bithumb" or "upbit")
            {
                using var next = Balances.Request(venue, scope, fields, Time);
                Assert.NotEqual(Header(next, "Authorization"), Header(request, "Authorization"));
                var token = Header(request, "Authorization")[7..].Split('.');
                Assert.Equal(3, token.Length);
                var message = Encoding.ASCII.GetBytes(token[0] + "." + token[1]);
                var sig = DecodeUrl(token[2]);
                using var payload = JsonDocument.Parse(DecodeUrl(token[1]));
                var claims = payload.RootElement;
                if (venue == "coinbase")
                {
                    Assert.True(ec.VerifyData(message, sig, HashAlgorithmName.SHA256));
                    Assert.Equal("GET api.coinbase.com/api/v3/brokerage/accounts", claims.GetProperty("uri").GetString());
                    Assert.Equal(Time / 1000 + 60, claims.GetProperty("exp").GetInt64());
                }
                else
                {
                    Assert.Equal(venue == "upbit" ? HMACSHA512.HashData(Encoding.ASCII.GetBytes(Secret), message)
                        : HMACSHA256.HashData(Encoding.ASCII.GetBytes(Secret), message), sig);
                    Assert.Equal(venue == "bithumb", claims.TryGetProperty("timestamp", out _));
                }
            }
        }
    }

    [Theory]
    [InlineData("bitfinex", "spot", """[["exchange","BTC",1],["margin","USD",2],["margin","USTF0",3],["funding","EUR",4]]""", "BTC", "1")]
    [InlineData("bitfinex", "margin", """[["exchange","BTC",1],["margin","USD",2],["margin","USTF0",3],["funding","EUR",4]]""", "USD", "2")]
    [InlineData("bitfinex", "derivatives", """[["exchange","BTC",1],["margin","USD",2],["margin","USTF0",3],["funding","EUR",4]]""", "USTF0", "3")]
    [InlineData("bitflyer", "all", """[{"currency_code":"JPY","amount":125}]""", "JPY", "125")]
    [InlineData("bitmart", "spot", """{"code":1000,"data":{"wallet":[{"id":"BTC","available":"2","frozen":"3"}]}}""", "BTC", "5")]
    [InlineData("bitrue", "spot", """{"balances":[{"asset":"BTC","free":"0.5","locked":"1"}]}""", "BTC", "1.5")]
    [InlineData("bitso", "spot", """{"success":true,"payload":{"balances":[{"currency":"mxn","total":"55"}]}}""", "MXN", "55")]
    [InlineData("bitvavo", "all", """[{"symbol":"EUR","available":"2","inOrder":"5"}]""", "EUR", "7")]
    [InlineData("btcturk", "spot", """{"code":0,"success":true,"data":[{"asset":"TRY","balance":"3,15"}]}""", "TRY", "3.15")]
    [InlineData("luno", "spot", """{"balance":[{"account_id":"1","asset":"ZAR","balance":"1"},{"account_id":"2","asset":"ZAR","balance":"4"}]}""", "ZAR", "5")]
    [InlineData("poloniex", "spot", """[{"accountType":"SPOT","balances":[{"currency":"BTC","available":"-1.2","hold":"1"}]}]""", "BTC", "-0.2")]
    [InlineData("poloniex", "futures", """{"code":200,"data":{"details":[{"ccy":"USDT","eq":"6.4"}]}}""", "USDT", "6.4")]
    [InlineData("kraken", "futures", """{"result":"success","accounts":{"cash":{"type":"cashAccount","balances":{"xbt":"1.5"}},"flex":{"type":"multiCollateralMarginAccount","currencies":{"XBT":{"quantity":0.125}}}}}""", "XBT", "1.625")]
    [InlineData("kucoin", "all", """{"code":"200000","data":[{"id":"1","type":"main","currency":"USD","balance":"1"}]}""", "USD", "1")]
    [InlineData("binance", "spot_rsa", """{"accountType":"SPOT","balances":[{"asset":"BTC","free":"1","locked":"2"}]}""", "BTC", "3")]
    [InlineData("binance", "futures", """[{"asset":"USDT","balance":"12","availableBalance":"3"}]""", "USDT", "12")]
    [InlineData("binance", "coinm_futures", """[{"asset":"BTC","balance":"0.123"}]""", "BTC", "0.123")]
    [InlineData("binance", "margin", """{"userAssets":[{"asset":"USDT","netAsset":"-1.2"}]}""", "USDT", "-1.2")]
    [InlineData("binance", "options", """{"asset":[{"asset":"USDT","equity":"112"}]}""", "USDT", "112")]
    [InlineData("bybit", "spot", """{"retCode":0,"result":{"list":[{"accountType":"UNIFIED","coin":[{"coin":"BTC","equity":"1.1"}]}]}}""", "BTC", "1.1")]
    [InlineData("okx", "futures", """{"code":"0","data":[{"details":[{"ccy":"ETH","eq":"0.2"}]}]}""", "ETH", "0.2")]
    [InlineData("gate", "spot", """[{"currency":"USD","available":"3","locked":"4"}]""", "USD", "7")]
    [InlineData("gate", "margin", """[{"currency_pair":"ETH_USDT","base":{"currency":"ETH","available":"1","locked":"1","borrowed":"2","interest":"0"},"quote":{"currency":"USDT","available":"3","locked":"4","borrowed":"1","interest":"0.01"}}]""", "USDT", "5.99")]
    [InlineData("gate", "futures", """{"currency":"USDT","total":"55.5"}""", "USDT", "55.5")]
    [InlineData("mexc", "spot", """{"accountType":"SPOT","balances":[{"asset":"BTC","free":"1","locked":"2"}]}""", "BTC", "3")]
    [InlineData("mexc", "futures", """{"success":true,"code":0,"data":[{"currency":"USDT","equity":12.125}]}""", "USDT", "12.125")]
    [InlineData("bitget", "spot", """{"code":"00000","data":[{"coin":"BTC","available":"1","frozen":"0.2","locked":"0.1"}]}""", "BTC", "1.3")]
    [InlineData("bitget", "futures", """{"code":"00000","data":[{"marginCoin":"USDT","accountEquity":"23"}]}""", "USDT", "23")]
    [InlineData("gemini", "spot", """[{"type":"exchange","currency":"USD","amount":"0.11"}]""", "USD", "0.11")]
    [InlineData("kraken", "spot", """{"error":[],"result":{"USD":"0","ETH2.S":"0.000000000000000001"}}""", "ETH2.S", "0.000000000000000001")]
    [InlineData("binance", "spot", """{"accountType":"SPOT","balances":[{"asset":"ETH","free":"0.1","locked":"0.2"}]}""", "ETH", "0.3")]
    [InlineData("alpaca", "all", """{"status":"ACTIVE","currency":"USD","cash":"-1.1","equity":"112"}""", "USD", "-1.1")]
    [InlineData("kalshi", "api", """{"balance_dollars":"3.42"}""", "USD", "3.42")]
    [InlineData("tradier", "access_token", """{"balances":{"account_number":"TEST","total_cash":125.25}}""", "USD", "125.25")]
    [InlineData("oanda", "access_token", """{"account":{"id":"TEST","currency":"CAD","balance":"2.6"}}""", "CAD", "2.6")]
    [InlineData("upbit", "spot", """[{"currency":"BTC","balance":"1.25","locked":"2.3"}]""", "BTC", "3.55")]
    [InlineData("bithumb", "all", """[{"currency":"KRW","balance":"3","locked":"2"}]""", "KRW", "5")]
    [InlineData("coinbase", "api", """{"has_next":false,"accounts":[{"currency":"BTC","uuid":"9428edba-cab9-41b1-870a-c621666b2921","available_balance":{"value":"1","currency":"BTC"},"hold":{"value":"2","currency":"BTC"}}]}""", "BTC", "3")]
    public void LocalBalancesMatchMacFixtures(string venue, string scope, string json, string asset, string amount)
    {
        using var document = JsonDocument.Parse(json);
        var row = Assert.Single(Balances.Decode(venue, scope, document.RootElement, "TEST"));
        Assert.Equal(asset, row.Asset);
        Assert.Equal(decimal.Parse(amount, CultureInfo.InvariantCulture), row.Amount);
    }

    [Fact]
    public async Task StandaloneKrakenBalanceTraceUsesOnlyTheProviderAndSyntheticFields()
    {
        var fields = Key("kraken");
        using var request = Balances.Request("kraken", "spot", fields, Time);
        Assert.Equal(HttpMethod.Post, request.Method);
        Assert.Equal("https://api.kraken.com/0/private/Balance", request.RequestUri!.AbsoluteUri);
        Assert.Equal("fixture", Header(request, "API-Key"));
        Assert.NotEmpty(Header(request, "API-Sign"));
        Assert.Null(request.Headers.Authorization);
        var body = await request.Content!.ReadAsStringAsync();
        Assert.Equal("""{"nonce":1712345678901,"assetVersion":1}""", body);
        Assert.DoesNotContain(fields["apiSecret"], request.Headers + body);
        using var response = new HttpResponseMessage(HttpStatusCode.OK)
        {
            RequestMessage = request,
            Content = new StringContent("""{"error":[],"result":{"USD":"12.50"}}""", Encoding.UTF8, "application/json")
        };
        using var parsed = await Balances.ParseAsync(request, response, default);
        var row = Assert.Single(Balances.Decode("kraken", "spot", parsed.RootElement));
        Assert.Equal("USD", row.Asset);
        Assert.Equal(12.50m, row.Amount);
    }

    [Fact]
    public void KrakenPermissionsAreExactAndAccountBound()
    {
        using var request = Balances.Request("kraken", "spot", Key("kraken"), Time, permissions: true);
        Assert.Equal("https://api.kraken.com/0/private/GetApiKeyInfo", request.RequestUri!.AbsoluteUri);
        const string json = """{"error":[],"result":{"apiKey":"fixture","permissions":["query-funds"]}}""";
        using var funds = JsonDocument.Parse(json);
        Balances.Permissions(funds.RootElement, "fixture", false);
        Assert.Throws<InvalidDataException>(() => Balances.Permissions(funds.RootElement, "other", false));
        Assert.Throws<InvalidDataException>(() => Balances.Permissions(funds.RootElement, "fixture", true));
        using var trade = JsonDocument.Parse("""
            {"error":[],"result":{"apiKey":"fixture","permissions":[
             "query-funds","query-open-trades","query-closed-trades","modify-trades","close-trades"]}}
            """);
        Balances.Permissions(trade.RootElement, "fixture", true);
        Assert.Throws<InvalidDataException>(() => Balances.Permissions(trade.RootElement, "fixture", false));
        using var excess = JsonDocument.Parse(json.Replace("query-funds", "query-funds\",\"withdraw-funds"));
        Assert.Throws<InvalidDataException>(() => Balances.Permissions(excess.RootElement, "fixture", false));
        Assert.Throws<InvalidDataException>(() => Balances.KrakenSignature("Withdraw", "", Time, Convert.ToBase64String(Seed)));
        var nonces = Enumerable.Range(0, 256).AsParallel().Select(_ => Balances.NextNonce()).ToArray();
        Assert.Equal(nonces.Length, nonces.Distinct().Count());
    }

    [Theory]
    [InlineData("oanda", """{"accounts":[{"id":"001-002-123-456"}]}""", "https://api-fxtrade.oanda.com/v3/accounts/001-002-123-456/summary")]
    [InlineData("tradier", """{"profile":{"account":{"account_number":"AB123","status":"active"}}}""", "https://api.tradier.com/v1/accounts/AB123/balances")]
    public void TwoStepReadsRequireOneMatchingAccount(string venue, string list, string endpoint)
    {
        using var document = JsonDocument.Parse(list);
        using var summary = JsonDocument.Parse("""{"account":{"id":"other"},"balances":{"account_number":"other"}}""");
        var id = Balances.Account(venue, document.RootElement);
        using var request = Balances.Request(venue, "access_token", Key(venue), Time, id);
        Assert.Equal(endpoint, request.RequestUri!.AbsoluteUri);
        Assert.Throws<InvalidDataException>(() => Balances.Decode(venue, "access_token", summary.RootElement, id));
        Assert.Throws<InvalidDataException>(() => Balances.Request(venue, "access_token", Key(venue), Time, "../account"));
        Assert.Throws<InvalidDataException>(() => Balances.Request(venue, "access_token", Key(venue), Time, id + "?x=1"));
    }

    [Theory]
    [InlineData("kraken", "spot", """{"error":["denied"],"result":{}}""")]
    [InlineData("kraken", "spot", """{"error":[],"result":{"BTC":"0.00000000000000000000000000001"}}""")]
    [InlineData("binance", "spot", """{"accountType":"SPOT","balances":[{"asset":"BTC","free":"0","locked":"-1"}]}""")]
    [InlineData("binance", "margin", """{"userAssets":[{"asset":"USDT","netAsset":"1.2 BTC"}]}""")]
    [InlineData("coinbase", "api", """{"has_next":true,"accounts":[]}""")]
    [InlineData("upbit", "spot", """[{"currency":"BTC","balance":"1","locked":"0"},{"currency":"BTC","balance":"2","locked":"0"}]""")]
    [InlineData("alpaca", "all", """{"status":"ACTIVE","currency":"BTC\n","cash":"3"}""")]
    [InlineData("mexc", "futures", """{"success":false,"code":0,"data":[]}""")]
    [InlineData("okx", "spot", """{"code":"1","data":[{"details":[]}]}""")]
    [InlineData("bybit", "all", """{"retCode":0,"result":{"list":[]}}""")]
    public void IncompleteOrAmbiguousBalancesFailClosed(string venue, string scope, string json)
    {
        using var document = JsonDocument.Parse(json);
        Assert.Throws<InvalidDataException>(() => Balances.Decode(venue, scope, document.RootElement));
    }

    [Fact]
    public async Task InvalidInputsStayOfflineAndNeverAppearInErrors()
    {
        var fields = Key("binance");
        fields["apiKey"] = "fixture\r\nbad: data";
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => Balances.ReadAsync("binance", "spot", fields, default));
        Assert.DoesNotContain("fixture", error.ToString());
        Assert.DoesNotContain(Secret, error.ToString());
        Assert.Null(error.InnerException);
        Assert.Throws<InvalidDataException>(() => Balances.Request("kraken", "spot", Key("binance"), Time));
        Assert.Throws<InvalidDataException>(() => Balances.Request("binance", "spot_rsa", Key("binance"), Time));
        Assert.False(Balances.Supports("bybit", "spot_rsa"));
        Assert.False(Balances.Supports("binance", "spot_rsa_ed25519"));
        Assert.False(Balances.Supports("gate", "spot/withdraw"));
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Balances.ReadAsync("kraken", "spot", Key("kraken"), cancelled.Token));
    }

    [Fact]
    public async Task OnlyBoundCompleteJsonMayReachTheBalanceDecoder()
    {
        using var request = Balances.Request("binance", "spot", Key("binance"), Time);
        using var changed = Balances.Request("binance", "futures", Key("binance"), Time);
        async Task Reject(HttpStatusCode code, HttpRequestMessage source, string content = "{}", string mime = "application/json")
        {
            using var response = new HttpResponseMessage(code)
            {
                RequestMessage = source, Content = new StringContent(content, Encoding.UTF8, mime)
            };
            await Assert.ThrowsAsync<InvalidDataException>(() => Balances.ParseAsync(request, response, default));
        }
        await Reject(HttpStatusCode.Redirect, request);
        await Reject(HttpStatusCode.PartialContent, request);
        await Reject(HttpStatusCode.OK, changed);
        await Reject(HttpStatusCode.OK, request, mime: "text/html");
        await Reject(HttpStatusCode.OK, request, """{"result":{"balance":1,"balance":2}}""");
        await Reject(HttpStatusCode.OK, request, "{}" + new string(' ', 1_048_576));
    }
}
