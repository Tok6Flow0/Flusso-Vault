<img src="Artwork/vault.svg" width="64" alt="Vault logo">

# Vault by Flusso

Store your credentials in the login Keychain on your Mac, check balances and approve individual Kraken Spot limit orders from your AI. You can also use Vault on its own or keep other connections in [Flusso](https://flusso.stream).

**Mac preview · macOS 14 or later · Apple silicon and Intel**

[Download the preview](https://github.com/Tok6Flow0/Flusso-Vault/releases) · [Security and data flow](SECURITY.md) · [Read the source](Sources)

## Get started

1. Download the ZIP and SHA256SUMS from the same release. Run `shasum -a 256 -c SHA256SUMS` in the download folder. The preview is ad-hoc signed and has no Apple notarization. If macOS blocks it, leave protections enabled and build from reviewed source below.
2. Open Vault and unlock with Touch ID or your Mac password. Choose **Add connection**, search for the provider and select the account type. You can save separate keys for different types at the same provider. Use read-only access for balances and keep withdrawals off. Only enter keys in Vault.
3. Choose **Test connection** or **Test and save**. Where available, both ask the provider for a balance. A successful read verifies that request only. With storage-only entries, **Check format** checks the required fields locally. Wallet entries accept public addresses only. Never enter a recovery phrase or wallet signing key.
4. Balances refresh on unlock and every minute. Use **Refresh** at any time. Each asset has its own chart after two readings. Vault keeps up to 30 readings per connection in memory and clears them on lock. The menu beside each connection lets you retest, remove it or view a saved field after authenticating again.

Open **Settings** to change the timer from five minutes to ten, twenty or never, or to turn off automatic refresh. Lock manually with Shift-Command-L. Closing the window, locking your screen, switching users or putting your Mac to sleep always locks Vault.

## Coverage

The [directory](Sources/VaultCore/Catalog.swift) lists 87 providers. There are 101 credential and public-address options for 72 providers. The other 15 have no local credential form. This preview can request balances for 52 types. The remaining 49 are storage-only. Provider-specific OAuth flows, external wallet approvals and public-data services remain available through Flusso where supported.

| Read | Coverage |
| --- | --- |
| Exchange balances | Binance, Bitfinex, bitFlyer, Bitget, Bithumb, BitMart, Bitrue Spot, Bitso, Bitvavo, BTCTurk, Bybit, Coinbase, Gate, Gemini, Kraken, KuCoin, Luno, MEXC, OKX, Poloniex and Upbit |
| Cash | Alpaca, Kalshi, OANDA and Tradier. OANDA and Tradier require a single account. |
| Order approval | Kraken Spot limit orders and cancellations, with a separate trading link and an unlocked online Mac |

Amounts are in the displayed asset. Different account types can show the same underlying funds. Bybit and OKX can return unified equity. Gate and Bitget futures cover USDT settlement. KuCoin reads Classic spot with key version 2 or 3. Coinbase requires ES256 and a complete response within 250 accounts. Upbit uses the Korean service. BitMart checks the public key alone. A failed refresh leaves the last successful time visible. Allow provider requests from your Mac only where appropriate for that key.

## Link to Flusso

Choose **Link with Flusso**, sign in through your browser and approve renewable read access. In the same browser, open [Connections](https://flusso.stream/app/accounts/connections), select the provider and account type, then choose **Link with Vault**. Keep that tab open. Reviewing the trading account in Vault uses one Flow Credit if available. Local refreshes are free.

Return to the original tab within three minutes. A balance check sends a signed confirmation. Local balances stay on your Mac. Missing keys, timeouts and cancelled checks leave cloud access unchanged. The receipt cannot prove that two different keys belong to the same exchange account.

### Optional Kraken Spot signing

1. Create a dedicated Kraken Spot key without an API one-time password. Enable **Allow limit orders and cancellations** in Vault and select exactly the permissions shown. Vault checks the permissions with Kraken. For balance-only use, enable only Query funds.
2. Start a Kraken Spot check in Connections. Choose **Link for Kraken Spot trading** in Vault, confirm the account and finish the switch in your browser. Choose whether to keep a matching cloud Spot key. Removing it can interrupt other services. Review any open orders before switching.
3. Select **Start signing** on the Mac. You can now ask your AI to place a limit order or cancel an eligible order, subject to Flusso permissions and risk checks. Check the details and approve or decline each request in Vault. A signature sent does not confirm a fill. If a request times out, check Kraken before retrying.

While signing is on, Flusso can request balances and order status from Kraken for execution. Flusso receives the public API identifier and the signature for each exact request. The private signing secret stays in Vault. Standalone Kraken Spot refreshes pause during signing. An offline or locked Mac cannot sign. Open orders can still fill. There is no automatic switch to the saved cloud key if Vault is unavailable. Revoke the Vault signing connection in Connections to resume a retained cloud key.

**Unlink** removes the grant from this Mac. Revoke the corresponding Vault permission in Flusso Settings as well to end server access. Removing a local entry leaves the key active at its provider until you revoke it there.

## Ask an AI to help

> Help me set up Vault from https://github.com/Tok6Flow0/Flusso-Vault on this Mac. Inspect the source and release, verify the checksum and keep macOS protections enabled. Stop for me to unlock, sign in, approve the account and enter the keys. Never ask for or handle passwords, tokens, keys or codes. Leave all cloud connections unchanged.

## Build from source

Use Xcode with Swift 6 on macOS. There are no external package dependencies.

```sh
git clone https://github.com/Tok6Flow0/Flusso-Vault.git
cd Flusso-Vault
swift test
./script/build_and_run.sh --verify
```

The script creates `dist/Vault.app` for the current Mac. Use `--package` instead to create a universal ZIP for Apple silicon and Intel and print its SHA-256. Tests use synthetic values and a temporary, randomly named Keychain item. They never use an exchange account.

The [app](Sources/Vault) contains the interface and lock state. [VaultCore](Sources/VaultCore) contains storage, exchange requests, sign-in and check confirmations. [Tests](Tests/VaultCoreTests) cover those boundaries.

Code is MIT licensed. Third-party names and marks belong to their respective owners and identify providers. This preview has not received an independent security audit.
