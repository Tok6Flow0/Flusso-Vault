<img src="Artwork/vault.svg" width="64" alt="Vault logo">

# Vault by Flusso

Store your credentials on your device, check balances and approve individual Kraken Spot limit orders from your AI. You can also use Vault on its own or keep other connections in [Flusso](https://flusso.stream).

**Preview for Windows x64, Linux x64 and Mac**

[Download the preview](https://github.com/Tok6Flow0/Flusso-Vault/releases) · [Security and data flow](SECURITY.md) · [Windows and Linux source](Desktop) · [Mac source](Sources)

## Get started

Download the archive for your computer and `SHA256SUMS` from the [same release](https://github.com/Tok6Flow0/Flusso-Vault/releases). Compare the entire SHA-256 value before opening the app. Windows and Linux previews are unsigned. The Mac build has an ad-hoc signature and no Apple notarization. Keep system protections enabled. If your computer blocks the app, build from reviewed source below.

| Platform | Check the download | Open Vault |
| --- | --- | --- |
| Windows x64 | `Get-FileHash .\Vault-Windows-x64.zip -Algorithm SHA256` in PowerShell | Extract the entire ZIP into a private folder. Run `Vault.exe` there. |
| Linux x64 | `sha256sum Vault-Linux-x64.tar.gz` | On a glibc desktop with X11 or XWayland, run `tar -xzf Vault-Linux-x64.tar.gz` then `./Vault/Vault`. |
| macOS 14 or later, Intel or Apple silicon | `shasum -a 256 Vault-macOS-universal.zip` | Extract the ZIP and open Vault.app. |

Windows and Linux downloads include .NET. Keep all extracted files together. Linux requires system fonts, fontconfig, X11 libraries, OpenSSL and ICU. Each device has its own vault. There is no credential sync.

1. On Windows or Linux, choose a unique passphrase of at least 12 characters. Keep it safe. Flusso cannot recover it. On Mac, unlock with Touch ID or your Mac password.
2. Choose **Add connection**, search for the provider and select the account type. You can save separate keys for different types at the same provider. Use read-only access for balances and keep withdrawals off. Only enter keys in Vault.
3. Choose **Test connection** or **Test and save**. Where available, both ask the provider for a balance. A successful read verifies that request only. With storage-only entries, **Check format** checks the required fields locally. Wallet entries accept public addresses only. Never enter a recovery phrase or wallet signing key.
4. Balances refresh on unlock and every minute. Use **Refresh** at any time. Each asset has its own chart after two readings. Vault keeps up to 30 readings per connection in memory and clears them on lock. Each saved connection lets you retest, remove it or view a saved field after authenticating again.

Open **Settings** to change the timer from five minutes to ten, twenty or never, or to turn off automatic refresh. Use **Lock** before leaving your device. The shortcut is Ctrl+L on Windows and Linux or Shift-Command-L on Mac. See [lock behavior](SECURITY.md#local-protection-and-limits) for platform differences.

## Coverage

The [directory](Sources/VaultCore/Catalog.swift) lists 87 providers. There are 101 credential and public-address options for 72 providers. The other 15 have no local credential form. This preview can request balances for 52 types. The remaining 49 are storage-only. Provider-specific OAuth flows, external wallet approvals and public-data services remain available through Flusso where supported.

| Read | Coverage |
| --- | --- |
| Exchange balances | Binance, Bitfinex, bitFlyer, Bitget, Bithumb, BitMart, Bitrue Spot, Bitso, Bitvavo, BTCTurk, Bybit, Coinbase, Gate, Gemini, Kraken, KuCoin, Luno, MEXC, OKX, Poloniex and Upbit |
| Cash | Alpaca, Kalshi, OANDA and Tradier. OANDA and Tradier require a single account. |
| Order approval | Kraken Spot limit orders and cancellations, with a separate trading link and an unlocked online device |

Amounts are in the displayed asset. Different account types can show the same underlying funds. Bybit and OKX can return unified equity. Gate and Bitget futures cover USDT settlement. KuCoin reads Classic spot with key version 2 or 3. Coinbase requires ES256 and a complete response within 250 accounts. Upbit uses the Korean service. BitMart checks the public key alone. A failed refresh leaves the last successful time visible. Allow provider requests from your device only where appropriate for that key.

## Link to Flusso

On Windows and Linux, place the app in its permanent folder and select **Settings → Enable links**. This lets your browser open Vault for a connection check. Use **Remove links** before moving or deleting the app.

Choose **Link with Flusso**, sign in through your browser and approve renewable read access. Look in the top right of the unlocked app for the linked name and email. A green check beside a saved connection means you have paired that entry with a Flusso trading account. Other entries stay on this device. A checkmark alone does not enable trading.

In the same browser, open [Connections](https://flusso.stream/app/accounts/connections), choose a provider and account type, then check the key or balance in Vault. Keep that tab open. Vault only checks the connection you choose. Reviewing the trading account uses one Flow Credit if available. Local refreshes and displaying the linked identity are free.

Return to the original tab within three minutes. A balance check sends a signed confirmation. Local balances stay on your device. Missing keys, timeouts and cancelled checks leave cloud access unchanged. The receipt cannot prove that two different keys belong to the same exchange account.

### Optional Kraken Spot signing

1. Create a dedicated Kraken Spot key without an API one-time password. Enable **Allow limit orders and cancellations** in Vault and select exactly the permissions shown. Vault checks the permissions with Kraken. For balance-only use, enable only Query funds.
2. Start a Kraken Spot check in Connections. Choose **Link for Kraken Spot trading** in Vault, confirm the account and return to your browser. Choose **Use Vault connection** to review and confirm the switch. Choose whether to keep a matching cloud Spot key. Removing it can interrupt other services. Review any open orders before switching.
3. Select **Start signing** on your device. You can now ask your AI to place a limit order or cancel an eligible order, subject to Flusso permissions and risk checks. Check the details and approve or decline each request in Vault. A signature sent does not confirm a fill. If a request times out, check Kraken before retrying.

While signing is on, Flusso can request balances and order status from Kraken for execution. Flusso receives the public API identifier and the signature for each exact request. The private signing secret stays in Vault. Standalone Kraken Spot refreshes pause during signing. The Windows and Linux apps pause all local refreshes while signing or editing. An offline or locked device cannot sign. Open orders can still fill. There is no automatic switch to the saved cloud key if Vault is unavailable. Revoke the Vault signing connection in Connections to resume a retained cloud key.

**Unlink** removes the grant from this device. Revoke the corresponding Vault permission in Flusso Settings as well to end server access. Removing a local entry leaves the key active at its provider until you revoke it there.

## Ask an AI to help

> Help me set up Vault from https://github.com/Tok6Flow0/Flusso-Vault on this computer. Inspect the source and release, verify the checksum and keep system protections enabled. Stop for me to unlock, sign in, approve the account and enter the keys. Never ask for or handle passwords, tokens, keys or codes. Leave all cloud connections unchanged.

## Build from source

### Windows and Linux

Use the .NET 10 SDK in the repository root. The [desktop app](Desktop) uses Avalonia and the same provider directory as the Mac app. The [tests](Desktop.Tests) use synthetic data and temporary folders. Change `win-x64` to `linux-x64` to build for Linux.

```sh
dotnet test Desktop.Tests -c Release
dotnet publish Desktop/Vault.csproj -c Release -r win-x64 --self-contained true -o dist/Vault
```

### Mac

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
