<img src="Artwork/vault.svg" width="64" alt="Vault logo">

# Vault by Flusso

Store your credentials on your device, check balances and approve individual Kraken Spot limit orders from your AI. You can also use Vault on its own or keep other connections in [Flusso](https://flusso.stream).

**Preview for Windows x64, Linux x64 and Mac**

[Download the preview](https://github.com/Tok6Flow0/Flusso-Vault/releases) · [Security and data flow](SECURITY.md) · [Windows and Linux source](Desktop) · [Mac source](Sources)

## Public record and review

The repository opened on 14 December 2026 (UTC). Three unsigned commits landed in 81 minutes. The first [Mac client](https://github.com/Tok6Flow0/Flusso-Vault/commit/725249e95157c032472efee2951ef44005e46a36) was followed by [Windows and Linux support](https://github.com/Tok6Flow0/Flusso-Vault/commit/0f534701a9c2c01ab584bfe7b46bf7ed4a221e58) and [linked account indicators](https://github.com/Tok6Flow0/Flusso-Vault/commit/84d0fedd9968109e1b48302f808c360efde24ff9). We cannot verify earlier development history or independent review from that record.

**Flusso's check on 26 December 2026.** All three [v0.3.0 preview archives](https://github.com/Tok6Flow0/Flusso-Vault/releases/tag/v0.3.0) matched the published checksums. A copy of the Mac archive with one extra byte failed verification. The checksums detect changed bytes. The publisher and source-to-file match for these downloads remain unverified. No independent audit or bit-for-bit reproduction has been established.

**0.3.1 source candidate.** The client now checks a denied grant before preparing a signing reply. Windows and Linux also reject renewal of a denied grant. The [desktop workflow](.github/workflows/desktop.yml) builds test candidates with dependency inventories and separate provenance. These changes do not apply to the v0.3.0 downloads.

[Check the evidence by version](https://flusso.stream/security) · [Try the synthetic balance check](SECURITY.md#try-it-without-a-key) · [Report a concern privately](SECURITY.md#report-a-concern)

**Packaging check on 28 December 2026.** The Windows file in [candidate run 51986669910](https://github.com/Tok6Flow0/Flusso-Vault/actions/runs/51986669910) matched its checksum but contained a TAR archive with a ZIP filename. Discard that Windows candidate. We verified that the [v0.3.0 preview](https://github.com/Tok6Flow0/Flusso-Vault/releases/tag/v0.3.0) contains a valid Windows ZIP. The workflow now opens each new Windows ZIP, checks the executable and reads every member before upload.

## Get started

Download the archive for your computer and `SHA256SUMS` from the [same release](https://github.com/Tok6Flow0/Flusso-Vault/releases). Compare the entire SHA-256 value before opening the app. Windows and Linux previews are unsigned. The Mac build has an ad-hoc signature and no Apple notarization. Keep system protections enabled. If your computer blocks the app, build from reviewed source below.

| Platform | Check the download | Open Vault |
| --- | --- | --- |
| Windows x64 | `Get-FileHash .\Vault-Windows-x64.zip -Algorithm SHA256` in PowerShell | Extract the entire ZIP into a private folder. Open the `Vault` folder inside it and run `Vault.exe`. |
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

Start with a clean checkout. Replace the placeholder with the full commit ID from the workflow run you reviewed. Check that the last command prints that same ID before following the build instructions in that revision.

```sh
git clone https://github.com/Tok6Flow0/Flusso-Vault.git &&
  cd Flusso-Vault &&
  git switch --detach REPLACE_WITH_REVIEWED_40_CHARACTER_COMMIT_ID &&
  git rev-parse HEAD
```

### Windows and Linux

Use the exact .NET SDK in [global.json](global.json) from the repository root. The [desktop app](Desktop) uses Avalonia and the same provider directory as the Mac app. The [tests](Desktop.Tests) use synthetic data and temporary folders. Change `win-x64` to `linux-x64` to build for Linux.

```sh
dotnet restore Desktop.Tests/Vault.Tests.csproj --locked-mode
dotnet test Desktop.Tests -c Release --no-restore
dotnet publish Desktop/Vault.csproj -c Release -r win-x64 --self-contained true -p:RestoreLockedMode=true -o dist/Vault
```

### Mac

The preview workflow uses Xcode 26.5 on macOS. There are no external package dependencies. The `--verify` command builds and opens `dist/Vault.app` on this Mac.

```sh
swift test
./script/build_and_run.sh --verify
```

To package without opening Vault, use `./script/build_and_run.sh --package`. It builds a universal ZIP for Apple silicon and Intel and prints its SHA-256. Tests use synthetic values and a temporary, randomly named Keychain item. They never use an exchange account.

The [app](Sources/Vault) contains the interface and lock state. [VaultCore](Sources/VaultCore) contains storage, exchange requests, sign-in and check confirmations. [Tests](Tests/VaultCoreTests) cover those boundaries.

## Verify a candidate before opening it

Use this procedure only for a build with a published provenance record. For v0.3.0 use the checksum instructions above. Download the complete candidate set from the [Desktop workflow](https://github.com/Tok6Flow0/Flusso-Vault/actions/workflows/desktop.yml) for the reviewed commit. Compare the full commit ID with the changes and review in GitHub. In a new directory containing just the three archives, three SPDX inventories and checksum file, use GitHub CLI and a shell with `sha256sum`.

```sh
set -eu
commit=REPLACE_WITH_REVIEWED_40_CHARACTER_COMMIT_ID
repo=Tok6Flow0/Flusso-Vault
for file in SHA256SUMS Vault-Windows-x64.zip Vault-Linux-x64.tar.gz Vault-macOS-universal.zip Vault-win-x64.spdx.json Vault-linux-x64.spdx.json Vault-macOS-universal.spdx.json
do
  gh attestation verify "$file" --repo "$repo" --source-ref refs/heads/main \
    --source-digest "$commit" --deny-self-hosted-runners --signer-workflow "$repo/.github/workflows/desktop.yml"
done
sha256sum --strict --check SHA256SUMS
```

Every file must verify against that repository, workflow, commit and digest. The signed build record identifies the workflow. Also check native publisher identities before trusting an installer. Release candidates remain previews until the checks in [release review](SECURITY.md#release-review) pass. If anything differs, stop and report it privately.

Vault code is MIT licensed. [Desktop notices](Desktop/NOTICE.txt) and the [locked dependency list](Desktop/packages.publish.lock.json) cover the Windows and Linux builds. Third-party names and marks belong to their respective owners and identify providers. This preview has not received an independent security audit.
