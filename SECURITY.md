# Where your data goes

| Destination | Data and purpose |
| --- | --- |
| Windows and Linux | One encrypted file holds credentials, preferences and any Flusso grant, account bindings and device key. See [local storage](Desktop/LocalStore.cs). |
| Mac login Keychain | One generic password item per provider and credential type. A separate item holds the optional OAuth grant, local account bindings and P-256 confirmation key. Synchronization is disabled. |
| Provider | Direct HTTPS requests to fixed endpoints. Depending on the provider this can include a public identifier, signed request, token, account ID or API credentials. Luno uses HTTP Basic over TLS. Alpaca receives an API key and secret in headers. Bitget and OKX receive a passphrase. The provider sees your network address. |
| Flusso, only if you link | Client registration with a public device fingerprint and temporary loopback callback address, browser sign-in, authorization code exchange, token rotation and a request for the names and IDs of your trading accounts. Flusso records the permission and can meter the lookup. |
| Your default browser | When you approve a check, the Connections page receives a signed confirmation in its URL fragment. It contains the challenge, Flusso account and connection IDs, exchange name, device public key and signature. A trading link also includes the time and SHA-256 digest of the public key ID. No exchange credential or balance is included. |

For Windows and Linux, see [balance requests](Desktop/Balances.cs), [browser sign-in](Desktop/Flusso.cs), [link registration](Desktop/Activation.cs) and [signing](Desktop/Signing.cs). For Mac, see [local routing](Sources/VaultCore/Connection.swift), [exchange authentication](Sources/VaultCore/Exchange.swift), [additional exchanges](Sources/VaultCore/AdditionalBalances.swift), [JWT requests](Sources/VaultCore/TokenBalances.swift) and [cash reads](Sources/VaultCore/AccountBalances.swift) for each request and response check. Requests use HTTPS, reject redirects, and use ephemeral sessions without cookies, credential storage or a URL cache. No arbitrary signing endpoint, analytics SDK, background service or auto-updater is included.

## Account permissions

When you link or renew, Vault requests your Flusso name and email in the same token response. They are stored alongside the grant in Keychain or the encrypted vault file. Locking hides them and unlinking removes the local grant. Older vaults request these details when you unlock. Vault never sends a list of your saved keys to Flusso.

A green check reflects the last successful authorization and a local account binding. It cannot show an external revocation instantly. Use **Check link** to renew the permission and update the displayed account. Missing or invalid display details never authorize an action. The browser requires a fresh, signed check for the selected account and key type before offering a trading switch.

[Flusso.swift](Sources/VaultCore/Flusso.swift) and [Callback.swift](Sources/VaultCore/Callback.swift) implement [native OAuth](https://www.rfc-editor.org/rfc/rfc8252) with an external browser, random state, S256 PKCE and rotating refresh tokens. Only the short-lived sign-in callback listens on your device, on a random 127.0.0.1 port. It checks the host, path, issuer and state. The grant requests read and renewal permissions. The underlying read scope can access other Flusso account data even though this app only requests the trading account directory. A stolen grant is sensitive. Revoke it in Settings if you suspect exposure.

[Check.swift](Sources/VaultCore/Check.swift) accepts a fixed app launch request for a venue and a trading account. Other apps can open or register a custom scheme. A link provides no authorization. Continue only for a check you just started. Vault verifies the requested account against the linked account directory and asks for approval before checking the venue. The website verifies the signature against the authorized connection's fingerprint and the original tab's short-lived challenge. This confirms a response from the linked app. It cannot attest to unmodified app code, trading eligibility or the identity behind an exchange key. No removal or other write is authorized by a receipt.

## Live signing is a separate choice

Only Kraken Spot supports live signing in this build. [VaultChannel.swift](Sources/VaultCore/VaultChannel.swift) shows every field. The browser must authorize a trading link separately. Flusso keeps the signed public binding to the account, device and API key fingerprint. Revocation of a device permission stops further authenticated polls. Revoke the signing connection separately to change routing.

**Start signing** opens an outbound HTTPS poll while Vault is unlocked. Each poll and reply carries an account-bound P-256 signature, connection ID, nonce and timestamp. Vault rejects expired or repeated challenges and unknown fields. It can answer funds and individual order-status requests automatically. Every limit order or cancellation needs its own explicit approval. A request cannot supply an arbitrary URL or raw bytes to sign. The app has no withdrawal method.

Vault signs the [Kraken request](https://docs.kraken.com/api/docs/guides/spot-rest-auth/) on your device. The signed reply contains the request ID, approval, public API key ID, nonce, [order deadline](https://docs.kraken.com/api-reference/trading/add-order) where applicable, and API signature. Treat a pending signature as sensitive. The authenticated HTTPS relay passes it to Flusso in memory to call Kraken. Kraken returns the live result directly to Flusso. Execution balances, orders and audit records can be processed and retained by Flusso. The public client shows what it sends. It cannot independently verify a server’s implementation or retention policy.

Keep the device online for these checks. Losing a connection does not revoke a signature already sent or cancel an open order. Vault does not support unattended trading, offline signing, market orders or general delegated order access.

## Local protection and limits

**Windows and Linux** use a device-local passphrase. Vault derives a 256-bit key with PBKDF2-HMAC-SHA256, 800,000 iterations and a random 16-byte salt. Each write encrypts the entire file with AES-256-GCM, a fresh 12-byte nonce and a 16-byte tag. The version and salt are authenticated. Only encrypted bytes go into the temporary file before replacement. The default path is `%LOCALAPPDATA%\Flusso\Vault\vault.bin` on Windows or `$XDG_DATA_HOME/Flusso/Vault/vault.bin` on Linux (usually under `~/.local/share`). Keep this folder private and out of sync services. An attacker with the file can try passphrases offline. There is no reset or recovery service. Deleting the application leaves this file behind.

**Mac** uses the [login Keychain](Sources/VaultCore/LocalStore.swift) with the default application access controls and no plaintext file fallback. [VaultModel.swift](Sources/Vault/VaultModel.swift) requires macOS owner authentication at unlock. This is an application lock, not a biometric requirement attached to each Keychain item. If a rebuilt app prompts for Keychain access, verify its origin before allowing access. Protect your Mac login, disk and backups. Keychain data can survive removal of the app.

The default timer is five minutes. Settings supports ten minutes, twenty minutes or no timed lock. Closing the window locks all versions. On Mac, sleep, screen lock and switching users also lock Vault. Mac stores the timer and refresh setting in system preferences. Windows and Linux lock on minimize or a gap of over seven seconds in the UI timer. Windows also listens for suspend, lock and disconnect events. Linux desktop screen locks may leave Vault open. Lock manually before stepping away, especially with the timer disabled.

Viewing a saved field requires another owner check and the value hides after 30 seconds or when Vault loses focus. Locked sessions discard displayed balances and pending requests. Application runtimes and the operating system can retain memory copies. No guarantee of memory erasure, protection from malware, a compromised OS, a malicious build, browser extensions or clipboard capture is possible. Browser history may retain check metadata. The app never stores a copy of local balance history on disk.

If your device is lost, revoke the exchange keys at each exchange and the Vault permission in Flusso Settings. A powered-off device cannot make new signatures. No exchange secret or decryptable backup is sent to Flusso for offline signing.

## Try it without a key

Use the [build instructions](README.md#build-from-source) and run the tests without adding a connection. Flusso tested the following synthetic examples on 26 December 2026 for the 0.3.1 source candidate. The tests cover the client boundary. They do not contact Kraken or establish the behavior of a running server.

| Test input | Expected and observed in the test |
| --- | --- |
| [Standalone Kraken Spot](Desktop.Tests/BalanceTests.cs), fixture key, mock HTTPS response | The request is a POST to `https://api.kraken.com/0/private/Balance` with `API-Key`, `API-Sign` and body `{"nonce":1712345678901,"assetVersion":1}`. No secret or Flusso access token appears in the request. The mock result `{"error":[],"result":{"USD":"12.50"}}` produces a local USD balance of 12.50. |
| [Linked approval](Desktop.Tests/FlussoTests.cs) with an expired or rejected grant, or a cancelled session | The request stops before consuming the order decision. A decline carries no exchange signature. |
| [Mac approval](Tests/VaultCoreTests/ChannelTests.swift) with a different account, connection or device, an expired challenge or a replay | The client refuses the mismatch, expiry or reuse. [Grant tests](Tests/VaultCoreTests/FlussoTests.swift) check denial after saving and reopening. |

These examples apply to Kraken Spot. Other providers require different fields. Use a dedicated read-only key for balances and disable withdrawals. **Locking Vault does not cancel open orders.** Stop signing, revoke the trading link in Connections, revoke the device grant in Settings and remove the local entry as needed. If you kept a cloud key when switching, remove that connection separately. Revoke the key at its provider to end the key's authority. Flusso can retain execution and accounting records under its [privacy policy](https://flusso.stream/privacy).

## Release review

Link the issue, pull request, signed commit and release notes. A second reviewer must approve signing or network changes before a binary release. Keep signing identities outside pull requests. Protect version tags against edits and deletion, and publish the complete release once. GitHub immutability applies to new releases only.

For each operating system record the signed tag, full source commit, review, supported architectures, checksum, SPDX inventory, build attestation and test results. On a clean system verify Developer ID and notarization for Mac, Authenticode for Windows and an independently verifiable publisher signature for Linux. Confirm a changed archive fails. Compare rebuilt bytes separately and describe any signing or packaging differences. Never claim reproducibility based on matching unsigned files alone.

Withhold a failed build. For an exposed credential or a compromised release, withdraw the download link, preserve evidence privately, revoke affected credentials and publish a dated advisory with affected versions, user actions and the verified replacement. Keep account details and incident logs private.

## Report a concern

Contact [Flusso Security through support](https://flusso.stream/support) or [report privately on GitHub](https://github.com/Tok6Flow0/Flusso-Vault/security/advisories/new). Flusso Security aims to acknowledge reports within two business days. Include the app version, operating system version, expected behavior and a minimal synthetic example. Never post real credentials, account details, browser URLs, tokens or unredacted logs.
