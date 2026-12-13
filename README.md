# Passkey Manager

Experimental Android and iOS passkey provider. **Use disposable accounts and test files only. Never use this build for funds or your only copy of a file.**

[Android 0.1.5 APK](https://raw.githubusercontent.com/eminogrande/passkey-manager/main/downloads/v0.1.5/PasskeyManager.apk) · [SHA-256](https://raw.githubusercontent.com/eminogrande/passkey-manager/main/downloads/v0.1.5/SHA256SUMS) · [iPhone and TestFlight setup from Linux](ios/README.md) · [Verification](VERIFICATION.md)

## Save and use a passkey

1. Install the update over your previous APK on a 64-bit Android 14+ phone with a screen lock. Keep your app data. Open Passkey Manager and enable it as a credential provider in the same profile as your browser. The gear → **Android provider** opens this setting.
2. If transferring an existing vault, **restore before your first save or import**. Otherwise open a website directly in the browser. Choose its passkey option and select Passkey Manager in Android’s picker. Confirm the site and unlock your phone. The first successful save creates a private vault. Earlier private vaults are retained. The old public sample is retired.
3. When using a passkey, approve the request and unlock. A single eligible account proceeds automatically. Multiple matches get an account picker. Use **Settings → Saved passkeys** to inspect the list after verification.

There is no website allowlist. Any HTTPS site can request a platform ES256 passkey, with or without PRF. The site must use its own hostname or a valid parent domain. For example, `app.nuri.com` may request `nuri.com`. Another tenant under `github.io` cannot request your tenant’s passkeys. IP addresses, unrelated origins, hardware-only authenticators and non-ES256 credentials are outside this preview. The site and browser must forward WebAuthn extensions to support encryption.

On Android 15+ RestlessOS without Play services, use [Vanadium](https://github.com/GrapheneOS/Vanadium/blob/main/patches/0245-Always-allow-platform-CredentialManager-calls-for-An.patch) from [Apps](https://github.com/cawilliamson/treble_restlessos#browsers-and-web-engine). Test [FileKey](https://filekey.app/web/) with a throwaway file. Use a separate empty test wallet for [Nuri](https://app.nuri.com/). If there is no picker, check the preferred provider. [Some Chromium builds](https://chromium.googlesource.com/chromium/src/+/159.0.8154.59/components/webauthn/android/java/src/org/chromium/components/webauthn/AuthenticatorImpl.java#374) can reject requests before reaching Android. We observed this with Brave 1.101.63 on Google-free AOSP 14.

## Transfer and fetch updates

- **Original Android phone** — Open the gear → **Show recovery key**. Record all 43 characters offline. Anyone with this key can read the backups and sign as the vault’s Nostr identity. Choose **Sync with Nostr** and check how many relays acknowledged the encrypted backup.
- **Second phone** — Choose **Restore from Nostr** on a fresh installation, under the gear on Android. Use the same relays and recovery key. Verify FileKey can decrypt the original test file. Follow the [iPhone test](ios/README.md#two-device-acceptance-test) for Safari.
- **After adding passkeys** — Publish again from the original phone. On a restored phone, select **Sync with Nostr** on Android or **Fetch updates** on iOS. Updates only add credentials. If two records claim the same ID with different data, the operation stops. Keys created on a restored phone stay local. Losing the original phone prevents further publication from this app under that identity.

The default relays are `wss://relay.damus.io`, `wss://nos.lol`, `wss://relay.primal.net` and `wss://nostr.mom`. An optional custom WSS relay replaces the four. It needs to accept NIP-78 kind 30078 without authentication. No relay is contacted on launch, save or sign-in. The root passkey stays on the original phone. Recovery transfers its PRF result manually, and the receiving phone protects that secret with its own device key.

Only an authenticated encrypted vault is published. IP address, Nostr public key, time and size are observable. Relays can retain, drop or replay data, impose smaller limits than the app’s 1 MiB cap, or discard same-second updates. A successful fetch may be incomplete. Always check the receiving phone. There is no background sync, deletion propagation or guarantee of recovery.

## Import

**Settings → Import passkeys** on Android or **Import test CXF file** on iOS accepts a plaintext FIDO Credential Exchange Format JSON passkey, item, account or account collection. Only use disposable fixtures. The input file still contains sensitive private key material after import. Passkeys must be ES256 with base64url PKCS#8 private key material. Preserve both original 32-byte HMAC-SHA256 seeds in `fido2Extensions.hmacCredentials`. Without them the app shows **Sign-in only** and excludes the entry from requests requiring PRF. A missing PRF secret cannot generally be regenerated from the signing key. Confirm decryption of an existing test file before retiring any source.

Direct Google Password Manager import requires the [Android transfer APIs](https://developer.android.com/identity/sign-in/credential-transfer) and additional Jetpack and Google Play services libraries. This build omits those dependencies. A Google passwords CSV cannot transfer a passkey. The tests use synthetic CXF, and Google PRF preservation is unverified.

## Security boundaries

- The Android app calls a packaged, single-operation Go executable through private pipes. Android validates the signer of the caller through framework-supplied signing information. The provider supports pinned Brave Stable, Vanadium and Chrome Stable package and signer pairs, discoverable ES256 passkeys and verified-user PRF. Android checks the [browser release signer](https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json), HTTPS origin and domain boundary. The Go engine also checks parent claims against the bundled Public Suffix List including private domains. On iOS the system verifies the origin and gives the provider only the RP ID and client-data hash. The system may show a generic picker entry even if there are no matching accounts. Each operation requires phone verification.
- Creating a vault generates a local software WebAuthn credential for a reserved internal RP. It stays outside the website vault. This root is local to the app and cannot be selected by websites. Android Keystore wraps its record with a user-authenticated AES key. Android can reuse hardware authorization for 90 seconds. The app separately asks for user verification. Removing the screen lock or losing app data can invalidate the device key.
- A fixed root PRF result is the recovery secret. A restored installation wraps that secret under its own device key. Separate HKDF-SHA256 contexts derive the AES-256-GCM snapshot key with fresh salt and the Nostr secp256k1 identity. The Nostr backup contains only the sealed PKV. App-private data also includes a wrapped local unlock record. Signing credentials and their PRF seeds are portable software keys, exposed in process memory while in use. Managed runtimes cannot ensure all copies are erased.
- The prototype implements BIP-340 with variable-time Go math/big because the standard library lacks secp256k1. It is vulnerable to timing side channels. Never use this signer for production, funds or a pre-existing identity. The independent code review and automated tests do not constitute a professional security audit.

## Build and verification

Use Linux, Go 1.25 or newer, Android SDK platform 35, Build Tools 35.0.0, a JDK (tested on 21), bash, zip and unzip. Set ANDROID_HOME to your SDK. No Go module dependencies, AndroidX, Gradle, or third-party runtime libraries are required. The platform, SDK, signing tools and compiler are trusted dependencies. The optional upstream FileKey integration tests have their own test-only dependencies.

```sh
GOPROXY=off GOTOOLCHAIN=local go test -count=1 ./...
GOPROXY=off GOTOOLCHAIN=local go vet ./...
OUT="$PWD/../build" ./build.sh
```

The script generates a disposable local signing key outside the source directory. Use only for testing. A rebuild with a new signing key cannot update the supplied APK. The ARM64 payload targets Android. The x86-64 emulator payload uses a pure-Go Linux PIE with the Android dynamic linker. Both are installed as extracted native binaries. The Android platform may restrict this mechanism on some devices.

The optional `PROBE=1` build contains a same-package test client and relaxes caller trust for that synthetic client only. Build in a separate OUT directory, install only on a clean disposable emulator and never distribute it. See [test details](tests/README.md) and [verification record](VERIFICATION.md).
