# 🔐 Passkey Manager

Experimental Android, iOS and macOS passkey provider. **Use disposable accounts and test files only. Never use this build for funds or your only copy of a file.**

[Android 0.1.6 APK](https://raw.githubusercontent.com/eminogrande/passkey-manager/main/downloads/v0.1.6/PasskeyManager.apk) · [SHA-256](https://raw.githubusercontent.com/eminogrande/passkey-manager/main/downloads/v0.1.6/SHA256SUMS) · [iPhone and TestFlight setup from Mac or Linux](ios/README.md) · [Verification](VERIFICATION.md)

**Connected iPhone?** [Install over USB from Terminal](ios/README.md#direct-usb-install-from-your-mac) with your Apple developer team. No local Xcode app required.

## Native Mac AutoFill

Use **macOS 26+** and the **signed AutoFill build**. The public preview DMG cannot answer website requests. No Safari plug-in is needed.

1. Quit the preview. [Install from Terminal without Xcode on Apple silicon](mac/sign/README.md) or use the Xcode command below.
2. In **System Settings → General → AutoFill & Passwords**, turn on AutoFill and enable **Passkey Manager**. Open the app marked **MAC AUTOFILL**. This build uses a separate encrypted vault. Restore once from Android with its recovery QR, or open your exported PKV with the recovery key. Leave the original preview and Android data intact.
3. After enabling AutoFill, unlock the app to refresh suggestions. macOS receives the site, account name, credential ID and user handle. The extension checks the exact requested site and allowed IDs, asks for Mac verification and uses the local vault. It has no network entitlement. Open and unlock the app again after adding a new passkey to refresh suggestions. New Mac keys are local only. Export an encrypted backup.
4. **Check the PRF** by encrypting a disposable file for yourself at [FileKey](https://filekey.app/) in Vanadium on Android. Transfer the encrypted file to the Mac and switch off the phone. In Safari, decrypt using **Passkey Manager** and the original account. Compare the recovered bytes with the original. If you see the phone QR, go back and choose the local provider. Do not register a replacement key. Test [Nuri](https://app.nuri.com/) separately with an empty test account only.

The browser's phone QR uses FIDO cross-device authentication, separate from the vault recovery QR. The current Android APK has no hybrid transport. It checks the identities of Vanadium, Brave and Chrome for local web requests. A system QR scanner might offer another authenticator. A successful phone sign-in would only test the phone.

### Build locally with Xcode instead

Install Xcode 26.4+, launch it once and sign in to your Apple Developer team in Settings → Accounts. Then run

```sh
git clone --depth 1 https://github.com/eminogrande/passkey-manager.git pm-mac
cd pm-mac && ./mac/sign/install.sh
```

Enter your 10-character Team ID. Automatic provisioning may register this Mac and both IDs and create certificates and profiles. The script uses Go 1.25+ or downloads a verified toolchain. Both installation paths install in `~/Applications/PasskeyManager-Development.app`. This is development signing only.

### Transfer from Apple Passwords on Mac

After restoring a disposable vault in the signed build, transfer one new test passkey from Passwords using the system transfer sheet. Stop if only a bulk transfer of real credentials is offered. Keep all originals. A duplicate ID, malformed credential or unsupported passkey rejects the batch. Non-passkey items are ignored. CSV cannot carry passkeys.

[Apple credential exchange](https://developer.apple.com/documentation/authenticationservices/ascredentialimportmanager) is available on macOS 26. [FIDO2 extensions](https://developer.apple.com/documentation/authenticationservices/asimportablecredential/passkey/fido2extensions) require 26.4 and a source that supplies both HMAC credentials. Missing data is never regenerated. The real Passwords transfer sheet requires verification on a signed Mac.

## Mac preview · macOS 14 or later

[Download the universal DMG](https://github.com/eminogrande/passkey-manager/releases/download/mac-49154824538/PasskeyManager.dmg) · [Checksum](https://github.com/eminogrande/passkey-manager/releases/download/mac-49154824538/checksums.txt) · [Build and test log](https://github.com/eminogrande/passkey-manager/actions/runs/49154824538)

For Apple silicon and Intel. Open the DMG and drag the app into Applications. This test build is ad-hoc signed and has no Apple notarization. Verify the checksum before opening. If macOS blocks it, review the app in **System Settings → Privacy & Security**. Do not disable Gatekeeper.

1. On Android, use a disposable vault with a test passkey. Choose **Settings → Auto backup → Back up and enable** using the four default relays. Wait for an acknowledgment.
2. On Mac, choose **Scan recovery QR**. On Android, unlock **Show recovery key**. Scan directly or enter the 43-character key privately. Do not photograph, share or paste it into chat.
3. Choose **Restore from Nostr** and approve Mac authentication. Compare the public key and listed accounts. Save one more test passkey on Android, wait for backup and click **Fetch updates** on Mac.
4. **Export encrypted PKV** saves the current encrypted snapshot. Use a new filename. On a fresh Mac account, use **Open encrypted PKV** with the original recovery key. Store the key separately. A passkey with a PRF badge has PRF data. Only a successful decryption proves that it matches the original.

The Mac receives updates from Android. It never publishes. After restoring, it can import test CXF files into its local vault. It has no Safari AutoFill extension or direct transfer from Apple Passwords. CSV exports do not contain passkeys. The Mac keeps the recovery secret in the login Keychain and encrypted state in Application Support. A new ad-hoc build may prompt for Keychain access. Authentication gates the app's operations. This preview has no independent security audit.

Build locally with Apple command line tools and Go 1.25+ using `./mac/build.sh`. Or from Linux, run `gh workflow run mac.yml -R eminogrande/passkey-manager --ref main` and download **PasskeyManager-mac** from the completed run. The separate **Publish Mac preview** manual workflow checks the chosen run and DMG SHA-256 before making a public prerelease. Ordinary Mac builds need no Apple credentials.

## Install from Linux

For Android, use the signed APK above or install it from this checkout on an authorized phone with USB debugging enabled.

```sh
(cd downloads/v0.1.6 && sha256sum -c SHA256SUMS) && adb install -r downloads/v0.1.6/PasskeyManager.apk
```

For iPhone, run [`./ios/pm setup`](ios/README.md) once, then `./ios/pm flight` for later builds. TestFlight accepts iOS builds only. The hosted Mac exports the signed archive directly to Apple.

For optional [Apple Passwords recovery](ios/README.md#apple-passwords-recovery), use a dedicated associated domain. Each extra recovery passkey needs a matching encrypted file. Keep the original QR recovery key offline.

## Save and use a passkey

1. Install the update over your previous APK on a 64-bit Android 14+ phone with a screen lock. Keep your app data. Open Passkey Manager and enable it as a credential provider in the same profile as your browser. The gear → **Android provider** opens this setting.
2. If transferring an existing vault, **restore before your first save or import**. Otherwise open a website directly in the browser. Choose its passkey option and select Passkey Manager in Android’s picker. Confirm the site and unlock your phone. The first successful save creates a private vault. Earlier private vaults are retained. The old public sample is retired.
3. When using a passkey, approve the request and unlock. A single eligible account proceeds automatically. Multiple matches get an account picker. Use **Settings → Saved passkeys** to inspect the list after verification.

There is no website allowlist. Any HTTPS site can request a platform ES256 passkey, with or without PRF. The site must use its own hostname or a valid parent domain. For example, `app.nuri.com` may request `nuri.com`. Another tenant under `github.io` cannot request your tenant’s passkeys. IP addresses, unrelated origins, hardware-only authenticators and non-ES256 credentials are outside this preview. The site and browser must forward WebAuthn extensions to support encryption.

On Android 15+ RestlessOS without Play services, use [Vanadium](https://github.com/GrapheneOS/Vanadium/blob/main/patches/0245-Always-allow-platform-CredentialManager-calls-for-An.patch) from [Apps](https://github.com/cawilliamson/treble_restlessos#browsers-and-web-engine). Test [FileKey](https://filekey.app/web/) with a throwaway file. Use a separate empty test wallet for [Nuri](https://app.nuri.com/). If there is no picker, check the preferred provider. [Some Chromium builds](https://chromium.googlesource.com/chromium/src/+/159.0.8154.59/components/webauthn/android/java/src/org/chromium/components/webauthn/AuthenticatorImpl.java#374) can reject requests before reaching Android. We observed this with Brave 1.101.63 on Google-free AOSP 14.

## Pair an Android vault with an iPhone

1. **Android** — Open the gear → **Auto backup · Off**. Review the destinations and choose **Back up and enable**. Verify with your screen lock. Wait for a relay acknowledgment. To publish just once, use **Sync with Nostr** instead.
2. **iPhone** — Install the [internal TestFlight build after signing](ios/README.md#quick-start-from-linux). Enable Passkey Manager in **Settings → General → AutoFill & Passwords**. In a fresh app installation choose **Restore from Nostr → Scan recovery QR** before creating a separate vault.
3. **Android** — In a private place choose **Show recovery key** and verify. Scan the code inside Passkey Manager on the iPhone. The code hides after 60 seconds. For manual entry, choose **Show text**. Record this 43-character key offline. Never send a photo or paste it into chat.
4. **iPhone** — Check the relay selection, choose **Restore**, and verify on the device. In Safari, use the restored passkey in [FileKey](https://filekey.app/web/) to open a disposable file encrypted on Android. Keep the original device until you verify recovery.

**The QR is a master secret.** It contains the vault recovery key. Anyone copying it can decrypt every available snapshot and derive the Nostr signing key. The original root passkey is device-wrapped outside the website vault. Its fixed PRF result is the recovery key. Separate derivations protect snapshots and produce the Nostr identity. The Nostr signing key alone cannot open the vault. The receiving phone protects the recovery key with its own device lock.

### Backup behavior

- Automatic publication is **off by default**. On the original Android phone it sends an initial backup when enabled, then signs an encrypted snapshot after each successful passkey save or import. Sign-in does not trigger publication. The latest signed snapshot replaces pending work. Android can delay jobs and retry after network failure or a restart. The uploader needs no private keys. Only an initial acknowledgment enables future publication.
- The four defaults are `wss://relay.damus.io`, `wss://nos.lol`, `wss://relay.primal.net` and `wss://nostr.mom`. To override them, turn off automatic backup, set **Nostr relay** to one secure WSS address and enable backup again. The relay must accept NIP-78 kind 30078 without authentication. Use the same selection on the receiver. QR codes never change the destination.
- When Settings shows **sync needed**, check the device clock, storage and network and choose **Sync with Nostr**. The acknowledgment count is a receipt, not a retention guarantee. Disabling backup clears queued work. Uploads already sent may remain available.
- **One-way transfer** — On a restored phone use **Fetch updates** on iOS or **Sync with Nostr** on Android. Only new credentials are added. Conflicting IDs stop the operation. Keys created on a restored phone stay local. If the original device is lost, this preview cannot promote a receiver to publisher. Original iPhones still publish manually.
- Relay operators can observe IP address, public key, timing and size. The signed ciphertext may remain publicly available indefinitely. Relays can drop or replay snapshots or impose smaller limits than the app’s 1 MiB cap. Always check the receiving device. There is no deletion propagation or guaranteed recovery.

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

The 🔐 app icon uses [Google Noto Emoji](notices/Noto-Emoji.txt).
