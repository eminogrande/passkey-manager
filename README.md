# Passkey Manager

This Android and iOS proof of concept is for disposable test accounts and files only. Both apps contain a public FileKey test credential. Anyone with the APK can reproduce its encryption identity. Private test vaults use a separate, randomly generated passkey.

[iOS and TestFlight setup from Linux](ios/README.md) · [Hosted iOS checks](https://github.com/eminogrande/passkey-manager/actions/workflows/ios.yml)

[Download the Android test APK](https://raw.githubusercontent.com/eminogrande/passkey-manager/main/downloads/v0.1.4/PasskeyManager.apk) · [SHA-256](https://raw.githubusercontent.com/eminogrande/passkey-manager/main/downloads/v0.1.4/SHA256SUMS) · [Build instructions](#build-and-verification) · [Test results and known limits](VERIFICATION.md)

For iOS 18 and later, follow the [iPhone setup and two-device test](ios/README.md#two-device-acceptance-test). Transfer is a manual Nostr backup and restore with one writer.

## Use FileKey and Nuri in the browser

The websites open in an external browser. Passkey Manager supplies separate passkeys through the system credential picker. **Test only. Never use this prototype for a funded wallet, a real account or your only copy of an encrypted file.**

1. Install 0.1.4 over the previous APK and enable Passkey Manager as an Android credential provider. Keep your existing private vault, or select **Exit demo → Create test vault** if you only tried the public demo. Restore an existing backup instead of creating a vault when transferring devices.
2. On **Vault locked**, choose **Open FileKey** or **Open Nuri**, then choose a browser. On Android 15+ RestlessOS without Play services, try Vanadium from Apps. You can keep Brave as your default. No Chrome installation is required.
3. In [FileKey](https://filekey.app/web/), use a disposable test passkey to encrypt and reopen a sample file. In [Nuri](https://app.nuri.com/), use only a separate empty test wallet and check that the browser can save and use the credential. Confirm the displayed site and domain before approving each prompt. A FileKey passkey cannot sign in to Nuri.
4. If the picker does not appear, select **Check browser handoff → FileKey** or **Nuri**, then your browser. Retry once and return to the app within two minutes. Check the separate Create and Use results. No request means this provider saw no call during the check.

The offline tests cover both sites' request formats, PRF continuity and credential isolation. Live browser handoff on RestlessOS and direct Google Password Manager transfer remain unverified.

## Try the same passkey on Android

1. Install the signed APK on a 64-bit Android 14 or newer phone with a screen lock and a supported browser. Select **Try the FileKey demo**, then **Check demo passkey**. Confirm with your phone. The check compares the PRF fingerprint with the one used for the sample.
2. Tap **Save encrypted sample** and save `demo.txt.filekey`. Tap **Enable in Android settings** and enable Passkey Manager as a credential provider. On some devices this is under Passwords, passkeys and accounts. Leave other providers installed.
3. Tap **Open FileKey**, then choose Brave, Vanadium or Chrome. If asked, unlock an existing passkey. Choose Passkey Manager, approve the public demo request and verify with your screen lock. Select the encrypted sample in FileKey and decrypt it. The expected text includes “The same passkey opened this file.”
4. Tap **Exit demo** in Passkey Manager before creating your own test vault. The demo blocks creating credentials, importing, backup, and access outside the exact FileKey origin. A website could still use the demo PRF to encrypt other files, so only open the public sample in this mode.

If the app check passes but the website fails, first check the selected credential provider and browser version. The app check tests the bundled PRF calculation. Live website integration also needs Android's credential picker and the browser to transport WebAuthn PRF. Disable the test provider after testing.

## Brave and Vanadium on RestlessOS

Install the APK as an update in the same profile as Brave Stable. The provider uses Android 14+ system APIs and needs no Chrome installation or Google libraries. It verifies the stable browser package and release certificate against the [Google privileged browser list](https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json) before accepting an HTTPS origin. The supported packages are Brave Stable, Vanadium and Chrome Stable. Beta, Nightly and unofficial builds are excluded.

For a profile without Google Play services, **Check browser handoff → FileKey → Brave** lets you test Brave directly. [Chromium can stop WebAuthn before asking Android](https://chromium.googlesource.com/chromium/src/+/159.0.8154.59/components/webauthn/android/java/src/org/chromium/components/webauthn/AuthenticatorImpl.java#374). If the app reports no request, the Google-free route to test on Android 15+ is **Vanadium**. The [RestlessOS project](https://github.com/cawilliamson/treble_restlessos#browsers-and-web-engine) says to install it from **Apps**, its built-in app store. [Vanadium explicitly supports Android Credential Manager without Google Play services](https://github.com/GrapheneOS/Vanadium/blob/main/patches/0245-Always-allow-platform-CredentialManager-calls-for-An.patch). Open FileKey in Vanadium from the manager. You can leave Brave as your default browser.

On a stock Android 14 emulator without Play services, the Android picker opened for a synthetic client. Brave 1.101.63 rejected a [local creation probe](tests/README.md#isolate-android-browser-routing) with NotSupportedError before the picker, with and without PRF. Brave on RestlessOS remains a physical-device test. The provider cannot force a browser to send a WebAuthn request to the Android system or to forward PRF. The app checks the browser signer when launching a site and again when Android opens the selected credential entry. A failure before the picker requires a separate routing check.

## If a browser request fails before a picker appears

- Version 0.1.4 accepts Brave Stable and Vanadium and is an in-place update for earlier published APKs. Keep your existing app data. Never uninstall an app holding your only vault.
- If the home screen says **FileKey demo**, choose **Unlock** on FileKey to use the public sample. To create a new passkey, tap **Exit demo → Create test vault**. If you want to recover an existing backup, use **Restore from Nostr** instead. Android gets a save option only once a private vault exists.
- From **Vault locked**, check the provider in Android settings. In **Check browser handoff**, select the website, then **Brave**, **Vanadium** or **Chrome**. Try creating or using a disposable passkey and switch back within two minutes. The check keeps the last stage of each operation in memory. A process restart clears the check. Keep other apps idle so an unrelated save request cannot affect the result.
- If no request arrived, verify the browser and provider are installed in the same Android profile, check the preferred provider and the browser’s autofill settings. Browser support varies by version, OS and availability of Play services. A browser or system routing failure may prevent the provider from opening. If the provider offered an entry, check for other save options in the Android sheet.
- Share only the diagnostic sentence, phone model, Android version, browser version and exact website error. Never share recovery keys, account names, or vault files.

## Try a fresh vault and Nostr recovery

- On device A, create a test vault, verify your screen lock, enable the provider and save a throwaway FileKey passkey using your selected browser. Encrypt a disposable file. Confirm you can reopen it. Reopen the manager and unlock the vault.
- Write down the **43-character recovery key** exactly, including case. Treat it as a master secret. Anyone with it can both decrypt the PKV and sign as the backup identity. The Nostr public key cannot restore a vault.
- Tap **Back up to Nostr**. Enter the complete address of a WSS relay you choose that accepts NIP-78 kind 30078 without authentication. Publication is explicit. Anyone with access to the event can copy the ciphertext and see the public key, size and timestamp. The relay sees the network address. Retention and deletion are outside the app's control.
- On a fresh installation on device B, choose **Restore from Nostr** and enter the relay and recovery key. The application checks the signature and authenticates the vault locally. Enable the provider on B and try opening the file in FileKey. Keep device A until you verify B.
- Treat this as one writer and a manually published snapshot. Publish again after changes. Concurrent writes, old signed snapshots, same-second replacements, missing data and malicious relays can cause data loss. There is no automatic sync, history, anti-rollback, or account recovery. Some relays reject large events well below this prototype's 1 MiB encrypted vault limit.

## Import

**Import test CXF file** accepts a plaintext FIDO Credential Exchange Format JSON passkey, item, account or account collection. Only use disposable fixtures. The input file still contains sensitive private key material after import. Passkeys must be ES256 with base64url PKCS#8 private key material. Preserve both original 32-byte HMAC-SHA256 seeds in `fido2Extensions.hmacCredentials`. Without them the app shows **Sign-in only** and excludes the entry from FileKey. A missing PRF secret cannot generally be regenerated from the signing key. Confirm decryption of an existing test file before retiring any source.

Direct Google Password Manager import requires the [Android transfer APIs](https://developer.android.com/identity/sign-in/credential-transfer) and additional Jetpack and Google Play services libraries. This build omits those dependencies. A Google passwords CSV cannot transfer a passkey. The tests use synthetic CXF, and Google PRF preservation is unverified.

## Security boundaries

- The Android app calls a packaged, single-operation Go executable through private pipes. Android validates the signer of the caller through framework-supplied signing information. The provider supports pinned Brave Stable, Vanadium and Chrome Stable package and signer pairs, discoverable ES256 passkeys and verified-user PRF. The RP ID must match the HTTPS host, with one explicit exception. Only the origin `https://app.nuri.com` may request the parent RP ID `nuri.com` through this exception. Android displays both values. Other Nuri subdomains cannot claim the parent RP through this policy. On iOS the system verifies the origin and gives the provider only the RP ID and client-data hash. The system may show a generic picker entry even if there are no matching accounts. Each operation requires phone verification.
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
