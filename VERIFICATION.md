# Verification record

## Android 0.1.5 and one-way updates

- Release APK built from [2654a74](https://github.com/eminogrande/passkey-manager/commit/2654a74). Android version code 6, same signing certificate as 0.1.4. APK Signature Scheme v3 and 16 KiB alignment verified. The APK contains neither the public demo assets nor the synthetic test activity.
- The previous domain exception is gone. The [offline browser tests](tests/nuri.mjs) create a random parent domain on each run, enroll on one subdomain and authenticate on another without extensions. They also check PRF creation and reuse, allow lists, signatures and separation of FileKey and Nuri. Both directions passed with the APK’s ARM64 engine under QEMU and the iOS Swift bridge on Linux. Go tests cover private suffixes, wildcard rules and exceptions. The Android package and certificate checks passed. Host tests do not exercise live browser delivery.
- The published Nuri wallet module tested in 0.1.4 passed again against the new engine with seven independently verified signatures. FileKey’s upstream code decrypted both 131,091-byte files after a loopback TLS transfer and rejected modified data. No wallet was opened and no real files or funds were used.
- [Multi-relay tests](tests/multirelay.py) passed with either platform as the original publisher. Tests used local TLS servers, four acknowledgments with one unavailable relay, duplicate, stale and divergent snapshots, four stable PRF values, rejection of conflicting IDs, complete outage and rejection of reversed roles. Public relay acceptance and retention are unverified. A successful fetch means at least one authenticated snapshot was available. It cannot establish freshness or completeness.
- Go race tests, vet and the native C bridge checks passed. See the [hosted Apple build](https://github.com/eminogrande/passkey-manager/actions/runs/49148808606) for the unsigned device build and simulator check. No physical iPhone, live Safari or TestFlight upload is covered here.

## Android 0.1.4 and the two web clients

- On AOSP Android 14, the in-place 0.1.4 update retained the test vault and preferred provider. The installed APK digest matched the public download. Instrumentation intercepted the two normal launch intents and the two diagnostic intents before browser delivery. Brave Stable was targeted at `https://filekey.app/web/` or `https://app.nuri.com/` as selected. Both Nuri routes showed the empty-wallet warning. Selecting uninstalled Vanadium failed without dispatch.
- The [iOS check](https://github.com/eminogrande/passkey-manager/actions/runs/49145065261) passed on the simulator and compiled the unsigned device Release configuration. Upload was skipped. These checks do not include live Safari or TestFlight.
- The APK has the same signing certificate as 0.1.3 and a higher version code. Signature, alignment, pinned browser/signer combinations, origin checks, Go race tests, vet and C bridge checks passed.
- Nuri's web wallet runs at `https://app.nuri.com` and requests `nuri.com`. The old engine rejected that pairing. The new Android and Go checks allow it while rejecting sibling hosts, nested subdomains, nondefault ports, lookalikes and wrong origins. The authenticator hashes the requested RP ID while signatures use the client data hash supplied by the browser.
- In a local test, the passkey helper from the [published Nuri web client](https://app.nuri.com/) (bundle index-7ecdaf89b39a70e61e27350bfa669051.js, module 1036) used a simulated browser credential interface backed by the APK's arm64 engine under QEMU. Registration with a PRF result and registration followed by a fallback PRF assertion both passed. Seven signatures were independently verified. No account was opened, wallet connected, or transaction submitted.
- [Offline request tests](tests/nuri.mjs) exercised separate Nuri and FileKey credentials in the same encrypted vault. Recovery, PRF values, signature checks and site isolation passed in both directions between the Android arm64 engine and the iOS Swift bridge compiled for Linux. FileKey's upstream code also decrypted both 131,091-byte test files through that bridge after transfer through a local TLS Nostr relay.
- Live browser PRF forwarding, a real RestlessOS phone, Safari and Nuri's server acceptance are outside these checks. This prototype is unsuitable for protecting funds.

## Android 0.1.3 and RestlessOS

Android 0.1.3 retains Brave Stable and adds Vanadium. The browser trust test accepted all three known package and signer pairs from [the official list](https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json) and rejected all cross-pair combinations. The APK signature and 16 KiB alignment were verified. The phone test must establish whether the installed browser sends Android a request and a usable PRF extension. Stock AOSP is a different environment from RestlessOS.

### Google-free Android browser check

- The signed 0.1.3 APK was installed over the previous build on AOSP 14 x86_64. Its installed hash matched the public download. The vault and preferred provider survived. The browser check presented Brave, Vanadium and Chrome. The Android 14 provider-status API gave a generic fallback message even though system settings confirmed the provider was enabled.
- The [official Brave Stable 1.101.63](https://github.com/brave/brave-browser/releases/tag/v1.101.63) x64 package matched both the release SHA-256 and pinned signing certificate. On that same emulator without Google Play services, the [localhost test](tests/README.md#isolate-android-browser-routing) reported a secure context, PublicKeyCredential support and PRF capability. Brave rejected registration with NotSupportedError immediately both with and without PRF. Neither attempt opened the picker or produced a create call in Credential Manager logs.
- The [Chromium revision used by that release](https://chromium.googlesource.com/chromium/src/+/159.0.8154.59/components/webauthn/android/java/src/org/chromium/components/webauthn/AuthenticatorImpl.java#374) checks for a credential backend before registration. Missing Play services is consistent with the result. The emulator could not access live FileKey, and these results do not establish the behavior of a particular RestlessOS build or Vanadium installation.

## Android 0.1.2 and Brave

- On Android 14 AOSP, Passkey Manager 0.1 was enabled and preferred. A separate test client issued a FileKey-shaped registration request. In demo mode, Android returned TYPE_NO_CREATE_OPTIONS without showing a picker. A provider timeout was also logged during this slow emulator run. Independently, the provider source offers no creation entry without a private vault.
- After exiting demo and completing device verification, the app reported Vault created. Repeating the request opened the system passkey creation sheet with Passkey Manager listed. Continuing opened the provider, which rejected the test app as an untrusted browser. This tests the Android picker boundary, not Brave or Chrome.
- The 0.1.2 update installed over the original APK. The installed digest matched the build, the private vault was still present and Android retained the preferred provider. The home screen offered Open FileKey in Brave and Check browser handoff.
- The host-side browser trust test accepted the exact release package and signer pairs from the Google allowlist. Crossed signers, Brave Beta, Nightly, a lookalike package and a wrong signer were rejected. No live Brave session on RestlessOS has been verified.
- Both jobs on the [main iOS run](https://github.com/eminogrande/passkey-manager/actions/runs/49141993839) passed. Signing and upload were skipped on push as designed.

## Android 0.1.1 and iOS test builds

- The Android 0.1.1 APK has the same application ID and certificate as 0.1, a higher version code and verified signature and alignment. Its opt-in Chrome check reports the latest passkey creation stage in memory. It cannot force Chrome or Play Services to dispatch requests.
- The FileKey reference run with the Android 0.1.1 arm64 engine under QEMU and the iOS Swift bridge compiled for Linux passed both 131,091-byte decryption comparisons through a loopback TLS Nostr relay. See [reproduction notes](tests/README.md#exercise-the-ios-swift-bridge-on-the-receiving-side).
- The hosted [iOS simulator run](https://github.com/eminogrande/passkey-manager/actions/runs/49140912159/job/151165367377) installed the debug app and extension. Its smoke check restored a signed Android 0.1.0 demo PKV through a local TLS relay, verified the recovered bytes and sample digest, and reproduced the FileKey PRF fingerprint. The [unsigned device release build](https://github.com/eminogrande/passkey-manager/actions/runs/49141629079/job/151167675927) compiled both targets.
- The Linux App Store Connect helper passed mocked certificate, profile and retry tests. The live Apple account, signing, upload, system credential prompts, protected storage, Safari registration and real two-phone exchange still need verification. [Setup and real-device checklist](ios/README.md).

## Original Android 0.1.0 verification

Scope is a disposable Android 14+ prototype. The release APK is signed with a development certificate. The source bundle excludes the private signing key and the internal test APK.

## Passed

- Android build tools verified the APK signature and alignment. Package name is app.passkey.manager. The ARM64 and x86-64 native executables extracted from the APK matched the tested binaries.
- Android 14 AOSP x86-64 emulator installed the signed APK. The on-device base.apk SHA-256 matched the supplied file. Android Package Manager discovered the provider with the credential-service binding permission.
- The installed app launched on the emulator. An instrumentation test selected the demo and independently triggered its PRF check inside the app sandbox. A separate Android Runtime harness loaded the APK's actual DEX and assets, called its Java-to-Go bridge with a test context and checked the demo PRF fingerprint. The bridge rejected create, import, recovery, backup and restore operations in demo mode.
- Go tests passed for all three packages. The tests include the W3C WebAuthn PRF reference vector, credential selection, ES256 signature verification, import, origin checks, wrong-key and tamper handling, all 19 BIP-340 vectors, and fragmented WebSocket messages over local TLS. Go vet passed. The two cryptographic packages also passed race tests.
- The [FileKey integration harness](tests/README.md) used upstream web and cryptographic code from commit 697e968230f87b921cf1d857184bd83ad5642806. The browser credential boundary was connected to Go via a JSON pipe. The token on the first side ran under ARM64 user-mode emulation. The second one ran on Android 14 x86-64 via adb shell.
- An encrypted PKV traveled between them through a temporary local TLS WebSocket relay using NIP-01 and NIP-78. A new process recovered the same public identity and PRF with the recovery key. Both personal and shared 131,091-byte files decrypted byte for byte. The harness independently verified four assertions. Wrong-key and tampering tests passed. The bundled demo also decrypted to the expected text.
- Synthetic CXF with HMAC seeds preserved decryption. Removing the seeds made FileKey reject the credential as expected.

## Android UI limits

The instrumented credential-provider build used a same-package test client. Android showed the passkey entry in its native credential picker, opened the app consent prompt and reported successful PIN verification. The test reached the app’s account choice. Android System UI then became unresponsive, and the test did not verify a returned assertion in that client. The final build skips a second account choice for the one public fixture. It still requires consent and phone verification. The final shortened UI path and the file save picker remain unverified end to end. Normal vault creation and import were verified in the cryptographic core, not through Android Keystore on a physical device.

The Google Play system image included Chrome 113. I did not complete live filekey.app interaction in a modern Android browser. The integration test ran the site's open-source implementation with the browser credential boundary simulated. The FileKey tests, separate Android runtime tests and native picker test establish different parts of the path.

## Security review

A separate GPT-6.3 Astra agent reviewed the implementation. The resulting changes check durable vault writes, reject damaged or missing ciphertext, keep the public demo out of normal restores, bind the demo state to the consent prompt, suppress PRF-less FileKey entries, reject stale selectors and parse bounded CXF in Go. This review cannot certify safety. Variable-time Nostr signing, managed-memory copies of secrets, relay rollback and incomplete platform testing preclude real secrets.

## Test boundaries

The ARM64 checks used emulation. A physical phone, a live Google Password Manager export, and a public Nostr relay were not tested. The emulator's OS watchdog restarted the Android framework during initial startup with software CPU emulation. The watchdog timeout was extended on the disposable AOSP emulator only. The app does not change this setting.
