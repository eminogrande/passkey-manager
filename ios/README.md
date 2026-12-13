# Passkey Manager for iPhone and iPad

**iOS 18 or later · Test accounts and disposable files only.** The app and AutoFill extension share the Android Go engine, PKV format, PRF handling and Nostr identity. No Swift packages, Go modules from third parties, CocoaPods, Fastlane or third-party GitHub Actions are required. Apple frameworks and the Go runtime are part of the build.

[Hosted builds](https://github.com/eminogrande/passkey-manager/actions/workflows/ios.yml) · [Apple Developer](https://developer.apple.com/account/resources/identifiers/list) · [App Store Connect](https://appstoreconnect.apple.com/apps) · [TestFlight](https://testflight.apple.com/)

## Routine builds

From Linux with Git and an authenticated [GitHub CLI](https://cli.github.com/), after the one-time setup below:

```sh
git clone https://github.com/eminogrande/passkey-manager.git
cd passkey-manager
./ios/pm test       # simulator and unsigned device build, no Apple credentials
./ios/pm flight     # repeat the checks, sign and upload an internal TestFlight build
./ios/pm status     # show recent workflow runs
```

Both commands dispatch the committed **main** branch. Local edits are not uploaded. Push reviewed changes first. The workflow runs Apple's SDK and Xcode command-line tools on GitHub-hosted macOS. You do not need a Mac, Xcode, an attached iPhone or a registered device UDID to build. The upload job uses a fresh runner. It runs only after a manual dispatch from main with the TestFlight option enabled. The build number includes the workflow run number and attempt.

## One-time setup from Linux

Use an Apple Developer Program team with current agreements, App Store Connect access and permission to manage Certificates, Identifiers & Profiles. Use a GitHub admin login for `eminogrande/passkey-manager`. Review the checkout before giving a public repository access to any signing assets. Protect main and restrict who can approve changes to the workflow and build scripts. **Protect the entire private directory.** It contains the signing key and password together. Never commit, paste, or attach these files to issues or chats.

1. Install Bash, Git, GitHub CLI, Go 1.25+ and OpenSSL 3 on Linux. Run `gh auth login` for github.com. In [Users and Access → Integrations](https://appstoreconnect.apple.com/access/integrations/api), request App Store Connect API access if needed. Create a **team** API key with access to provision Apple Distribution certificates (typically Admin). Download the single-use .p8 file. Record the Key ID, Issuer ID and the **Team ID** from [Membership details](https://developer.apple.com/account/). They are distinct. Account Holder authorization may be required. Do not give the workflow your provisioning key.

2. From the cloned repository, in one shell, substitute your actual IDs. Pick a unique bundle identifier you control if the default is unavailable. Keep the identifier unchanged after provisioning.

```sh
umask 077
export PM_KEYS="$HOME/.config/pm-apple"
mkdir -p -m 700 "$PM_KEYS"
export PM_TEAM='YOUR_TEAM_ID'
export PM_BUNDLE='app.eminogrande.passkeymanager'
export ASC_ISSUER='YOUR_TEAM_ISSUER_UUID'
export ASC_KEY_ID='YOUR_PROVISIONING_KEY_ID'
mv "$HOME/Downloads/AuthKey_${ASC_KEY_ID}.p8" "$PM_KEYS/"
./ios/pm ids
```

This registers the app and `$PM_BUNDLE.provider` if missing and enables **App Groups** and **AutoFill Credential Provider** on both explicit IDs. It only adds capabilities to the exact IDs you specified. If Apple requires manual setup, use [Identifiers](https://developer.apple.com/account/resources/identifiers/list) to set the same values.

3. Complete the Apple website steps. Apple's public [App Store Connect API](https://developer.apple.com/documentation/appstoreconnectapi) has no create-app endpoint or App Group assignment endpoint in the specification checked for this project.
   - Under Identifiers, select App Groups and register `group.app.eminogrande.passkeymanager` (or `group.$PM_BUNDLE`). Edit **both** app IDs, configure App Groups, select the same group and save. Verify AutoFill Credential Provider is enabled on both.
   - In [Apps](https://appstoreconnect.apple.com/apps), choose **+ → New App → iOS**. Use the base bundle ID, a unique app name, language and SKU such as `pm-ios-test-01`. The extension needs no separate app listing. An existing matching app can be reused.

4. Generate the signing assets **after** group assignment. This consumes one Apple Distribution certificate slot for a new setup, creates two App Store profiles and keeps the private key on your machine. It never revokes existing certificates. If the team has reached its limit, ask the team administrator to supply matching assets instead.

```sh
./ios/pm signing
```

The helper supports interrupted runs with the same directory. Keep an encrypted offline backup. If you already have matching signing assets, you can skip the provisioning API steps and place `distribution.p12` (Apple Distribution certificate and private key), `password.txt` (one line), `app.mobileprovision` and `provider.mobileprovision` in that directory. Use two App Store Connect distribution profiles, one per target, containing the same certificate. For renewals use fresh matching assets and run configure again.

5. Create a **separate Developer-role team API key** for uploads on the same team. Keep the Admin key local. Store the upload .p8 using its own Key ID, then configure GitHub and launch the first upload.

```sh
export ASC_UPLOAD_KEY_ID='YOUR_UPLOAD_KEY_ID'
mv "$HOME/Downloads/AuthKey_${ASC_UPLOAD_KEY_ID}.p8" "$PM_KEYS/"
./ios/pm configure
./ios/pm flight
./ios/pm status
```

Configure creates a GitHub environment called [testflight](https://github.com/eminogrande/passkey-manager/settings/environments) restricted to branch main, or checks that an existing environment allows only that branch. It sets or replaces environment variables PM_TEAM, PM_BUNDLE, ASC_KEY_ID and ASC_ISSUER, and encrypted GitHub environment secrets ASC_P8, PM_P12, PM_PASSWORD, PM_APP_PROFILE and PM_PROVIDER_PROFILE. It sends only the selected upload key and signing assets. GitHub runners with environment access can use them. For additional protection add a required reviewer in GitHub's environment settings. Never enable debug logging on signing jobs.

6. After a successful upload, open **App Store Connect → your app → TestFlight**. Allow Apple to process it. Answer the export compliance questions based on this app's Go cryptography and encrypted backup features. The project makes no assumption about encryption exemptions. Resolve any missing compliance or agreement notices. Create an internal test group, add your own App Store Connect account and add the build. Enable automatic distribution for subsequent eligible builds if desired. Install Apple's TestFlight app on your iPhone, accept the invitation and install Passkey Manager. These builds are for **internal testers only**. There is no App Store release or external beta submission.

## Two-device acceptance test

1. On the original Android phone, create a disposable passkey on [FileKey](https://filekey.app/web/) and encrypt a test file. In the gear, choose **Auto backup → Back up and enable**. Wait for at least one relay acknowledgment.
2. On a fresh iPhone installation, enable a passcode and turn on Passkey Manager in **Settings → General → AutoFill & Passwords**. Choose **Restore from Nostr → Scan recovery QR** before creating a vault. Approve camera access.
3. On Android choose **Show recovery key** and unlock. Scan the QR inside Passkey Manager on the iPhone within 60 seconds. Choose **Show text** for manual entry if needed. Never send the QR or key. Anyone with it can recover the vault and sign backups.
4. The QR contains only the key. Leave the relay blank for the four defaults or enter the same custom relay used on Android. Confirm restore and authenticate. Check the passkeys, then use Safari to decrypt the Android file. Encrypt a second file with the same key on iOS and open it on Android.
5. Save another disposable passkey on Android. After the original phone reports an acknowledgment, choose **Fetch updates** in the unlocked iPhone vault. Check the added passkey and repeat decryption. Receiver-created keys stay local. For the reverse roles start with **Create test vault** on iPhone, use **Back up to Nostr** manually and restore with the text key on a fresh Android test profile.

The encrypted snapshots are one-way. Relays can retain, withhold or replay data. Keep the original device and record the recovery key offline. Never use real credentials, funds or irreplaceable files.

## What the automated checks cover

The simulator job tests the Go engine, compiles both Swift targets, installs the app and extension, and starts a debug-only test mode. A temporary local TLS relay replays the signed [public Android event](../tests/demo/android-public-event.json) captured from the published 0.1.0 APK's arm64 engine. The app verifies the signature and encrypted PKV, compares the recovered bytes with the bundled demo, checks the sample file digest and recomputes the exact FileKey PRF fingerprint. The workflow also compiles the device Release configuration. The Linux signing helper has mocked API tests via `go test ./ios/ci/apple`.

The simulator test bypasses the real credential picker, App Group, Keychain and device authentication. On iOS, the system supplies the relying-party ID and client data hash. The browser may allow subdomains for that RP. The extension does not independently receive the browser origin or publish account labels to the system identity index. The host and extension use the same App Group, a device-only Keychain item gated on user presence, and file protection. Verify those controls, Safari PRF delivery, live relay retention and end-to-end decryption on real test devices before drawing conclusions.
