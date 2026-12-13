# Passkey Manager for iPhone and iPad

**iOS 18 or later · Test accounts and disposable files only.** The app and AutoFill extension share the Android Go engine, PKV format, PRF handling and Nostr identity. No Swift packages, Go modules from third parties, CocoaPods, Fastlane or third-party GitHub Actions are required. Apple frameworks and the Go runtime are part of the build.

[Hosted builds](https://github.com/eminogrande/passkey-manager/actions/workflows/ios.yml) · [Apple Developer](https://developer.apple.com/account/resources/identifiers/list) · [App Store Connect](https://appstoreconnect.apple.com/apps) · [TestFlight](https://testflight.apple.com/)

## Direct USB install from your Mac

Use **this** route for a connected iPhone on iOS 18+. No full Xcode, GitHub login, App Store listing, TestFlight or Mac preview is needed. Use a trusted Mac with Homebrew and Apple's Command Line Tools. If you already have the latest checkout, run the first and last commands in it.

```sh
brew install ideviceinstaller libimobiledevice openssl@3 go
git clone --depth 1 https://github.com/eminogrande/passkey-manager.git pm-phone
cd pm-phone
./ios/usb
```

1. Unlock the iPhone, connect it by USB and tap **Trust**. Disconnect other iPhones and iPads. The script checks the device and verifies the public [unsigned iOS build](https://github.com/eminogrande/passkey-manager/releases/tag/iphone-49158209061) by SHA-256. That archive alone cannot be installed.
2. The script opens [App Store Connect → Users and Access → Integrations](https://appstoreconnect.apple.com/access/integrations/api). Use a team API key with distribution provisioning access (Admin). An Account Holder may first need to enable API access. Download the original `AuthKey_<ID>.p8` once to Downloads and enter only the Issuer ID and Key ID locally. Secure the original. The account must have permission to register devices, IDs, certificates and profiles. Never send keys or passwords in chat.
3. Confirm registration of the app and provider identifiers. In [Apple Developer → Identifiers](https://developer.apple.com/account/resources/identifiers/list), select App Groups and create `group.app.eminogrande.passkeymanager` if missing. Under App IDs, select **App Groups → Configure** and save that group for **both** `app.eminogrande.passkeymanager` and `app.eminogrande.passkeymanager.provider`.
4. Confirm registration of the attached phone. Apple limits annual device registrations and active distribution certificates. The installer uses an existing matching certificate in the private signing directory or creates one and requests two device-specific profiles. It signs the extension first, signs the app and asks before USB installation. If iOS requires Developer Mode, follow the device prompt in Settings → Privacy & Security and restart.
5. Enable **Passkey Manager** in **Settings → General → AutoFill & Passwords**. Follow the [two-device test](#two-device-acceptance-test). This USB preview supports Android recovery QR and Safari. The separate Apple Passwords master-recovery feature requires a custom associated-domain build.

For this phone run `./ios/usb` again to reuse the signing assets. Protect `~/.config/pm-apple` and keep it outside the checkout. It contains the signing key, password, provisioning key, profiles and a private `PasskeyManager-USB.ipa` with your device ID. It is shared with the TestFlight configuration. The script has no GitHub write access requirement and sends device registration only to Apple. It will stop on a different phone, an expired profile or a mismatch. No other certificates are revoked.

## First run on your Mac

Use **Terminal** with Homebrew already installed. The Mac opens Apple and GitHub pages for you. Xcode runs on GitHub.

```sh
brew install gh go openssl@3
git clone https://github.com/eminogrande/passkey-manager.git
cd passkey-manager
./ios/pm setup
```

For the optional Apple Passwords recovery feature, use the [domain setup](#apple-passwords-recovery) below for the last command. You can also add it later. The base build supports Android QR restore and Safari without an unlock domain.

## Quick start from Linux

Use Git, [GitHub CLI](https://cli.github.com/), Bash, Go 1.25+ and OpenSSL 3. You need an Apple Developer membership, access to Certificates, Identifiers & Profiles, and a GitHub login that can manage environments and Actions secrets in `eminogrande/passkey-manager`.

```sh
gh auth login
git clone https://github.com/eminogrande/passkey-manager.git
cd passkey-manager
./ios/pm setup
```

The wizard checks or creates a **main-only** GitHub environment named `testflight`. If GitHub returns 403, check that your own GitHub CLI login can manage that repository’s environments, variables and secrets. No Apple credentials are needed for this check.

1. At the prompt, open [Apple’s API keys page](https://appstoreconnect.apple.com/access/integrations/api). Download two **team** keys into `~/Downloads` with the original `AuthKey_<ID>.p8` names. Use an Admin provisioning key and a separate Developer upload key. Enter the [Team ID](https://developer.apple.com/account/), Issuer UUID and the two key IDs locally. Do not paste private keys into a terminal or chat.
2. The wizard copies the keys into the private directory `~/.config/pm-apple` and registers the app and extension IDs. Secure the originals in Downloads. In [Apple Developer](https://developer.apple.com/account/resources/identifiers/list), create the printed App Group and assign it to **both** IDs. In [App Store Connect](https://appstoreconnect.apple.com/apps), create the iOS app using the **base** ID.
3. Return to the terminal. Confirm signing, then confirm GitHub configuration and the upload. The provisioning key stays local. The wizard puts the upload key and distribution signing material into the restricted GitHub environment. The hosted Mac runs the checks, signs the app and extension, and exports the archive directly to App Store Connect. The public repository never gets an IPA or signing files.
4. After processing, open **App Store Connect → your app → TestFlight**. Complete export compliance, create an internal group, add your account and the build, and enable automatic distribution for future builds if desired. Install [TestFlight](https://apps.apple.com/app/testflight/id899247664) on the iPhone and accept the invitation. Then follow the [pairing test](#two-device-acceptance-test).

Run `./ios/pm setup` again to resume. After registration, it reads the nonsecret IDs from `~/.config/pm-apple/setup.ids`. To use a different bundle ID, set `PM_BUNDLE` before the first run. The default is `app.eminogrande.passkeymanager`. Keep the private directory outside the checkout. Review the code on `main` before granting signing access.

## Deploy from a Pi, VPS or Linux

Once provisioned you only need GitHub CLI and permission to dispatch Actions. Use a trusted machine. You can also run the **iOS** workflow on **main** with TestFlight checked in GitHub Actions.

```sh
gh auth login
gh workflow run ios.yml -R eminogrande/passkey-manager --ref main -f testflight=true
```

Keep the private signing directory on the setup machine and an encrypted offline backup. It contains both API keys, the distribution certificate with its private key in `distribution.p12`, its password and profiles. The same directory format works on macOS and Linux. A trusted replacement setup machine can resume with an intact private copy outside the checkout (owned by you, permissions 0700). Keep these secrets off a VPS used only to trigger builds. Apple certificates and profiles expire. Review signing access, protect main and consider a required reviewer on the GitHub environment.

## Apple Passwords recovery

Use a dedicated hostname you control, with no untrusted content or delegated subdomains. This domain can request your recovery PRF. It does not restrict which websites can use the credential provider.

1. Set the hostname on the setup command, replacing the example with your own. `PM_UNLOCK_DOMAIN=keys.example.org ./ios/pm setup`
2. When prompted, serve **only** the generated `apple-app-site-association` file at `https://keys.example.org/.well-known/apple-app-site-association` with HTTP 200 and `Content-Type: application/json`, without redirects. Never serve the signing directory. The build checks for this app alone under `webcredentials.apps` and requests Associated Domains only for the host app. Keep the hostname stable. Apple's CDN can take time to update.
3. Install the signed build. Restore the Android QR as described below. Unlock the vault and choose **Recovery passkeys → Add recovery passkey**. Pick **Apple Passwords** for both system prompts. Save the encrypted JSON file in Files. Its label matches the new passkey. Repeat for additional independent passkeys.
4. Choose **Check a saved file** and verify each pair. On a fresh install choose **Restore from Nostr → Use recovery file and passkey**, open your own file, approve the matching passkey, confirm relay selection and restore. Check the Nostr public key and decrypt the test file. Keep the original device and recovery key until you have verified recovery.

Each file contains a credential ID, RP, random salt and authenticated ciphertext. The app derives a separate AES-256-GCM wrapping key from each passkey PRF with HKDF-SHA256. It wraps the existing 32-byte master, preserving the vault, site passkeys and Nostr identity. No recovery file or PRF goes to the relay. Losing the file makes its passkey insufficient. Cancelling setup can leave an unused passkey in Passwords. Keep every file private. Deleting one copy cannot revoke other copies. This is an alternate way to restore backups on iOS. Normal unlock still uses device authentication. Hardware security keys and Android recovery-file import are outside this test.

## Routine builds

```sh
./ios/pm test       # simulator and unsigned device checks
./ios/pm flight     # check, sign and submit to internal TestFlight
./ios/pm status     # show recent hosted runs
```

Both build commands use the committed **main** branch. Apple’s SDK and Xcode run on GitHub-hosted macOS. You need no local Mac, Xcode install or device UDID. The upload job runs only on a manual dispatch from main with TestFlight selected, after both checks pass. Apple processes the build separately.

## One-time setup from Linux

The following individual commands are an alternative to the [guided setup](#quick-start-from-linux).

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

The simulator job tests the Go engine, compiles both Swift targets, installs the app and extension, and starts a debug-only test mode. A temporary local TLS relay replays the signed [public Android event](../tests/demo/android-public-event.json) captured from the published 0.1.0 APK's arm64 engine. The simulator exercises two synthetic PRFs, wrong keys, tampering, a fixed cryptographic test vector and a recovery file round trip before using the recovered test master. The app verifies the signature and encrypted PKV, compares the recovered bytes with the bundled demo, checks the sample file digest and recomputes the exact FileKey PRF fingerprint. The workflow also compiles the device Release configuration. The Linux signing helper has mocked API tests via `go test ./ios/ci/apple`.

The simulator test bypasses the real credential picker, App Group, Keychain and device authentication. On iOS, the system supplies the relying-party ID and client data hash. The browser may allow subdomains for that RP. The extension does not independently receive the browser origin or publish account labels to the system identity index. The host and extension use the same App Group, a device-only Keychain item gated on user presence, and file protection. Verify those controls, Safari PRF delivery, live relay retention and end-to-end decryption on real test devices before drawing conclusions.
