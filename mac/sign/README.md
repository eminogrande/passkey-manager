# Mac AutoFill without installing Xcode

This development build requires Apple silicon and macOS 26+. The [hosted build](https://github.com/eminogrande/passkey-manager/actions/runs/49165222381) compiles the app and provider. The installer checks the download digest and signs both locally with macOS tools. The GitHub runner never receives Apple credentials.

### One-time Apple setup

Your company team works. If you lack permission, ask its Apple Developer administrator to register your Mac and create the two development profiles below for **your Apple Development certificate**. They can also sign the app on their Mac with their own certificate and include your Mac in both profiles. Never send anyone your private key or recovery QR.

* Find the **Provisioning UDID** in System Information → Hardware.
* If needed, in Keychain Access → Certificate Assistant → Request a Certificate From a Certificate Authority, save a certificate request to disk. Use the request for an **Apple Development** certificate at [Certificates, Identifiers & Profiles](https://developer.apple.com/account/resources/certificates/list), then open the returned certificate on the same Mac. The private key stays in that Mac's login Keychain.
* Use explicit Mac app IDs with **AutoFill Credential Provider** on both. The shared App Group and Keychain access group use `TEAMID.app.eminogrande.passkeymanager.mac.vault` with your ten-character team ID. Both profiles must allow the shared Keychain group. Use the Mac team-prefixed App Group format.
* Create **macOS App Development** profiles with the same signing certificate and registered Mac. Save both in Downloads with these names.

| Bundle ID | Filename |
| --- | --- |
| `app.eminogrande.passkeymanager.mac` | `PM-App.provisionprofile` |
| `app.eminogrande.passkeymanager.mac.provider` | `PM-Provider.provisionprofile` |

### Install

Quit any existing Passkey Manager app and eject the preview DMG. Download the [source ZIP](https://github.com/eminogrande/passkey-manager/archive/refs/heads/main.zip) and open it in Downloads. In Terminal, run

```sh
cd ~/Downloads/passkey-manager-main
bash mac/sign/local.sh
```

Approve signing in Keychain if prompted. Follow the [Mac AutoFill test](../../README.md#native-mac-autofill). The app will say **MAC AUTOFILL**. The standalone preview is separate. Keep the Android vault and the recovery key until you verify decryption.

If Apple blocks the app or the provider is missing, check the team, device, certificate and capabilities on **both** profiles. Keep Gatekeeper enabled. This build has no notarization or production security review.
