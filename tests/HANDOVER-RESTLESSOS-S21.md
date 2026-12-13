# Handover · RestlessOS S21, 2026-12-13

Record of what was changed on the RestlessOS phone over USB and why. Written for the next person who picks up the device testing. Nothing here needs to be redone.

## Device

| | |
|---|---|
| Model | Samsung Galaxy S21 (`SM-G991B`, device `essi`) |
| OS | RestlessOS build `2026110200`, Android 17, SDK 37 |
| Connection | USB, `adb -s R5CR701K92J` |
| Default browser | Brave (`com.brave.browser`) — unchanged |
| Passkey provider | Passkey Manager, enabled and primary — unchanged |

RestlessOS is GrapheneOS-based. It ships the GrapheneOS App Store as a privileged system app under `/system/product/priv-app/AppStore` and the Vanadium WebView, but no Vanadium browser.

## What is installed now

| Package | Version | SHA-256 | Source |
|---|---|---|---|
| `app.passkey.manager` | 0.1.6 (versionCode 7) | `d613d7fed09e4378d66b825a8feffc183f308565c82ff230539cc97917003774` | `downloads/v0.1.6`, checked against `SHA256SUMS` |
| `app.vanadium.browser` | 159.0.8154.58.0 (versionCode 815405804) | `6bc82c6c98dbf7eeff2af14feaa59b0e107b59b6a979d218f2223cc261384e8c` | `https://apps.grapheneos.org/packages/app.vanadium.browser/815405804/base.apk`, checked against the signed repo manifest |
| `app.grapheneos.apps` | 36 (versionCode 36) | `0247e7ad3f244cf7d79a00b1bc5780cbf195da6484ad6545b4940223ddb24e52` | Factory copy on the system partition, checked against the repo manifest |

All three hashes were read back from the installed APKs on the phone, not only from the downloads. The Passkey Manager update from 0.1.5 to 0.1.6 kept the enabled and primary provider choice.

## Passkey Manager

The phone received 0.1.3, 0.1.5 and 0.1.6 on the same day, each installed over the previous build with `adb install -r`. The app opened without a crash after each install. The release note for 0.1.3 asked for Vanadium to be used for the FileKey test, which is why Vanadium was installed.

The FileKey passkey test in Vanadium has **not** been run yet. That is the next open step for this device.

## App Store · why it crashed and what was done

**What happened.** The App Store offered version 37 and it was installed as an update. From then on the store closed at launch with `IllegalStateException: Required value was null` in `app.grapheneos.apps.core.PackageState`.

**Cause.** Version 37 reads the split names of every package it manages and requires them to be present (`checkNotNull(splitNames[i])` in `PackageState.kt`). RestlessOS builds its system apps without split names, so the check fails while the store is still starting. This is a mismatch between the upstream store and this ROM, not a fault in RestlessOS or in the phone. Version 36, which RestlessOS ships, does not have this check.

**Fix.** The update was removed with `adb uninstall app.grapheneos.apps`. On an updated system app this only removes the update and restores the factory copy. The store is back on version 36 and opens normally with no crash in the log.

**Guard against a repeat.** Version 36 still points at the upstream repository, which lists 37, so the store would offer it again.

- Background execution for the store is disabled (`RUN_IN_BACKGROUND` and `RUN_ANY_IN_BACKGROUND` set to `ignore`). Its periodic auto-update and update-check jobs can no longer run, so nothing installs silently.
- The installer of record for the store is now `com.android.shell` instead of the store itself. The store can still install other apps, but its own update no longer comes from the installer of record.
- Opening the store and installing apps by hand still works. The store must stay open in the foreground until an install finishes.

**If the store crashes again after a manual update**, the same command reverts it:

```sh
adb -s R5CR701K92J uninstall app.grapheneos.apps
```

**If the store is needed for something in the background**, for example to let Vanadium auto-update, the setting that was changed is:

```sh
adb -s R5CR701K92J shell cmd appops set app.grapheneos.apps RUN_ANY_IN_BACKGROUND allow
adb -s R5CR701K92J shell cmd appops set app.grapheneos.apps RUN_IN_BACKGROUND allow
```

Do this only after RestlessOS ships a store build that works on this ROM, or it will offer 37 again.

## Vanadium

Vanadium was installed from the official GrapheneOS repository because the RestlessOS App Store was not usable at that moment. The download URL and hash come from the signed manifest at `https://apps.grapheneos.org/metadata.1.0.sjson`, the same file the store uses. Vanadium opened without a crash and is not the default browser. The WebView on the phone is still the Vanadium WebView that RestlessOS ships.

Vanadium will not update itself on this phone. Its updates normally come from the App Store, whose background updates are off. To update it later, download the current `base.apk` from `https://apps.grapheneos.org/packages/app.vanadium.browser/<versionCode>/`, check the hash in the manifest and install it with `adb install -r`.

## Not verified on this device

- The FileKey passkey creation and PRF decryption in Vanadium, which the 0.1.3 release note asked for.
- Passkey creation in Brave with Passkey Manager as the provider.
- The recovery QR and the optional Nostr backup that 0.1.6 adds. The recovery key was not shown, saved or sent anywhere during this session.

## Commands used

```sh
# Install a Passkey Manager build
curl -fsSL -o PasskeyManager.apk https://raw.githubusercontent.com/eminogrande/passkey-manager/main/downloads/v0.1.6/PasskeyManager.apk
curl -fsSL -o SHA256SUMS      https://raw.githubusercontent.com/eminogrande/passkey-manager/main/downloads/v0.1.6/SHA256SUMS
(cd downloads && awk '{print $1"  ../PasskeyManager.apk"}' SHA256SUMS | shasum -a 256 -c -)
adb -s R5CR701K92J install -r PasskeyManager.apk

# Revert the App Store to the version RestlessOS ships
adb -s R5CR701K92J uninstall app.grapheneos.apps

# Keep the App Store from updating itself in the background
adb -s R5CR701K92J shell cmd appops set app.grapheneos.apps RUN_ANY_IN_BACKGROUND ignore
adb -s R5CR701K92J shell cmd appops set app.grapheneos.apps RUN_IN_BACKGROUND ignore
adb -s R5CR701K92J shell pm set-installer app.grapheneos.apps com.android.shell
```

Downloads from `raw.githubusercontent.com` were slow from this network, at a few kilobytes per second. `https://cdn.jsdelivr.net/gh/eminogrande/passkey-manager@main/<path>` served the same files with the same hash and was used for the Passkey Manager builds.
