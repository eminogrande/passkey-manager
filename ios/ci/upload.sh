#!/bin/bash
# Only for ephemeral GitHub-hosted runners, after the simulator job.
set -euo pipefail
set +x
umask 077
cd "$(dirname "$0")/../.."
[[ "${GITHUB_REF:-}" == refs/heads/main && "${GITHUB_EVENT_NAME:-}" == workflow_dispatch ]]
: "${PM_TEAM:?Set the testflight environment variables and secrets first}"
: "${PM_BUNDLE:?}" "${ASC_KEY_ID:?}" "${ASC_ISSUER:?}" "${ASC_P8:?}"
: "${PM_P12:?}" "${PM_PASSWORD:?}" "${PM_APP_PROFILE:?}" "${PM_PROVIDER_PROFILE:?}"
[[ "$PM_TEAM" =~ ^[A-Z0-9]{10}$ && "$ASC_KEY_ID" =~ ^[A-Z0-9]{10}$ ]]
[[ "$PM_BUNDLE" =~ ^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$ && "$ASC_ISSUER" =~ ^[0-9a-fA-F-]{36}$ ]]
dir=$(mktemp -d)
keychain="$dir/build.keychain-db"
profiles="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles"
installed=()
cleanup() {
  security delete-keychain "$keychain" >/dev/null 2>&1 || true
  if (( ${#installed[@]} )); then rm -f "${installed[@]}"; fi
  rm -rf "$dir"
}
trap cleanup EXIT
key="$dir/AuthKey_$ASC_KEY_ID.p8"
printf '%s\n' "$ASC_P8" > "$key"
printf '%s' "$PM_P12" | base64 -D > "$dir/dist.p12"
printf '%s' "$PM_APP_PROFILE" | base64 -D > "$dir/app.mobileprovision"
printf '%s' "$PM_PROVIDER_PROFILE" | base64 -D > "$dir/provider.mobileprovision"
p12_password=$PM_PASSWORD
unset ASC_P8 PM_P12 PM_PASSWORD PM_APP_PROFILE PM_PROVIDER_PROFILE
pass=$(openssl rand -hex 32)
security create-keychain -p "$pass" "$keychain"
security set-keychain-settings -lut 3600 "$keychain"
security unlock-keychain -p "$pass" "$keychain"
security import "$dir/dist.p12" -P "$p12_password" -k "$keychain" -T /usr/bin/codesign -T /usr/bin/security
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$pass" "$keychain" >/dev/null
security list-keychains -d user -s "$keychain"
unset pass p12_password
mkdir -p "$profiles"
for target in app provider; do
  security cms -D -i "$dir/$target.mobileprovision" -o "$dir/$target.plist"
done
python3 ios/ci/profiles.py "$dir"
domain_args=()
if [[ -n "${PM_UNLOCK_DOMAIN:-}" ]]; then
  domain_args=("PM_UNLOCK_DOMAIN=$PM_UNLOCK_DOMAIN" "PM_APP_ENTITLEMENTS=$dir/App.entitlements")
fi
for target in app provider; do
  uuid=$(plutil -extract UUID raw "$dir/$target.plist")
  path="$profiles/$uuid.mobileprovision"
  [[ ! -e "$path" ]]
  cp "$dir/$target.mobileprovision" "$path"
  installed+=("$path")
done
./ios/build-go.sh iphoneos "$dir/go"
xcodebuild -quiet -project ios/PasskeyManager.xcodeproj -scheme PasskeyManager \
  -sdk iphoneos -configuration Release -destination 'generic/platform=iOS' \
  -derivedDataPath "$dir/Derived" -archivePath "$dir/Manager.xcarchive" \
  "PM_GO_DIR=$dir/go" "PM_BUNDLE=$PM_BUNDLE" "DEVELOPMENT_TEAM=$PM_TEAM" \
  "CURRENT_PROJECT_VERSION=$GITHUB_RUN_NUMBER.$GITHUB_RUN_ATTEMPT" \
  ${domain_args[@]+"${domain_args[@]}"} \
  CODE_SIGN_STYLE=Manual 'CODE_SIGN_IDENTITY=Apple Distribution' \
  "PM_APP_SPECIFIER=$(plutil -extract UUID raw "$dir/app.plist")" \
  "PM_PROVIDER_SPECIFIER=$(plutil -extract UUID raw "$dir/provider.plist")" archive
codesign --verify --deep --strict "$dir/Manager.xcarchive/Products/Applications/PasskeyManager.app"
xcodebuild -exportArchive -archivePath "$dir/Manager.xcarchive" \
  -exportPath "$dir/export" -exportOptionsPlist "$dir/Export.plist" \
  -authenticationKeyPath "$key" -authenticationKeyID "$ASC_KEY_ID" \
  -authenticationKeyIssuerID "$ASC_ISSUER" -allowProvisioningUpdates
echo "Check TestFlight processing and export compliance in App Store Connect."
