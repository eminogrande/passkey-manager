#!/bin/bash
# Development install only. --check compiles both targets without provisioning or installing.
set -euo pipefail
unset CDPATH
cd "$(dirname "$0")/../.."
fail() { echo "$*" >&2; exit 1; }
if [[ $# == 0 && -t 0 ]]; then
  echo 'Sign in to your Apple Developer account in Xcode → Settings → Accounts first.'
  echo 'Use the 10-character Team ID from Membership details. Never enter a password here.'
  open https://developer.apple.com/account/ || true
  read -r -p "Apple Team ID: " team
  set -- "$team"
fi
[[ $# == 1 && ( "$1" == --check || "$1" =~ ^[A-Z0-9]{10}$ ) ]] || fail 'Usage: ./mac/sign/install.sh TEAM_ID | --check'
[[ $(uname -s) == Darwin && $(sw_vers -productVersion | cut -d. -f1) -ge 26 ]] || fail 'Use macOS 26 or later.'
if [[ -z "${DEVELOPER_DIR:-}" && -d /Applications/Xcode.app/Contents/Developer ]]; then
  export DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer
fi
xcodebuild -version
sdkver=$(xcrun --sdk macosx --show-sdk-version)
IFS=. read -r major minor patch <<< "$sdkver"
(( major > 26 || (major == 26 && minor >= 4) )) || fail 'Select Xcode with macOS SDK 26.4 or later.'
arch=$(uname -m)
out="$PWD/build/mac-sign"
mkdir -p "$out/AppIcon.iconset"
plutil -replace LSMinimumSystemVersion -string 26.0 -o "$out/Info.plist" -- mac/Info.plist
activity=$(xcrun --sdk macosx swift -target "$arch-apple-macosx26.0" -e 'import AuthenticationServices; print(ASCredentialExchangeActivity)')
[[ -n "$activity" ]]
plutil -insert NSUserActivityTypes -json '[]' "$out/Info.plist"
plutil -insert NSUserActivityTypes.0 -string "$activity" "$out/Info.plist"
icon=ios/App/Assets.xcassets/AppIcon.appiconset/Icon.png
for n in 16 32 128 256 512; do
  name="$out/AppIcon.iconset/icon_${n}x${n}"
  sips -z "$n" "$n" "$icon" --out "$name.png" >/dev/null
  sips -z "$((2*n))" "$((2*n))" "$icon" --out "$name@2x.png" >/dev/null
done
iconutil -c icns "$out/AppIcon.iconset" -o "$out/AppIcon.icns"
(
  export GOTOOLCHAIN=local GOPROXY=off GOWORK=off GOOS=darwin CGO_ENABLED=1
  if [[ "$arch" == arm64 ]]; then export GOARCH=arm64; else export GOARCH=amd64; fi
  if ! go version 2>/dev/null | grep -Eq 'go1\.(2[5-9]|[3-9][0-9])([ .]|$)'; then
    # Local toolchain for this checkout only. Same ARM build as hosted CI.
    case "$GOARCH" in
      arm64) digest=fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0 ;;
      amd64) digest=830cfc7aa9cac957f03908131bee2a0e0e5d5b22f1596e2b5dcdd8740e1ee597 ;;
    esac
    echo "Downloading verified Go 1.27.5 for this build."
    tools=$(mktemp -d "$out/tools.XXXXXX")
    trap 'rm -rf "$tools"' EXIT
    curl --fail --silent --show-error --location --proto '=https' "https://go.dev/dl/go1.27.5.darwin-$GOARCH.tar.gz" -o "$tools/go.tgz"
    printf '%s  %s\n' "$digest" "$tools/go.tgz" | shasum -a 256 -c -
    tar xzf "$tools/go.tgz" -C "$tools"
    export PATH="$tools/go/bin:$PATH"
  fi
  sdk=$(xcrun --sdk macosx --show-sdk-path)
  clang=$(xcrun --sdk macosx --find clang)
  export SDKROOT="$sdk" CC="\"$clang\"" MACOSX_DEPLOYMENT_TARGET=26.0
  export CGO_LDFLAGS="-target $arch-apple-macosx26.0 -isysroot \"$sdk\""
  export CGO_CFLAGS="$CGO_LDFLAGS -O2"
  go build -buildmode=c-archive -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o "$out/libpm.a" ./cmd/ios
)
if [[ "$1" == --check ]]; then
  signing=(CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO)
else
  echo "Xcode may register this Mac and both bundle IDs, create a development certificate and update profiles on team $1."
  signing=(-allowProvisioningUpdates -allowProvisioningDeviceRegistration "DEVELOPMENT_TEAM=$1")
fi
derived="$out/derived-$1"
xcodebuild -quiet -project mac/sign/PasskeyManager.xcodeproj -scheme PasskeyManager \
  -configuration Debug -destination "platform=macOS,arch=$arch" -derivedDataPath "$derived" \
  "ARCHS=$arch" "${signing[@]}" build
app="$derived/Build/Products/Debug/PasskeyManager.app"
provider="$app/Contents/PlugIns/PasskeyProvider.appex"
test -x "$app/Contents/MacOS/PasskeyManager"
test -x "$provider/Contents/MacOS/PasskeyProvider"
[[ $(/usr/libexec/PlistBuddy -c 'Print :NSExtension:NSExtensionPrincipalClass' "$provider/Contents/Info.plist") == PasskeyProvider.CredentialProviderViewController ]]
[[ $(/usr/libexec/PlistBuddy -c 'Print :NSExtension:NSExtensionAttributes:ASCredentialProviderExtensionCapabilities:ProvidesPasskeys' "$provider/Contents/Info.plist") == true ]]
if [[ "$1" == --check ]]; then
  "$app/Contents/MacOS/PasskeyManager" --self-test
  xcrun --sdk macosx swiftc -target "$arch-apple-macosx26.0" -swift-version 5 -D SIGNED_EXCHANGE \
    -parse-as-library -import-objc-header ios/Shared/Bridge.h ios/Shared/Engine.swift mac/Store.swift \
    mac/provider/Provider.swift ios/Provider/CredentialProviderViewController.swift mac/sign/ProviderSmoke.swift \
    "$out/libpm.a" -lresolv -framework Security -framework CoreFoundation -framework SystemConfiguration \
    -o "$out/ProviderSmoke"
  "$out/ProviderSmoke"
  echo 'PASS unsigned macOS development app and embedded extension build.'
  exit 0
fi

for target in "$provider" "$app"; do
  codesign --verify --strict -R="anchor apple generic and certificate leaf[subject.OU] = \"$1\"" "$target"
  codesign -d --entitlements - --xml "$target" > "$out/signed.plist"
  [[ $(/usr/libexec/PlistBuddy -c 'Print :com.apple.developer.authentication-services.autofill-credential-provider' "$out/signed.plist") == true ]] || fail "Missing AutoFill entitlement in $target"
  for name in com.apple.security.application-groups keychain-access-groups; do
    [[ $(/usr/libexec/PlistBuddy -c "Print :${name}:0" "$out/signed.plist") == "$1.app.eminogrande.passkeymanager.mac.vault" ]] || fail "Incorrect $name in $target"
  done
  test -s "$target/Contents/embedded.provisionprofile"
done
"$app/Contents/MacOS/PasskeyManager" --self-test
mkdir -p "$HOME/Applications"
dest="$HOME/Applications/PasskeyManager-Development.app"
stage=$(mktemp -d "$HOME/Applications/.pm-install.XXXXXX")
trap 'rmdir "$stage" 2>/dev/null || true' EXIT
ditto "$app" "$stage/new.app"
codesign --verify --strict --deep "$stage/new.app"
if [[ -e "$dest" || -L "$dest" ]]; then
  [[ -d "$dest" && ! -L "$dest" ]] || fail "Check $dest before reinstalling."
  codesign --verify --strict -R="identifier \"app.eminogrande.passkeymanager.mac\" and anchor apple generic and certificate leaf[subject.OU] = \"$1\"" "$dest"
  mv "$dest" "$stage/previous.app"
fi
if ! mv "$stage/new.app" "$dest"; then
  if [[ -d "$stage/previous.app" ]]; then mv "$stage/previous.app" "$dest"; fi
  fail 'Installation failed.'
fi
if [[ -d "$stage/previous.app" ]]; then rm -rf "$stage/previous.app"; fi
echo "Installed $dest"
open -n "$dest"
