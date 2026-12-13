#!/bin/bash
# Shared last step for Xcode and prebuilt installs. Verify before running.
set -euo pipefail
fail() { echo "$*" >&2; exit 1; }
app=$2
provider="$app/Contents/PlugIns/PasskeyProvider.appex"
out=$3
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
