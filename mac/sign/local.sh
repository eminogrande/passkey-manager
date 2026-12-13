#!/bin/bash
# Sign the pinned arm64 prebuild with an existing Apple Development identity.
# All certificate operations use the local macOS Keychain.
set -euo pipefail
unset CDPATH
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 077
fail() { echo "$*" >&2; exit 1; }
[[ $(uname -s) == Darwin && $(sysctl -n hw.optional.arm64) == 1 && $(sw_vers -productVersion | cut -d. -f1) -ge 26 ]] ||
  fail "This prebuild requires an Apple silicon Mac with macOS 26 or later."
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
profiles=${PM_MAC_PROFILES:-"$HOME/Downloads"}
base=app.eminogrande.passkeymanager.mac
cap=com.apple.developer.authentication-services.autofill-credential-provider
security find-identity -v -p codesigning | grep '"Apple Development:' > "$tmp/identities" ||
  fail "Install an Apple Development certificate with its private key in this Mac's login Keychain."
readfield() { /usr/libexec/PlistBuddy -c "Print :$1" "$tmp/$kind-profile.plist"; }
team=
identity=
for kind in App Provider; do
  profile="$profiles/PM-$kind.provisionprofile"
  [[ -s "$profile" && ! -L "$profile" ]] || fail "Missing $profile"
  cp "$profile" "$tmp/$kind.provisionprofile"
  security cms -D -i "$tmp/$kind.provisionprofile" -o "$tmp/$kind-profile.plist"
  bundle="$base"
  if [[ "$kind" == Provider ]]; then bundle="$base.provider"; fi
  current=$(readfield TeamIdentifier:0)
  [[ "$current" =~ ^[A-Z0-9]{10}$ && "${team:-$current}" == "$current" ]] || fail "Check the team on both profiles."
  team=$current
  [[ $(readfield Platform:0) == OSX && $(readfield Entitlements:com.apple.application-identifier) == "$team.$bundle" &&
     $(readfield "Entitlements:$cap") == true && $(readfield Entitlements:com.apple.developer.team-identifier) == "$team" ]] ||
     fail "Use Mac development profiles for $bundle with AutoFill enabled."
  expires=$(plutil -extract ExpirationDate raw -o - "$tmp/$kind-profile.plist")
  [[ "$expires" > "$(date -u +%FT%TZ)" ]] || fail "Renew the expired $kind profile."
  # Only match certificates authorized by both profiles and present in this login keychain.
  i=0
  : > "$tmp/$kind.ids"
  while cert=$(plutil -extract "DeveloperCertificates.$i" raw -o - "$tmp/$kind-profile.plist" 2>/dev/null); do
    fingerprint=$(printf '%s' "$cert" | base64 -D | shasum -a 1 | awk '{print toupper($1)}')
    if grep -q " $fingerprint " "$tmp/identities"; then echo "$fingerprint" >> "$tmp/$kind.ids"; fi
    i=$((i+1))
  done
  sed "s/\$(DEVELOPMENT_TEAM)/$team/g" "$kind.entitlements" > "$tmp/$kind.plist"
  /usr/libexec/PlistBuddy -c "Add :com.apple.application-identifier string $team.$bundle" "$tmp/$kind.plist"
  /usr/libexec/PlistBuddy -c "Add :com.apple.developer.team-identifier string $team" "$tmp/$kind.plist"
done
identity=$(grep -Fx -f "$tmp/App.ids" "$tmp/Provider.ids" | sed -n '1p') ||
  fail "No local Apple Development identity matches both profiles."
run=49165222381
digest=1be041f14901926f36f799785ddd14a26f4c5ed60abefc2d521bd38d00e6b5cd
zip=Mac-AutoFill-unsigned.zip
curl -fsSL --proto '=https' --proto-redir '=https' "https://github.com/eminogrande/passkey-manager/releases/download/mac-autofill-$run/$zip" -o "$tmp/$zip"
(cd "$tmp" && printf '%s  %s\n' "$digest" "$zip" | shasum -a 256 -c -)
ditto -x -k "$tmp/$zip" "$tmp"
app="$tmp/PasskeyManager.app"
for kind in Provider App; do
  target="$app"
  if [[ "$kind" == Provider ]]; then target="$app/Contents/PlugIns/PasskeyProvider.appex"; fi
  cp "$tmp/$kind.provisionprofile" "$target/Contents/embedded.provisionprofile"
  codesign --force --sign "$identity" --timestamp=none --options runtime --entitlements "$tmp/$kind.plist" "$target"
done
bash finish.sh "$team" "$app" "$tmp"
