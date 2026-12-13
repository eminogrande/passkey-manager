#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
dir=$(mktemp -d)
udid=
cleanup() {
  if [[ -n "$udid" ]]; then
    xcrun simctl shutdown "$udid" || true
    xcrun simctl delete "$udid" || true
  fi
  rm -rf "$dir"
}
trap cleanup EXIT
xcodebuild -version
ARCH=$(uname -m) ./ios/build-go.sh iphonesimulator "$dir/go"
xcodebuild -quiet -project ios/PasskeyManager.xcodeproj -scheme PasskeyManager \
  -sdk iphonesimulator -destination 'generic/platform=iOS Simulator' -configuration Debug \
  -derivedDataPath "$dir/Derived" "PM_GO_DIR=$dir/go" "ARCHS=$(uname -m)" \
  CODE_SIGNING_ALLOWED=NO build
app="$dir/Derived/Build/Products/Debug-iphonesimulator/PasskeyManager.app"
test -x "$app/PlugIns/PasskeyProvider.appex/PasskeyProvider"
# Simulator uses an ad hoc signature. No Apple account or signing assets.
codesign --force --sign - "$app/PlugIns/PasskeyProvider.appex"
codesign --force --sign - "$app"
device=$(xcrun simctl list devices available -j | python3 -c '
import json,sys
devices=json.load(sys.stdin)["devices"]
print(next(d["udid"] for runtime in sorted(devices,reverse=True) if ".iOS-" in runtime for d in devices[runtime] if "iPhone" in d["name"]))')
udid=$(xcrun simctl clone "$device" "PM-$RANDOM")
xcrun simctl boot "$udid"
xcrun simctl bootstatus "$udid" -b
xcrun simctl install "$udid" "$app"
bundle=app.eminogrande.passkeymanager
xcrun simctl launch "$udid" "$bundle" --pm-smoke
container=$(xcrun simctl get_app_container "$udid" "$bundle" data)
for i in {1..60}; do
  if [[ -f "$container/Documents/pm-smoke-ok" ]] && grep -qx OK "$container/Documents/pm-smoke-ok"; then
    echo 'FileKey sample and PRF checks passed on the iOS simulator.'
    exit 0
  fi
  sleep 1
done
echo "Simulator did not report a successful PRF check." >&2
exit 1
