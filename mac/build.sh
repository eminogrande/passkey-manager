#!/bin/bash
# Build a universal, locally signed test app. No Apple account or certificate needed.
set -euo pipefail
unset CDPATH
cd "$(dirname "$0")/.."
[[ $(uname -s) == Darwin ]] || { echo "Run on macOS 14+ with Apple command line tools and Go 1.25+." >&2; exit 1; }
out="$PWD/build/mac"
mkdir -p "$out"
stage=$(mktemp -d "$out/.stage.XXXXXX")
trap 'rm -rf "$stage"' EXIT
app="$stage/image/PasskeyManager.app"
binary="$app/Contents/MacOS/PasskeyManager"
resources="$app/Contents/Resources"
mkdir -p "$app/Contents/MacOS" "$resources" "$stage/AppIcon.iconset"
cp mac/Info.plist "$app/Contents/"
plutil -lint "$app/Contents/Info.plist"
cp android/assets/{demo.pkv,demo.txt.filekey,key.txt} "$resources/"

icon=ios/App/Assets.xcassets/AppIcon.appiconset/Icon.png
for size in 16 32 128 256 512; do
  base="$stage/AppIcon.iconset/icon_${size}x${size}"
  sips -z "$size" "$size" "$icon" --out "$base.png" >/dev/null
  sips -z "$((2*size))" "$((2*size))" "$icon" --out "$base@2x.png" >/dev/null
done
iconutil -c icns "$stage/AppIcon.iconset" -o "$resources/AppIcon.icns"

export GOTOOLCHAIN=local GOPROXY=off GOWORK=off GOOS=darwin CGO_ENABLED=1
export MACOSX_DEPLOYMENT_TARGET=14.0
SDKROOT=$(xcrun --sdk macosx --show-sdk-path)
clang=$(xcrun --sdk macosx --find clang)
export SDKROOT CC="\"$clang\""
for arch in arm64 x86_64; do
  if [[ "$arch" == arm64 ]]; then export GOARCH=arm64; else export GOARCH=amd64; fi
  target="$arch-apple-macosx$MACOSX_DEPLOYMENT_TARGET"
  export CGO_CFLAGS="-target $target -isysroot \"$SDKROOT\" -O2"
  export CGO_LDFLAGS="-target $target -isysroot \"$SDKROOT\""
  echo "Building $target"
  mkdir "$stage/$arch"
  go build -buildmode=c-archive -buildvcs=false -trimpath -ldflags="-s -w -buildid=" \
    -o "$stage/$arch/libpm.a" ./cmd/ios
  xcrun --sdk macosx swiftc -sdk "$SDKROOT" -target "$target" -swift-version 5 \
    -O -D DEBUG -parse-as-library -module-name PasskeyManager \
    -import-objc-header ios/Shared/Bridge.h ios/Shared/Engine.swift ios/App/UnlockKeys.swift mac/*.swift \
    "$stage/$arch/libpm.a" -lresolv -framework Security -framework CoreFoundation -framework SystemConfiguration \
    -o "$stage/$arch/PasskeyManager"
done
xcrun lipo -create "$stage"/{arm64,x86_64}/PasskeyManager -output "$binary"
xcrun lipo "$binary" -verify_arch arm64 x86_64
cat > "$stage/camera.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>com.apple.security.device.camera</key><true/></dict></plist>
PLIST
codesign --force --sign - --options runtime --timestamp=none --entitlements "$stage/camera.plist" "$app"
codesign --verify --strict --verbose "$app"
"$binary" --self-test

ln -s /Applications "$stage/image/Applications"
hdiutil create -volname 'Passkey Manager' -fs HFS+ -format UDZO -srcfolder "$stage/image" "$stage/PasskeyManager.dmg"
hdiutil verify "$stage/PasskeyManager.dmg"
if [[ -e "$out/PasskeyManager.app" ]]; then mv "$out/PasskeyManager.app" "$stage/previous.app"; fi
mv "$app" "$stage/PasskeyManager.dmg" "$out/"
echo "Built $out/PasskeyManager.app and PasskeyManager.dmg (ad hoc, unnotarized)."
