#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
case "$1" in
  iphonesimulator) platform='iOS Simulator'; arch=$(uname -m); config=Debug ;;
  iphoneos) platform='iOS'; arch=arm64; config=Release ;;
  *) exit 2 ;;
esac
dir="$RUNNER_TEMP/pm-$1"
mkdir -p "$dir"
case "$2" in
  go)
    xcodebuild -version
    ARCH=$arch ./ios/build-go.sh "$1" "$dir/go" ;;
  app)
    xcodebuild -quiet -project ios/PasskeyManager.xcodeproj -scheme PasskeyManager \
      -sdk "$1" -destination "generic/platform=$platform" -configuration "$config" \
      -derivedDataPath "$dir/Derived" "PM_GO_DIR=$dir/go" "ARCHS=$arch" \
      CODE_SIGNING_ALLOWED=NO build
    test -x "$dir/Derived/Build/Products/$config-$1/PasskeyManager.app/PlugIns/PasskeyProvider.appex/PasskeyProvider" ;;
  *) exit 2 ;;
esac
