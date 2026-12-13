#!/bin/sh
# Usage: ARCH=arm64 ./ios/build-go.sh iphonesimulator path/to/output
# Use separate output directories for device and simulator archives.
set -eu
if [ "$#" -ne 2 ]; then
    echo 'Usage: ios/build-go.sh iphoneos|iphonesimulator OUTPUT_DIRECTORY' >&2
    exit 2
fi
sdk=$1
case "$sdk/${ARCH:-arm64}" in
    iphoneos/arm64)             goarch=arm64; target=arm64-apple-ios18.0 ;;
    iphonesimulator/arm64)      goarch=arm64; target=arm64-apple-ios18.0-simulator ;;
    iphonesimulator/amd64|iphonesimulator/x86_64)
                                goarch=amd64; target=x86_64-apple-ios18.0-simulator ;;
    *) echo 'Expected iphoneos/arm64 or iphonesimulator/arm64,amd64' >&2; exit 2 ;;
esac
mkdir -p "$2"
out=$(cd "$2" && pwd)
cd "$(dirname "$0")/.."
sdkroot=$(xcrun --sdk "$sdk" --show-sdk-path)
clang=$(xcrun --sdk "$sdk" --find clang)
export GOTOOLCHAIN=local GOPROXY=off GOOS=ios GOARCH="$goarch" CGO_ENABLED=1
export SDKROOT="$sdkroot" CC="\"$clang\""
# Include the target in cgo's cache key even on arm64 simulator hosts.
export CGO_CFLAGS="-target $target -isysroot \"$sdkroot\" -O2"
export CGO_LDFLAGS="-target $target -isysroot \"$sdkroot\""
go build -buildmode=c-archive -buildvcs=false -trimpath -ldflags="-s -w -buildid=" \
    -o "$out/libpm.a" ./cmd/ios
test -s "$out/libpm.h"
