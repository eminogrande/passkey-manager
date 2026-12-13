#!/bin/sh
# Native ABI smoke test on Linux or macOS. Requires Go and the host C compiler.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=1
go build -buildmode=c-archive -buildvcs=false -trimpath -ldflags="-s -w -buildid=" \
    -o "$tmp/libpm.a" ./cmd/ios
case "$(uname -s)" in
    Darwin) set -- -framework CoreFoundation -framework Security -lresolv ;;
    Linux)  set -- -lm -ldl ;;
    *) echo 'Run on Linux or macOS' >&2; exit 2 ;;
esac
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -pthread -I"$tmp" tests/ios-bridge.c \
    "$tmp/libpm.a" "$@" -o "$tmp/smoke"
"$tmp/smoke"
