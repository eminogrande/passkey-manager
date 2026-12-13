#!/bin/bash
set -euo pipefail
# Fresh, arm64 GitHub-hosted macOS runner. No package manager or actions.
cd "$RUNNER_TEMP"
curl -fLsS --retry 3 https://go.dev/dl/go1.27.5.darwin-arm64.tar.gz -o go.tar.gz
echo 'fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0  go.tar.gz' | shasum -a 256 -c -
tar xzf go.tar.gz
echo "$RUNNER_TEMP/go/bin" >> "$GITHUB_PATH"
