# FileKey interoperability test

This harness runs [FileKey 1.13.1](https://github.com/RockwellShah/filekey/tree/697e968230f87b921cf1d857184bd83ad5642806/reference) directly on Node.js. It runs the upstream web enrollment and assertion code plus the upstream encryption and decryption code. A test adapter implements the browser's `navigator.credentials` boundary by launching a new Go provider process per request. Device A uses the local root passkey. Device B receives only an encrypted vault and recovery key. One assertion uses the privileged client data hash path.

This is a host integration test. It cannot verify actual Chrome or Credential Manager transport, a hardware user-verification prompt, Google Password Manager exports, or relay availability. The CXF sample is synthetic. All credentials in the demo are public. Never use them for personal files.

For the state of the RestlessOS Galaxy S21 test phone, see the [device handover](HANDOVER-RESTLESSOS-S21.md). It lists the installed versions, the App Store fix and the steps that are still untested on that device.

### Reproduce

From the Passkey Manager project root, use Go 1.25 or newer, Node.js 24, npm and Git. The isolated test directory contains seven npm packages used by upstream FileKey and the TypeScript compiler. The preparation script uses the exact versions and integrity hashes from FileKey's lock file and disables package lifecycle scripts. Those packages stay out of the APK and Go module.

```sh
set -eu
project="$PWD"
scratch="$(mktemp -d)"
GOPROXY=off CGO_ENABLED=0 go build -buildvcs=false -o "$scratch/pmtool" ./cmd/pm
cd "$scratch"
git init --quiet
git fetch --depth=1 https://github.com/RockwellShah/filekey.git 697e968230f87b921cf1d857184bd83ad5642806
git checkout FETCH_HEAD -- reference
node "$project/tests/filekey-prepare.mjs"
node "$project/tests/filekey.mjs" ./pmtool --verify-demo "$project/tests/demo" "$project/android/assets"
```

The final command works offline after setup. It verifies enrollment, four assertion signatures, stable PRF output, stable Nostr identity, byte-for-byte recovery of self-encrypted and shared 131,091-byte files, rejection of tampered inputs, and migration from synthetic CXF with and without HMAC credentials. It opens the Android demo assets and checks the decrypted file against `tests/demo/demo.txt`.

The historical public test fixture has a SHA-256 digest of `5121e8499e90bec9ffcb804d67de2d383dee80dd9132913ebe07586a059b78d5` over its 32-byte WebAuthn PRF output. For a new disposable fixture, run `node "$project/tests/filekey.mjs" ./pmtool --make-demo fresh-demo` from the same scratch directory. New fixtures use random keys and will only work together with their own matching PKV and key.

To exercise two builds in one run, set `PM_SECOND_TOOL` to the second executable or an emulator wrapper. The script switches tools after file encryption. Each wrapper should pipe one JSON request on standard input and one JSON reply on standard output. For our cross-architecture run, the first process was the x86-64 APK payload and the second was the ARM64 APK payload under QEMU user emulation. Both used Linux ELF loaders. This checks the payloads independently of Android system services.

### Include the Nostr round trip

After the setup above, run this in the same scratch directory. The relay binds to loopback and stores one synthetic NIP-78 event in memory. The test provides its own local TLS certificate to the child processes only. No public relay receives test material.

```sh
openssl req -x509 -newkey rsa:2048 -nodes -keyout stub.key -out stub.pem -days 1 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost"
python3 "$project/tests/loopback.py" stub.pem stub.key > relay.log &
relaypid=$!
sleep 1
SSL_CERT_FILE="$PWD/stub.pem" PM_RELAY_IP=127.0.0.1 PM_LOCAL_TEST_PORT="$(head -1 relay.log)" \
  node "$project/tests/filekey.mjs" ./pmtool --verify-demo "$project/tests/demo" "$project/android/assets"
wait "$relaypid"
cat relay.log
```

The test runner can switch executables for the second device by setting PM_SECOND_TOOL to a program that accepts JSON on stdin and returns a single JSON response on stdout. For emulator testing, extract lib/x86_64/libpm.so from the signed APK and push it and the public stub.pem to a fresh Android test emulator. Use `adb reverse tcp:PORT tcp:PORT` with the local relay port. Pass a wrapper as PM_SECOND_TOOL that runs the pushed executable using `adb shell -T` with PM_RELAY_IP=127.0.0.1 and SSL_CERT_FILE set to the emulator path of the public stub.pem. Remove the test port mapping afterwards. No device-wide certificates or trust changes are needed.

The separate internal `PROBE=1` APK can exercise a real framework request using synthetic FileKey options. Set a screen lock and enable the provider on a fresh emulator. Use `adb shell am start -n app.passkey.manager/.Probe` to exercise first save and two assertions with distinct challenges, ES256 signature verification and matching PRF results. This client deliberately impersonates a test RP within its own app. It is excluded from the phone build.

### Exercise the iOS Swift bridge on the receiving side

On Linux with Swift 6.2, compile the same Swift JSON bridge and Go archive used in the iOS targets. From the prepared scratch directory above, run the following before starting the loopback relay.

```sh
(cd "$project" && GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=1 go build \
    -buildmode=c-archive -buildvcs=false -trimpath -o "$scratch/libpm.a" ./cmd/ios)
swiftc -swift-version 5 -import-objc-header "$project/ios/Shared/Bridge.h" \
    "$project/ios/Shared/Engine.swift" "$project/tests/swift/main.swift" \
    "$scratch/libpm.a" -o "$scratch/pm-swift"
export PM_SECOND_TOOL="$scratch/pm-swift"
```

The loopback test now hands the recovery key to the Swift adapter. The Android 0.1.1 verification used the extracted arm64 APK engine under QEMU as the first tool, using the test environment’s arm64 loader. The adapter runs on Linux and bypasses Apple UI, Keychain and the browser. The iOS simulator workflow independently checks recovery of a signed public Android backup fixture.

### Isolate Android browser routing

Use a disposable Android test profile with a screen lock, Passkey Manager selected as the preferred provider. This probe asks for a localhost registration using the same algorithm list, resident key, user verification and timeout as FileKey. **Cancel at the picker.** The provider requires HTTPS for final approval. This probe cannot register for FileKey or verify encryption.

```sh
adb reverse tcp:18914 tcp:18914
python3 -m http.server 18914 --bind 127.0.0.1 --directory tests/routing
```

Open `http://localhost:18914/` on the emulator. Compare the two buttons, noting if the picker appeared and the exception name. A PRF capability flag alone does not prove a working passkey backend. Shut down the server with Ctrl+C, then run `adb reverse --remove tcp:18914`.

### Nuri and FileKey in one test vault

Use Go 1.25+ and Node 24. This offline check has no npm dependencies and never contacts either site. The input fixtures reflect the Nuri wallet's browser API calls, including the app.nuri.com origin, nuri.com RP ID, PRF on registration, assertions with and without an allow-list, and ordinary signatures. It also tests mixed-vault recovery and rejects lookalike origins and cross-site credential selection.

```sh
scratch="$(mktemp -d)"
GOPROXY=off GOTOOLCHAIN=local go build -o "$scratch/pmtool" ./cmd/pm
node tests/nuri.mjs "$scratch/pmtool"
```

Set PM_SECOND_TOOL to another build implementing the same JSON pipe protocol to exercise recovery across implementations. The test generates all credentials locally, never uses a real wallet, and does not test browser or account UI.

### One-way updates across multiple relays

This local regression test needs Python 3.9+, OpenSSL 1.1.1+ and the Go command-line adapter. It creates a temporary TLS certificate for child processes, starts independent one-event relays bound to loopback and reserves an unavailable port. It never publishes to a public relay.

```sh
scratch="$(mktemp -d)"
GOPROXY=off GOTOOLCHAIN=local go build -buildvcs=false -o "$scratch/pmtool" ./cmd/pm
python3 tests/multirelay.py "$scratch/pmtool"
```

Optionally supply a second executable as the last argument or via `PM_SECOND_TOOL`. Only the original device publishes. A restored device pulls a mixture of stale and divergent snapshots while retaining its own additional credential. The test checks the original four PRF outputs, deduplication, partial and complete outages, rejected publisher/receiver role reversals, and failure on conflicting IDs. To exercise the Swift bridge, pass the `pm-swift` executable built above as the receiver.

### Offline public suffix data

The [Public Suffix List](https://publicsuffix.org/list/public_suffix_list.dat) is MPL 2.0 data, pinned to the revision in `core/public_suffix_list.dat`. The input SHA-256 for this revision is `d4013c3b181b0b51b7e31f310043a3115677328f538bdce5ebddde4e6374215b`. To review a refresh, save the official list and run `python3 tests/suffixes.py < public_suffix_list.dat > core/public_suffix_list.dat`, review the changes and run `go test ./core`. Single-label parent domains are already refused by the engine. All multi-label ICANN and private rules, wildcards and exceptions are retained. The build and app perform no list downloads.

### Recovery QR and background upload

The QR payload is exactly `PM1:` followed by the canonical 43-character unpadded base64url encoding of a 32-byte recovery key. It carries no destination, URL or permissions. The encoder targets one fixed QR type, version 3-L in byte mode. The test uses public synthetic inputs.

```sh
scratch="$(mktemp -d)"
javac --release 11 -d "$scratch" android/src/app/passkey/manager/PairingQR.java tests/PairingQRTest.java
java -cp "$scratch" app.passkey.manager.PairingQRTest
```

The Apple simulator smoke test checks the Swift parser against the public fixture and malformed inputs. The multi-relay test above uses two independent processes for offline signing and network publication. Only the signed event and relay list reach the second process. Go tests check tampering, rejection of key fields, and identical retries. Test camera scanning with disposable data on a physical phone.
