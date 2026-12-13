#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/../.."
dir=$(mktemp -d)
udid=$PM_SIM
relay=
cleanup() {
  if [[ -n "$relay" ]]; then kill "$relay" 2>/dev/null || true; fi
  if [[ -n "$udid" ]]; then
    xcrun simctl shutdown "$udid" || true
    xcrun simctl delete "$udid" || true
  fi
  rm -rf "$dir"
}
trap cleanup EXIT
app="$RUNNER_TEMP/pm-iphonesimulator/Derived/Build/Products/Debug-iphonesimulator/PasskeyManager.app"
test -x "$app/PlugIns/PasskeyProvider.appex/PasskeyProvider"
# Simulator uses an ad hoc signature. No Apple account or signing assets.
codesign --force --sign - "$app/PlugIns/PasskeyProvider.appex"
codesign --force --sign - "$app"
xcrun simctl bootstatus "$udid" -b > "$dir/boot.log" || { tail "$dir/boot.log"; exit 1; }
xcrun simctl install "$udid" "$app"
bundle=app.eminogrande.passkeymanager
# Trust a temporary test certificate on this disposable simulator only.
cat >"$dir/test.cnf" <<'CONF'
[req]
distinguished_name=dn
prompt=no
x509_extensions=ext
[dn]
CN=Passkey Manager CI
[ext]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[server]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1
CONF
openssl req -new -newkey rsa:2048 -x509 -nodes -sha256 -days 1 -config "$dir/test.cnf" \
  -keyout "$dir/ca.key" -out "$dir/ca.pem"
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=127.0.0.1' -keyout "$dir/key.pem" -out "$dir/server.csr"
openssl x509 -req -in "$dir/server.csr" -CA "$dir/ca.pem" -CAkey "$dir/ca.key" -CAcreateserial \
  -extfile "$dir/test.cnf" -extensions server -days 1 -sha256 -out "$dir/cert.pem"
openssl x509 -in "$dir/ca.pem" -outform der -out "$dir/test.cer"
xcrun simctl keychain "$udid" add-root-cert "$dir/test.cer"
python3 tests/loopback.py "$dir/cert.pem" "$dir/key.pem" --android-event >"$dir/relay.log" &
relay=$!
for i in {1..50}; do [[ -s "$dir/relay.log" ]] && break; sleep 0.1; done
port=$(head -n1 "$dir/relay.log")
[[ "$port" =~ ^[0-9]+$ ]]
SIMCTL_CHILD_PM_RELAY_IP=127.0.0.1 xcrun simctl launch "$udid" "$bundle" --pm-smoke --pm-port "$port"
container=$(xcrun simctl get_app_container "$udid" "$bundle" data)
for i in {1..60}; do
  if [[ -f "$container/Documents/pm-smoke-ok" ]] && grep -qx OK "$container/Documents/pm-smoke-ok"; then
    wait "$relay"
    relay=
    tail -n1 "$dir/relay.log"
    echo 'FileKey sample and PRF checks passed on the iOS simulator.'
    exit 0
  fi
  sleep 1
done
echo "Simulator did not report a successful PRF check." >&2
exit 1
