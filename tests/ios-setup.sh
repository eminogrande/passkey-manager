#!/usr/bin/env bash
# Local only. Substitute gh and the Apple CLI, keep OpenSSL checks real.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export HOME="$tmp" PATH="$tmp:$PATH"
unset PM_KEYS PM_TEAM PM_BUNDLE ASC_KEY_ID ASC_UPLOAD_KEY_ID ASC_ISSUER
mkdir "$tmp/Downloads"
cat > "$tmp/gh" <<'MOCK'
#!/usr/bin/env bash
set -eu
echo "$*" >> "$HOME/calls"
case "$1" in
  auth|variable|workflow) ;;
  api)
    case "$*" in
      *--paginate*) if [[ -f "$HOME/exists" ]]; then echo testflight; fi ;;
      *"PUT "*) grep -q '"custom_branch_policies":true'; touch "$HOME/exists" ;;
      *"POST "*) [[ "$*" == *"name=main -f type=branch" ]] ;;
      *--jq*) echo "${RESTRICTED:-true}" ;;
      *--silent) [[ "${DENIED:-no}" == no ]] ;;
      *) exit 4 ;;
    esac ;;
  secret)
    if [[ "$3" == ASC_P8 ]]; then cmp - "$HOME/Downloads/AuthKey_UPLOAD0001.p8"
    else cat >/dev/null; fi ;;
  *) exit 5 ;;
esac
MOCK
cat > "$tmp/go" <<'MOCK'
#!/usr/bin/env bash
set -eu
[[ "$1 $2" == 'run ./ios/ci/apple' && "$ASC_KEY_ID" == ADMIN00001 ]]
echo "$3" >> "$HOME/calls"
if [[ "$3" == signing ]]; then
  cd "$PM_KEYS"
  echo dummy > password.txt
  openssl req -new -x509 -key AuthKey_ADMIN00001.p8 -subj /CN=fixture -out cert.pem
  openssl pkcs12 -export -inkey AuthKey_ADMIN00001.p8 -in cert.pem -out distribution.p12 -passout file:password.txt
  echo dummy > app.mobileprovision
  echo dummy > provider.mobileprovision
fi
MOCK
chmod +x "$tmp/gh" "$tmp/go"
for id in ADMIN00001 UPLOAD0001; do
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$tmp/Downloads/AuthKey_$id.p8"
done
setup() {
  printf '%s\n' TESTTEAM01 00000000-0000-0000-0000-000000000000 ADMIN00001 UPLOAD0001 "$1" "$2" | ./ios/pm setup > "$tmp/output" 2>&1
}
if RESTRICTED=false setup y y || DENIED=yes setup y y; then exit 1; fi
if grep -q '^ids$' "$tmp/calls"; then exit 1; fi
setup n n
setup y n
if grep -Eq '^(secret|workflow)' "$tmp/calls"; then exit 1; fi
setup y y
[[ $(grep -c '^secret set ' "$tmp/calls") == 5 && $(grep -c '^variable set ' "$tmp/calls") == 4 ]]
grep -q '^workflow run ios.yml --repo eminogrande/passkey-manager --ref main -f testflight=true$' "$tmp/calls"
if grep -q 'PRIVATE KEY' "$tmp/output" "$tmp/calls"; then exit 1; fi
cp "$tmp/Downloads/AuthKey_ADMIN00001.p8" "$tmp/.config/pm-apple/AuthKey_UPLOAD0001.p8"
if setup y y; then exit 1; fi
grep -q 'same key' "$tmp/output"
echo 'PASS guided setup, environment restrictions, cancellation, split keys and internal dispatch'
