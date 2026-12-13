#!/usr/bin/env bash
# Local only. Substitute gh and the Apple CLI, keep OpenSSL checks real.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if [[ "$OSTYPE" == darwin* ]]; then export PATH="/opt/homebrew/opt/openssl@3/bin:/usr/local/opt/openssl@3/bin:$PATH"; fi
export HOME="$tmp" PATH="$tmp:$PATH"
unset PM_UNLOCK_DOMAIN PM_KEYS PM_TEAM PM_BUNDLE ASC_KEY_ID ASC_UPLOAD_KEY_ID ASC_ISSUER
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
      *"POST "*) [[ "$*" == *"name=main -f type=branch --silent" ]] ;;
      *--jq*) echo "${RESTRICTED:-true}" ;;
      *--silent) [[ "${DENIED:-no}" == no ]] ;;
      *) exit 4 ;;
    esac ;;
  secret)
    case "$3" in
      ASC_P8) cmp - "$HOME/Downloads/AuthKey_UPLOAD0001.p8" ;;
      PM_PASSWORD) cmp - password.txt ;;
      PM_P12) openssl base64 -A -d | cmp - distribution.p12 ;;
      PM_APP_PROFILE) openssl base64 -A -d | cmp - "app${PM_UNLOCK_DOMAIN:+-domains}.mobileprovision" ;;
      PM_PROVIDER_PROFILE) openssl base64 -A -d | cmp - provider.mobileprovision ;;
      *) exit 6 ;;
    esac ;;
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
  if [[ -n "${PM_UNLOCK_DOMAIN:-}" ]]; then echo associated > app-domains.mobileprovision; else echo dummy > app.mobileprovision; fi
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
resume() {
  printf '%s\n' "$1" "$2" | ./ios/pm setup > "$tmp/output" 2>&1
}
if RESTRICTED=false setup y y; then exit 1; fi
grep -q 'Restrict the testflight environment' "$tmp/output"
if DENIED=yes setup y y; then exit 1; fi
if grep -q '^ids$' "$tmp/calls"; then exit 1; fi
setup n n
ids="$tmp/.config/pm-apple/setup.ids"
[[ $(cat "$ids") == 'TESTTEAM01 00000000-0000-0000-0000-000000000000 ADMIN00001 UPLOAD0001 app.eminogrande.passkeymanager' ]]
if PM_BUNDLE=other.app resume y y; then exit 1; fi
mv "$ids" "$tmp/valid"
ln -s "$tmp/valid" "$ids"
if resume y y; then exit 1; fi
unlink "$ids"
echo 'touch "$HOME/unsafe"' > "$ids"
if resume y y || [[ -e "$tmp/unsafe" ]]; then exit 1; fi
mv "$tmp/valid" "$ids"
resume y n
grep -q '^signing$' "$tmp/calls"
if grep -Eq '^(secret|workflow)' "$tmp/calls"; then exit 1; fi
if [[ "$OSTYPE" == linux* ]]; then
  cat > "$tmp/stat" <<'MOCK'
#!/usr/bin/env bash
[[ "$1 $2" == '-f %Lp' ]] || exit 1
exec /usr/bin/stat -c %a "$3"
MOCK
  chmod +x "$tmp/stat"
  export OSTYPE=darwin23
fi
resume y y
[[ $(grep -c '^secret set ' "$tmp/calls") == 5 && $(grep -c '^variable set ' "$tmp/calls") == 4 ]]
grep -q '^workflow run ios.yml --repo eminogrande/passkey-manager --ref main -f testflight=true$' "$tmp/calls"
if grep -q 'PRIVATE KEY' "$tmp/output" "$tmp/calls"; then exit 1; fi
if PM_UNLOCK_DOMAIN=https://example.org resume y y; then exit 1; fi
PM_UNLOCK_DOMAIN=keys.example.org resume y y
grep -q '^variable set PM_UNLOCK_DOMAIN --body keys.example.org ' "$tmp/calls"
[[ $(cat "$tmp/.config/pm-apple/apple-app-site-association") == '{"webcredentials":{"apps":["TESTTEAM01.app.eminogrande.passkeymanager"]}}' ]]
if PM_UNLOCK_DOMAIN=changed.example.org resume y y; then exit 1; fi
resume y y
cp "$tmp/Downloads/AuthKey_ADMIN00001.p8" "$tmp/.config/pm-apple/AuthKey_UPLOAD0001.p8"
if resume y y; then exit 1; fi
grep -q 'same key' "$tmp/output"
echo 'PASS guided setup, safe resume, Mac stat, environment restrictions, cancellation, split keys and internal dispatch'
