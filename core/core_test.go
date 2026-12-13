package core

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

const origin = "https://filekey.app"
const createJSON = `{"challenge":"AAECAwQFBgcICQoLDA0ODw","rp":{"id":"filekey.app","name":"FileKey"},
"user":{"name":"alice","displayName":"Alice","id":"AQID"},
"pubKeyCredParams":[{"type":"public-key","alg":-7}],
"authenticatorSelection":{"residentKey":"required","userVerification":"required"},
"extensions":{"credProps":true,"prf":{}}}`

func getJSON() string {
	input := sha256.Sum256([]byte("FILEKEY-v1/prf-input/identity"))
	return `{"rpId":"filekey.app","challenge":"AwIBAA","userVerification":"required",
        "extensions":{"prf":{"eval":{"first":"` + encode(input[:]) + `"}}}}`
}

type reply struct {
	ID, RawID, Type string
	Response        struct {
		PublicKey, AuthenticatorData, AttestationObject, ClientDataJSON, Signature, UserHandle string
		PublicKeyAlgorithm                                                                     int
		Transports                                                                             []string
	}
	ClientExtensionResults struct {
		CredProps struct{ RK bool }
		PRF       struct {
			Enabled bool
			Results struct{ First, Second string }
		}
	}
}

func readReply(t *testing.T, raw string) reply {
	t.Helper()
	var r reply
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatal(err)
	}
	if r.Type != "public-key" || r.ID == "" || r.RawID != r.ID {
		t.Fatal("invalid public key response")
	}
	return r
}
func raw(t *testing.T, s string) []byte {
	t.Helper()
	b, err := decode(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func register(t *testing.T, previous []byte) ([]byte, reply) {
	t.Helper()
	v, r, err := Create(previous, createJSON, origin, nil)
	if err != nil {
		t.Fatal(err)
	}
	return v, readReply(t, r)
}
func assert(t *testing.T, v []byte, opts string, hash []byte) reply {
	t.Helper()
	r, err := Get(v, opts, origin, hash)
	if err != nil {
		t.Fatal(err)
	}
	return readReply(t, r)
}

// https://www.w3.org/TR/webauthn-3/#test-vectors-extensions-prf-ctap
func TestW3CVectors(t *testing.T) {
	key, err := hex.DecodeString("437e065e723a98b2f08f39d8baf7c53ecb3c363c5e5104bdaaf5d5ca2e028154")
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{
		"3c33e07d202c3b029cc21f1722767021bf27d595933b3d2b6a1b9d5dddc77fae",
		"a62a8773b19cda90d7ed4ef72a80a804320dbd3997e2f663805ad1fd3293d50b",
	} {
		got := evaluate(key, append([]byte("WebAuthn PRF test vectors"), byte(2+i)))
		if hex.EncodeToString(raw(t, got)) != want {
			t.Fatalf("input %d failed", i)
		}
	}
}

func TestRegistrationAndAssertion(t *testing.T) {
	v, r := register(t, nil)
	ext := r.ClientExtensionResults
	if !ext.PRF.Enabled || !ext.CredProps.RK || ext.PRF.Results.First != "" {
		t.Fatal("incorrect creation extension output")
	}
	f := r.Response
	if f.PublicKeyAlgorithm != -7 || len(f.Transports) != 1 || f.Transports[0] != "internal" {
		t.Fatal("missing Android fields")
	}
	key, err := x509.ParsePKIXPublicKey(raw(t, f.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	pub := key.(*ecdsa.PublicKey)
	point, err := pub.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	data := raw(t, f.AuthenticatorData)
	rp := sha256.Sum256([]byte("filekey.app"))
	if len(data) != 164 || !bytes.Equal(data[:32], rp[:]) || data[32] != 0x4d || !bytes.Equal(data[33:54], make([]byte, 21)) || data[54] != 32 || !bytes.Equal(data[55:87], raw(t, r.ID)) {
		t.Fatal("malformed registration authenticatorData")
	}
	if hex.EncodeToString(data[87:97]) != "a5010203262001215820" || !bytes.Equal(data[97:129], point[1:33]) || hex.EncodeToString(data[129:132]) != "225820" || !bytes.Equal(data[132:], point[33:]) {
		t.Fatal("CBOR COSE key differs from response.publicKey")
	}
	att := raw(t, f.AttestationObject)
	head, err := hex.DecodeString("a363666d74646e6f6e656761747453746d74a068617574684461746158a4")
	if err != nil || !bytes.Equal(att, append(head, data...)) {
		t.Fatal("CBOR attestation mismatch")
	}

	browserHash := sha256.Sum256([]byte("browser-controlled clientDataJSON"))
	var prf string
	for _, hash := range [][]byte{nil, browserHash[:]} {
		a := assert(t, v, getJSON(), hash)
		if a.ID != r.ID || a.Response.UserHandle != "AQID" {
			t.Fatal("wrong credential")
		}
		result := a.ClientExtensionResults.PRF.Results.First
		if len(raw(t, result)) != 32 || (prf != "" && result != prf) {
			t.Fatal("PRF changed")
		}
		prf = result
		auth := raw(t, a.Response.AuthenticatorData)
		if !bytes.Equal(auth, append(rp[:], 13, 0, 0, 0, 0)) {
			t.Fatal("invalid assertion authenticatorData")
		}
		client := raw(t, a.Response.ClientDataJSON)
		if hash == nil {
			if string(client) != `{"type":"webauthn.get","challenge":"AwIBAA","origin":"https://filekey.app","crossOrigin":false}` {
				t.Fatal("invalid client data")
			}
			h := sha256.Sum256(client)
			hash = h[:]
		} else if string(client) != "{}" {
			t.Fatal("expected a placeholder")
		}
		digest := sha256.Sum256(append(auth, hash...))
		if !ecdsa.VerifyASN1(pub, digest[:], raw(t, a.Response.Signature)) {
			t.Fatal("invalid browser signature")
		}
	}
}

func TestRootBackup(t *testing.T) {
	root, key, err := NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := RootPRF(root)
	if err != nil || !bytes.Equal(key, recovered) || len(key) != 32 {
		t.Fatal("unstable root PRF")
	}
	v, _ := register(t, nil)
	if _, err := RootPRF(v); err == nil {
		t.Fatal("website passkey unlocked root")
	}
	one, err := Seal(key, v)
	if err != nil {
		t.Fatal(err)
	}
	two, err := Seal(key, v)
	if err != nil || bytes.Equal(one, two) || bytes.Contains(one, []byte("filekey.app")) {
		t.Fatal("invalid encryption")
	}
	opened, err := Open(recovered, one)
	if err != nil || !bytes.Equal(opened, v) {
		t.Fatal("failed restore")
	}
	before := assert(t, v, getJSON(), nil)
	after := assert(t, opened, getJSON(), nil)
	if before.ID != after.ID || before.ClientExtensionResults != after.ClientExtensionResults {
		t.Fatal("restore changed FileKey identity")
	}
	for _, i := range []int{0, 4, 20, 32, len(one) - 1} {
		b := bytes.Clone(one)
		b[i] ^= 1
		if _, err := Open(key, b); err == nil {
			t.Fatalf("accepted tampering at %d", i)
		}
	}
	if _, err := Open(random32(), one); err == nil {
		t.Fatal("accepted unrelated root")
	}
	if _, err := Seal(key[:16], v); err == nil {
		t.Fatal("accepted short key")
	}
	if _, err := Open(key, one[:18]); err == nil {
		t.Fatal("accepted truncation")
	}
}

func TestCXFFileKey(t *testing.T) {
	v, _ := register(t, nil)
	s, err := load(v)
	if err != nil {
		t.Fatal(err)
	}
	c := s.Credentials[0]
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i)
	}
	c.Extensions.HMAC.With = encode(seed)
	single, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	exchange := []byte(`{"accounts":[{"items":[{"credentials":[{"type":"password"},` + string(single) + `]}]}]}`)
	imported, err := ImportCXF(nil, exchange)
	if err != nil {
		t.Fatal(err)
	}
	r := assert(t, imported, getJSON(), nil)
	if hex.EncodeToString(raw(t, r.ClientExtensionResults.PRF.Results.First)) != "78ca1c05456304345b410e40de41bfab1268a88f1bc29488c633d5e02a080ee8" {
		t.Fatal("FileKey synthetic output mismatch")
	}
	if _, err := ImportCXF(imported, single); err == nil {
		t.Fatal("accepted duplicate ID")
	}
	if _, err := ImportCXF(nil, bytes.ReplaceAll(single, []byte("hmac-sha256"), []byte("other"))); err == nil {
		t.Fatal("accepted unknown algorithm")
	}
	c.Extensions.HMAC = nil
	bare, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	imported, err = ImportCXF(nil, bare)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := List(imported)
	if err != nil || len(entries) != 1 || entries[0].PRF {
		t.Fatal("unexpected PRF support")
	}
	if assert(t, imported, getJSON(), nil).ClientExtensionResults.PRF.Results.First != "" {
		t.Fatal("fabricated a missing seed")
	}
}

func TestSelectionAndRejections(t *testing.T) {
	v, alice := register(t, nil)
	for _, bad := range []string{"http://filekey.app", "https://evil.example", "https://filekey.app.evil.test", "https://sub.filekey.app", "https://evil.test@filekey.app", "https://filekey.app:65536", "https://filekey.app/#x", "android:apk-key-hash:x"} {
		if _, err := Get(v, getJSON(), bad, nil); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	if _, err := Get(v, getJSON(), origin, []byte{1}); err == nil {
		t.Fatal("accepted short clientDataHash")
	}
	descriptor := `[{"type":"public-key","id":"` + alice.ID + `"}]`
	for _, bad := range []string{
		strings.Replace(createJSON, "-7", "-257", 1),
		strings.Replace(createJSON, "{}", `{"evalByCredential":{}}`, 1),
		`{"excludeCredentials":` + descriptor + `,` + createJSON[1:],
	} {
		if _, _, err := Create(v, bad, origin, nil); err == nil {
			t.Fatal("expected registration rejection")
		}
	}
	aliceResult := assert(t, v, getJSON(), nil).ClientExtensionResults.PRF.Results.First
	v, bob := register(t, v)
	if _, err := Get(v, getJSON(), origin, nil); err == nil {
		t.Fatal("automatically picked among multiple accounts")
	}
	b, err := GetFor(v, getJSON(), origin, nil, bob.ID)
	if err != nil || readReply(t, b).ClientExtensionResults.PRF.Results.First == aliceResult {
		t.Fatal("credential seeds not independent")
	}
	opts := `{"allowCredentials":` + descriptor + `,` + getJSON()[1:]
	if _, err := GetFor(v, opts, origin, nil, bob.ID); err == nil {
		t.Fatal("bypassed allowCredentials")
	}
	r := assert(t, v, opts, nil)
	if r.ID != alice.ID {
		t.Fatal("wrong account")
	}
	custom := strings.Replace(opts, `"eval":`, `"evalByCredential":{"`+alice.ID+`":{"first":"AQ","second":"AQ"}},"eval":`, 1)
	results := assert(t, v, custom, nil).ClientExtensionResults.PRF.Results
	if results.First == "" || results.First != results.Second || results.First == aliceResult {
		t.Fatal("incorrect per-account evaluation")
	}
	invalid := strings.Replace(custom, `"evalByCredential":{"`+alice.ID, `"evalByCredential":{"`+bob.ID, 1)
	if _, err := Get(v, invalid, origin, nil); err == nil {
		t.Fatal("accepted unknown evalByCredential key")
	}
}

func TestRegistrationEvaluationAndEmptyVault(t *testing.T) {
	key := random32()
	sealed, err := Seal(key, nil)
	if err != nil {
		t.Fatal(err)
	}
	empty, err := Open(key, sealed)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := List(empty)
	if err != nil || entries == nil || len(entries) != 0 {
		t.Fatal("empty list must encode as []")
	}
	both := `{"eval":{"first":"","second":"AQID"}}`
	opts := strings.Replace(createJSON, `"prf":{}`, `"prf":`+both, 1)
	vault, reg, err := Create(empty, opts, origin, random32())
	if err != nil {
		t.Fatal(err)
	}
	creation := readReply(t, reg).ClientExtensionResults.PRF
	login := assert(t, vault, `{"challenge":"AQID","extensions":{"prf":`+both+`}}`, nil).ClientExtensionResults.PRF
	if !creation.Enabled || login.Enabled || creation.Results != login.Results || creation.Results.First == creation.Results.Second {
		t.Fatal("different PRF semantics at creation and login")
	}
	for _, bad := range []string{`{"eval":{"first":"+"}}`, `{"eval":{"second":"AQ"}}`, `{"evalByCredential":{"AQ":{"first":"AQ"}}}`} {
		if _, err := Get(vault, `{"challenge":"AQID","extensions":{"prf":`+bad+`}}`, origin, nil); err == nil {
			t.Fatal("accepted malformed PRF inputs")
		}
	}
}
