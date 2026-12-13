package core

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
)

func TestNuriBrowserScope(t *testing.T) {
	const site = "https://app.nuri.com"
	create := strings.ReplaceAll(createJSON, "filekey.app", "nuri.com")
	input := encode([]byte("nuri-prf-salt-v1"))
	prf := `{"eval":{"first":"` + input + `"}}`
	create = strings.Replace(create, `"prf":{}`, `"prf":`+prf, 1)
	assertion := `{"rpId":"nuri.com","challenge":"AwIBAA","userVerification":"required","extensions":{"prf":` + prf + `}}`
	vault, registration, err := Create(nil, create, site, nil)
	if err != nil {
		t.Fatal(err)
	}
	created := readReply(t, registration)
	got := created.ClientExtensionResults.PRF.Results.First
	if len(raw(t, got)) != 32 {
		t.Fatal("missing creation PRF")
	}
	want := sha256.Sum256([]byte("nuri.com"))
	for _, good := range []string{site, site + "/"} {
		response, err := Get(vault, assertion, good, nil)
		if err != nil {
			t.Fatal(err)
		}
		r := readReply(t, response)
		if r.ID != created.ID || r.ClientExtensionResults.PRF.Results.First != got ||
			!bytes.Equal(raw(t, r.Response.AuthenticatorData)[:32], want[:]) ||
			!bytes.Contains(raw(t, r.Response.ClientDataJSON), []byte(`"origin":"https://app.nuri.com"`)) {
			t.Fatal("incorrect relying party, origin or PRF")
		}
	}
	for _, bad := range []string{
		"http://app.nuri.com", "https://app.nuri.com:8443", "https://app.nuri.com.evil.example",
		"https://evilapp.nuri.com", "https://other.nuri.com", "https://app.nuri.com.",
		"https://user@app.nuri.com", "https://app.nuri.com@evil.example",
		"https://app.nuri.com/wallet", "https://app.nuri.com?test", "https://app.nuri.com#test",
		"https://sub.app.nuri.com", "https://filekey.app",
	} {
		if _, _, err := Create(nil, create, bad, nil); err == nil {
			t.Errorf("creation accepted %s", bad)
		}
		if _, err := Get(vault, assertion, bad, nil); err == nil {
			t.Errorf("assertion accepted %s", bad)
		}
	}
	if _, _, err := Create(nil, createJSON, site, nil); err == nil {
		t.Fatal("Nuri requested FileKey RP")
	}
}
