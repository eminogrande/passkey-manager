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
	for _, good := range []string{site, site + "/", site + ":8443", "https://other.nuri.com", "https://sub.app.nuri.com"} {
		response, err := Get(vault, assertion, good, nil)
		if err != nil {
			t.Fatal(err)
		}
		r := readReply(t, response)
		if r.ID != created.ID || r.ClientExtensionResults.PRF.Results.First != got ||
			!bytes.Equal(raw(t, r.Response.AuthenticatorData)[:32], want[:]) ||
			!bytes.Contains(raw(t, r.Response.ClientDataJSON), []byte(`"origin":"`+strings.TrimSuffix(good, "/")+`"`)) {
			t.Fatal("incorrect relying party, origin or PRF")
		}
	}
	for _, bad := range []string{
		"http://app.nuri.com", "https://app.nuri.com.evil.example",
		"https://app.notnuri.com", "https://evilnuri.com", "https://app.nuri.com.",
		"https://user@app.nuri.com", "https://app.nuri.com@evil.example",
		"https://app.nuri.com/wallet", "https://app.nuri.com?test", "https://app.nuri.com#test",
		"https://app.nudi.com", "https://filekey.app",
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

func TestWebDomainBoundaries(t *testing.T) {
	for _, pair := range [][2]string{
		{"service.example", "service.example"},
		{"login.shop.example.co.uk", "example.co.uk"},
		{"auth.example.com", "example.com"},
		{"app.tenant.github.io", "tenant.github.io"},
		{"login.city.kawasaki.jp", "city.kawasaki.jp"},
		{"login.www.ck", "www.ck"},
		{"login.xn--bcher-kva.de", "xn--bcher-kva.de"},
	} {
		if !permitsRP(pair[0], pair[1]) {
			t.Errorf("rejected %v", pair)
		}
	}
	for _, pair := range [][2]string{
		{"shop.example", "example"},
		{"example.co.uk", "co.uk"},
		{"example.github.io", "github.io"},
		{"a.tenant.pages.dev", "pages.dev"},
		{"example.foo.ck", "foo.ck"},
		{"example.foo.kawasaki.jp", "kawasaki.jp"},
		{"city.kawasaki.jp", "kawasaki.jp"},
		{"login.example.com", "other.example.com"},
		{"notexample.com", "example.com"},
		{"login.example.com.evil.test", "example.com"},
	} {
		if permitsRP(pair[0], pair[1]) {
			t.Errorf("accepted %v", pair)
		}
	}
}
