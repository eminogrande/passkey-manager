//go:build linux

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type transport func(*http.Request) *http.Response

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }
func response(data any) *http.Response {
	b, _ := json.Marshal(object{"data": data})
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(b))}
}

func TestPortal(t *testing.T) {
	temp := t.TempDir()
	p := portal{base: "org.example.passkeys", dir: t.TempDir()}
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(signer)
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	p.token, err = jwt(key, "issuer", "key")
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(p.token, ".")
	h := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 || !ecdsa.Verify(&signer.PublicKey, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("bad ES256 JWT")
	}
	fixture := &x509.Certificate{SerialNumber: big.NewInt(12), Subject: pkix.Name{CommonName: "Local test issuer"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	cert, err := x509.CreateCertificate(rand.Reader, fixture, fixture, &signer.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	certFile := filepath.Join(temp, "signer.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), 0600); err != nil {
		t.Fatal(err)
	}
	signed := func(bundle string) string {
		file := filepath.Join(temp, "profile.xml")
		xml := "<plist><key>application-identifier</key><string>TEAM." + bundle + "</string><string>group." + p.base + "</string></plist>"
		if p.associated && bundle == p.base {
			xml = strings.Replace(xml, "</plist>", "<key>com.apple.developer.associated-domains</key><string>*</string></plist>", 1)
		}
		if err := os.WriteFile(file, []byte(xml), 0600); err != nil {
			t.Fatal(err)
		}
		signed, err := openssl(key, "cms", "-sign", "-signer", certFile, "-inkey", "/dev/stdin", "-in", file, "-outform", "DER", "-nodetach")
		if err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(signed)
	}
	bundles, profiles, caps := map[string][]object{}, map[string][]object{}, map[string][]object{}
	var certificates, devices []object
	posts := 0
	names := map[string]string{"B1": p.base, "B2": p.base + ".provider"}
	p.client = &http.Client{Transport: transport(func(r *http.Request) *http.Response {
		if r.URL.Host != "api.appstoreconnect.apple.com" || r.Header.Get("Authorization") != "Bearer "+p.token {
			t.Fatal("missing authorization")
		}
		path := strings.TrimPrefix(r.URL.Path, "/v1/")
		if r.Method == "GET" {
			rows := []object{}
			switch path {
			case "bundleIds":
				rows = append(rows, bundles[r.URL.Query().Get("filter[identifier]")]...)
			case "bundleIds/B1/bundleIdCapabilities", "bundleIds/B2/bundleIdCapabilities":
				rows = append(rows, caps[strings.Split(path, "/")[1]]...)
			case "devices":
				if r.URL.Query().Get("filter[udid]") != "00001234-ABCDEF0123456789" {
					t.Fatal("unexpected device request")
				}
				rows = append(rows, devices...)
			case "certificates":
				rows = append(rows, certificates...)
			case "profiles":
				rows = append(rows, profiles[r.URL.Query().Get("filter[name]")]...)
			default:
				t.Fatalf("unexpected GET %s", path)
			}
			return response(rows)
		}
		if r.Method != "POST" {
			t.Fatal("unexpected mutation")
		}
		posts++
		var req struct {
			Data struct {
				Type          string
				Attributes    object
				Relationships struct {
					BundleID     struct{ Data resource }
					Certificates struct{ Data []resource }
					Devices      struct{ Data []resource }
				}
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatal(err)
		}
		if path != req.Data.Type {
			t.Fatal("wrong resource type")
		}
		attrs := req.Data.Attributes
		id := req.Data.Relationships.BundleID.Data.ID
		row := object{"id": "stub", "type": path, "attributes": attrs}
		switch path {
		case "bundleIds":
			name := attrs["identifier"].(string)
			if name == p.base {
				row["id"] = "B1"
			} else if name == p.base+".provider" {
				row["id"] = "B2"
			} else {
				t.Fatal("unrelated bundle")
			}
			bundles[name] = []object{row}
		case "bundleIdCapabilities":
			if names[id] == "" {
				t.Fatal("unrelated capability")
			}
			caps[id] = append(caps[id], row)
		case "certificates":
			b, _ := pem.Decode([]byte(attrs["csrContent"].(string)))
			csr, err := x509.ParseCertificateRequest(b.Bytes)
			if err != nil || csr.CheckSignature() != nil {
				t.Fatal("invalid CSR")
			}
			issued, err := x509.CreateCertificate(rand.Reader, fixture, fixture, csr.PublicKey, signer)
			if err != nil {
				t.Fatal(err)
			}
			attrs["certificateContent"] = base64.StdEncoding.EncodeToString(issued)
			certificates = append(certificates, row)
			// Simulate a lost response after a successful Apple mutation.
			failure := response(nil)
			failure.StatusCode = 503
			return failure
		case "devices":
			if attrs["udid"] != "00001234-ABCDEF0123456789" || attrs["platform"] != "IOS" {
				t.Fatal("unexpected registration")
			}
			row["id"] = "phone"
			attrs["status"], attrs["deviceClass"] = "ENABLED", "IPHONE"
			devices = append(devices, row)
		case "profiles":
			linked := req.Data.Relationships.Devices.Data
			if len(devices) > 0 {
				if attrs["profileType"] != "IOS_APP_ADHOC" || len(linked) != 1 || linked[0].ID != "phone" || linked[0].Type != "devices" {
					t.Fatal("wrong USB profile")
				}
			} else if len(linked) != 0 || attrs["profileType"] != "IOS_APP_STORE" {
				t.Fatal("wrong store profile")
			}
			if names[id] == "" || req.Data.Relationships.Certificates.Data[0].ID != "stub" {
				t.Fatal("wrong profile linkage")
			}
			attrs["profileState"] = "ACTIVE"
			attrs["profileContent"] = signed(names[id])
			profiles[attrs["name"].(string)] = []object{row}
		default:
			t.Fatal("unexpected POST")
		}
		return response(row)
	})}
	if err := p.run("signing"); err == nil || posts != 0 {
		t.Fatal("signing touched incomplete IDs")
	}
	for range 2 {
		if err := p.run("ids"); err != nil {
			t.Fatal(err)
		}
	}
	if posts != 6 {
		t.Fatal("expected two IDs and four capabilities")
	}
	if err := p.run("signing"); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("lost response test: %v", err)
	}
	for range 2 {
		if err := p.run("signing"); err != nil {
			t.Fatal(err)
		}
	}
	if posts != 9 {
		t.Fatal("duplicate certificate or profile")
	}
	for _, name := range []string{"distribution.p12", "distribution.pk8", "password.txt", "app.mobileprovision", "provider.mobileprovision"} {
		path := filepath.Join(p.dir, name)
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != 0600 || st.Size() == 0 {
			t.Fatalf("bad private file %s", name)
		}
		if p.save(name, []byte("replace")) == nil {
			t.Fatal("overwrote private file")
		}
	}
	sealed, _ := p.read("distribution.pk8")
	if !bytes.HasPrefix(sealed, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
		t.Fatal("unencrypted private key")
	}
	p.associated = true
	for range 2 {
		if err := p.run("ids"); err != nil {
			t.Fatal(err)
		}
		if err := p.run("signing"); err != nil {
			t.Fatal(err)
		}
	}
	if posts != 11 || len(caps["B1"]) != 3 || len(caps["B2"]) != 2 ||
		caps["B1"][2]["attributes"].(object)["capabilityType"] != "ASSOCIATED_DOMAINS" {
		t.Fatal("expected only a new app capability and app profile")
	}
	for _, name := range []string{"app.mobileprovision", "app-domains.mobileprovision"} {
		if _, err := os.Stat(filepath.Join(p.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	p.associated = false
	t.Setenv("PM_UDID", "invalid")
	if p.run("usb") == nil || posts != 11 {
		t.Fatal("invalid device accepted")
	}
	t.Setenv("PM_UDID", "00001234-ABCDEF0123456789")
	for range 2 {
		if err := p.run("usb"); err != nil {
			t.Fatal(err)
		}
	}
	if posts != 14 || len(devices) != 1 {
		t.Fatal("duplicate registration, profile or certificate")
	}
	for _, f := range []string{"usb-app.mobileprovision", "usb-provider.mobileprovision"} {
		if b, err := p.read(f); err != nil || len(b) == 0 {
			t.Fatal("missing usb profile")
		}
	}
	devices[0]["attributes"].(object)["status"] = "DISABLED"
	if p.run("usb") == nil || posts != 14 {
		t.Fatal("disabled device accepted")
	}
	certificates = nil
	if err := p.run("signing"); err == nil || posts != 14 {
		t.Fatal("replaced an unknown signing identity")
	}
}

func TestUnrelatedID(t *testing.T) {
	p := portal{base: "org.example.manager", client: &http.Client{Transport: transport(func(r *http.Request) *http.Response {
		if r.Method != "GET" || r.URL.Path != "/v1/bundleIds" {
			t.Fatal("touched unrelated bundle")
		}
		return response([]object{{"id": "other", "attributes": object{"identifier": "org.example.other", "platform": "IOS"}}})
	})}}
	if p.run("ids") == nil {
		t.Fatal("accepted wrong ID")
	}
}

func TestSetupGuards(t *testing.T) {
	before := os.Args
	defer func() { os.Args = before }()
	os.Args = []string{"apple", "ids"}
	t.Chdir("../../..")
	t.Setenv("PM_BUNDLE", "org.example.passkeys")
	t.Setenv("ASC_KEY_ID", "TESTABCDEF")
	t.Setenv("ASC_ISSUER", "11111111-2222-3333-4444-555555555555")
	repo, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	unsafe := filepath.Join(dir, "inside")
	if err := os.Symlink(repo, unsafe); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PM_KEYS", unsafe)
	if err := setup(); err == nil || !strings.Contains(err.Error(), "outside") {
		t.Fatalf("repository path must be refused: %v", err)
	}
	t.Setenv("PM_KEYS", dir)
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "AuthKey_TESTABCDEF.p8"), []byte("not a key"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := setup(); err == nil || !strings.Contains(err.Error(), "PEM") {
		t.Fatalf("invalid private key: %v", err)
	}
	p := portal{dir: dir}
	if err := p.save("app.mobileprovision", []byte("existing")); err != nil {
		t.Fatal(err)
	}
	if _, err := p.distribution(); err == nil {
		t.Fatal("replaced partial signing outputs")
	}
}

func TestIncompleteAppleResults(t *testing.T) {
	p := portal{client: &http.Client{Transport: transport(func(r *http.Request) *http.Response {
		if r.Method != "GET" {
			t.Fatal("unsafe mutation")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"data":[],"links":{"next":"next-page"}}`))}
	})}}
	if p.run("ids") == nil {
		t.Fatal("accepted a partial list")
	}
}
