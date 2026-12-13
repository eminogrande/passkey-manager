// Optional, one-time App Store Connect setup. Run from the project root with
// a team API key. Only explicit IDs and missing resources are created.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

type object = map[string]any
type portal struct {
	base, dir, token string
	client           *http.Client
	associated       bool
	device           string // Apple resource ID for one registered USB test device
}
type resource struct {
	ID, Type   string
	Attributes struct {
		Identifier, Platform, CapabilityType, CertificateType, CertificateContent string
		Name, ProfileState, ProfileType, ProfileContent                           string
		UDID, DeviceClass, Status                                                 string
	}
}

func jwt(p8 []byte, issuer, kid string) (string, error) {
	block, _ := pem.Decode(p8)
	if block == nil {
		return "", errors.New("expected PEM API key")
	}
	defer clear(block.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(*ecdsa.PrivateKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return "", errors.New("expected P-256 API key")
	}
	part := func(v object) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	t := time.Now().Unix()
	header := part(object{"alg": "ES256", "typ": "JWT", "kid": kid})
	claims := part(object{"iss": issuer, "iat": t - 10, "exp": t + 600, "aud": "appstoreconnect-v1"})
	msg := header + "." + claims
	hash := sha256.Sum256([]byte(msg))
	r, s, err := ecdsa.Sign(rand.Reader, key, hash[:])
	if err != nil {
		return "", err
	}
	var sig [64]byte
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return msg + "." + base64.RawURLEncoding.EncodeToString(sig[:]), nil
}

// Never follow an API redirect, send credentials elsewhere, or log response
// bodies. No PATCH, PUT or DELETE operations are supported.
func (p portal) api(path string, data object, result any) error {
	method := http.MethodGet
	var body []byte
	if data != nil {
		method = http.MethodPost
		body, _ = json.Marshal(object{"data": data})
	}
	req, err := http.NewRequest(method, "https://api.appstoreconnect.apple.com/v1/"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)
	if data != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 && resp.StatusCode != 201 {
		return fmt.Errorf("%s %s returned HTTP %d", method, req.URL.Path, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(result)
}
func (p portal) list(path string, filter url.Values) ([]resource, error) {
	if filter == nil {
		filter = url.Values{}
	}
	filter.Set("limit", "200")
	var response struct {
		Data  []resource
		Links struct{ Next string }
	}
	if err := p.api(path+"?"+filter.Encode(), nil, &response); err != nil {
		return nil, err
	}
	if response.Data == nil || response.Links.Next != "" {
		return nil, errors.New("incomplete Apple result set, stopping before creating duplicates")
	}
	return response.Data, nil
}
func (p portal) create(kind string, attrs, relations object) (resource, error) {
	body := object{"type": kind, "attributes": attrs}
	if relations != nil {
		body["relationships"] = relations
	}
	var response struct{ Data resource }
	err := p.api(kind, body, &response)
	if err == nil && (response.Data.ID == "" || response.Data.Type != kind) {
		err = errors.New("unexpected Apple response")
	}
	return response.Data, err
}
func bundleLink(id string) object {
	return object{"bundleId": object{"data": object{"type": "bundleIds", "id": id}}}
}
func label(bundle string) string {
	digest := sha256.Sum256([]byte(bundle))
	return fmt.Sprintf("Passkey Manager %x", digest[:6])
}

func (p portal) bundle(name string, setup bool) (string, error) {
	rows, err := p.list("bundleIds", url.Values{"filter[identifier]": {name}})
	if err != nil {
		return "", err
	}
	if len(rows) == 0 && setup {
		row, err := p.create("bundleIds", object{"identifier": name, "name": label(name), "platform": "IOS"}, nil)
		if err != nil {
			return "", err
		}
		rows = append(rows, row)
	}
	if len(rows) != 1 || rows[0].Attributes.Identifier != name || rows[0].ID == "" || (rows[0].Attributes.Platform != "IOS" && rows[0].Attributes.Platform != "UNIVERSAL") {
		return "", fmt.Errorf("expected one exact iOS bundle ID for %s, check the ids step", name)
	}
	id := rows[0].ID
	caps, err := p.list("bundleIds/"+url.PathEscape(id)+"/bundleIdCapabilities", nil)
	if err != nil {
		return "", err
	}
	enabled := map[string]bool{}
	for _, c := range caps {
		enabled[c.Attributes.CapabilityType] = true
	}
	required := []string{"APP_GROUPS", "AUTOFILL_CREDENTIAL_PROVIDER"}
	if p.associated && name == p.base {
		required = append(required, "ASSOCIATED_DOMAINS")
	}
	for _, cap := range required {
		if enabled[cap] {
			continue
		}
		if !setup {
			return "", fmt.Errorf("run ids first, %s lacks %s", name, cap)
		}
		if _, err = p.create("bundleIdCapabilities", object{"capabilityType": cap}, bundleLink(id)); err != nil {
			return "", err
		}
	}
	return id, nil
}

func (p portal) read(name string) ([]byte, error) {
	file := filepath.Join(p.dir, name)
	info, err := os.Lstat(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > 8<<20 {
		return nil, fmt.Errorf("check %s, expected a regular nonempty file", name)
	}
	return os.ReadFile(file)
}
func (p portal) save(name string, data []byte) error {
	f, err := os.OpenFile(filepath.Join(p.dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Sync(), f.Close())
}
func openssl(input []byte, args ...string) ([]byte, error) {
	cmd := exec.Command("openssl", args...)
	cmd.Stdin = bytes.NewReader(input)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("openssl %s failed, check OpenSSL and the saved password", args[0])
	}
	return out, nil
}

// Save the encrypted CSR key before the first certificate POST. A retry can
// find an already-issued certificate even when its HTTP response was lost.
func (p portal) distribution() (resource, error) {
	var empty resource
	p12, err := p.read("distribution.p12")
	if err != nil {
		return empty, err
	}
	stored, err := p.read("distribution.pk8")
	if err != nil {
		return empty, err
	}
	password, err := p.read("password.txt")
	if err != nil {
		return empty, err
	}
	pass := "file:" + filepath.Join(p.dir, "password.txt")
	var plain []byte
	var saved *pem.Block
	switch {
	case p12 != nil:
		plain, err = openssl(p12, "pkcs12", "-passin", pass, "-nocerts", "-nodes")
		if err != nil {
			return empty, err
		}
		cert, err := openssl(p12, "pkcs12", "-passin", pass, "-clcerts", "-nokeys")
		if err != nil {
			return empty, err
		}
		saved, _ = pem.Decode(cert)
		if saved == nil {
			return empty, errors.New("no certificate in distribution.p12")
		}
	case stored != nil:
		plain, err = openssl(stored, "pkcs8", "-passin", pass)
		if err != nil {
			return empty, err
		}
	default:
		for _, name := range []string{"app.mobileprovision", "app-domains.mobileprovision", "provider.mobileprovision"} {
			existing, err := p.read(name)
			if err != nil {
				return empty, err
			}
			if existing != nil || password != nil {
				return empty, errors.New("existing signing outputs without a matching key, refusing to replace them")
			}
		}
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return empty, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return empty, err
		}
		plain = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		clear(der)
		if err = p.save("password.txt", []byte(rand.Text()+rand.Text())); err != nil {
			return empty, err
		}
		sealed, err := openssl(plain, "pkcs8", "-topk8", "-v2", "aes-256-cbc", "-iter", "200000", "-passout", pass)
		if err != nil {
			return empty, err
		}
		if err = p.save("distribution.pk8", sealed); err != nil {
			return empty, err
		}
	}
	defer clear(plain)
	block, _ := pem.Decode(plain)
	if block == nil {
		return empty, errors.New("missing RSA key")
	}
	defer clear(block.Bytes)
	value, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := value.(*rsa.PrivateKey)
	if err != nil || !ok {
		return empty, errors.New("expected RSA distribution key")
	}

	matches := func(row resource) *x509.Certificate {
		der, _ := base64.StdEncoding.DecodeString(row.Attributes.CertificateContent)
		cert, e := x509.ParseCertificate(der)
		if e != nil || row.Attributes.CertificateType != "DISTRIBUTION" || !key.PublicKey.Equal(cert.PublicKey) || (saved != nil && !bytes.Equal(saved.Bytes, der)) {
			return nil
		}
		return cert
	}
	rows, err := p.list("certificates", url.Values{"filter[certificateType]": {"DISTRIBUTION"}, "fields[certificates]": {"certificateType,certificateContent"}})
	if err != nil {
		return empty, err
	}
	var row resource
	for _, r := range rows {
		if r.ID == "" || r.Attributes.CertificateContent == "" {
			return empty, errors.New("Apple did not return complete certificate data")
		}
		if matches(r) != nil {
			row = r
			break
		}
	}
	if row.ID == "" {
		if saved != nil {
			return empty, errors.New("saved distribution certificate not found on this team")
		}
		csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "Passkey Manager Distribution"}}, key)
		if e != nil {
			return empty, e
		}
		req := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})
		row, err = p.create("certificates", object{"certificateType": "DISTRIBUTION", "csrContent": string(req)}, nil)
		if err != nil {
			return empty, err
		}
	}
	cert := matches(row)
	if cert == nil || !time.Now().Before(cert.NotAfter) {
		return empty, errors.New("wrong or expired distribution certificate")
	}
	if saved == nil {
		// The Keychain importer on older macOS versions requires legacy PBE.
		data := append(plain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
		defer clear(data)
		p12, err = openssl(data, "pkcs12", "-export", "-passout", pass, "-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1", "-iter", "50000")
		if err != nil {
			return empty, err
		}
		err = p.save("distribution.p12", p12)
	}
	return row, err
}

// Only the local usb command registers a device. Never include its UDID in logs.
func (p portal) register(udid string) (string, error) {
	if !regexp.MustCompile(`(?i)^([0-9a-f]{40}|[0-9a-f]{8}-[0-9a-f]{16})$`).MatchString(udid) {
		return "", errors.New("connect exactly one iPhone via USB")
	}
	rows, err := p.list("devices", url.Values{"filter[udid]": {udid}})
	if err != nil {
		return "", err
	}
	if len(rows) == 0 {
		row, err := p.create("devices", object{"udid": udid, "platform": "IOS", "name": "Passkey Manager iPhone"}, nil)
		if err != nil {
			return "", err
		}
		rows = append(rows, row)
	}
	if len(rows) == 1 {
		a := rows[0].Attributes
		if rows[0].ID != "" && strings.EqualFold(a.UDID, udid) && a.Platform == "IOS" && a.Status == "ENABLED" && a.DeviceClass == "IPHONE" {
			return rows[0].ID, nil
		}
	}
	return "", errors.New("check that this iPhone is enabled on the Apple developer team")
}

func (p portal) profile(file, bundle, id, certID string) error {
	name := label(bundle + " " + certID)
	kind := "IOS_APP_STORE"
	if p.device != "" {
		kind = "IOS_APP_ADHOC"
		name = label(bundle + " " + certID + " usb " + p.device)
		file = "usb-" + file
	} else if p.associated && bundle == p.base {
		// Keep the original profile intact when adding the capability later.
		name = label(bundle + " " + certID + " associated")
		file = "app-domains.mobileprovision"
	}
	previous, err := p.read(file)
	if err != nil {
		return err
	}
	rows, err := p.list("profiles", url.Values{"filter[name]": {name}, "fields[profiles]": {"name,profileType,profileState,profileContent"}})
	if err != nil {
		return err
	}
	if len(rows) == 0 && previous == nil {
		links := bundleLink(id)
		links["certificates"] = object{"data": []object{{"type": "certificates", "id": certID}}}
		if p.device != "" {
			links["devices"] = object{"data": []object{{"type": "devices", "id": p.device}}}
		}
		row, err := p.create("profiles", object{"name": name, "profileType": kind}, links)
		if err != nil {
			return err
		}
		rows = append(rows, row)
	}
	if len(rows) != 1 {
		return fmt.Errorf("check existing %s and its Apple profile", file)
	}
	a := rows[0].Attributes
	blob, err := base64.StdEncoding.DecodeString(a.ProfileContent)
	if err != nil || len(blob) == 0 || a.Name != name || a.ProfileState != "ACTIVE" || a.ProfileType != kind {
		return fmt.Errorf("invalid Apple profile for %s", bundle)
	}
	// Check the CMS signature and expected IDs. Xcode CI also checks the
	// signed entitlements, distribution certificate and team before upload.
	xml, err := openssl(blob, "cms", "-verify", "-inform", "DER", "-noverify")
	appID := regexp.MustCompile(`<key>application-identifier</key>\s*<string>[A-Z0-9]+\.` + regexp.QuoteMeta(bundle) + `</string>`)
	if err != nil || !appID.Match(xml) || !bytes.Contains(xml, []byte("<string>group."+p.base+"</string>")) {
		return fmt.Errorf("check profile for %s and assign group.%s to both IDs", bundle, p.base)
	}
	if p.associated && bundle == p.base && !bytes.Contains(xml, []byte("<key>com.apple.developer.associated-domains</key>")) {
		return errors.New("the app profile needs Associated Domains")
	}
	if bytes.Equal(previous, blob) {
		return nil
	}
	return p.save(file, blob)
}

func (p portal) run(action string) error {
	ids := make([]string, 2)
	names := []string{p.base, p.base + ".provider"}
	for i, name := range names {
		id, err := p.bundle(name, action == "ids" || action == "usb-ids")
		if err != nil {
			return err
		}
		ids[i] = id
	}
	if action == "usb-ids" {
		fmt.Printf("In Apple Developer, assign group.%s to both %s and %s.\n", p.base, names[0], names[1])
		return nil
	}
	if action == "usb" {
		device, err := p.register(os.Getenv("PM_UDID"))
		if err != nil {
			return err
		}
		p.device = device
	}
	if action == "ids" {
		fmt.Printf("In Apple Developer, register group.%s and assign it to both %s and %s.\nCreate the app in App Store Connect using %s. Then run the signing step.\n", p.base, names[0], names[1], p.base)
		return nil
	}
	cert, err := p.distribution()
	if err != nil {
		return err
	}
	for i, file := range []string{"app.mobileprovision", "provider.mobileprovision"} {
		if err = p.profile(file, names[i], ids[i], cert.ID); err != nil {
			return err
		}
	}
	fmt.Println("Signing assets are in PM_KEYS. Keep that directory private.")
	return nil
}

func setup() error {
	if len(os.Args) != 2 || (os.Args[1] != "ids" && os.Args[1] != "signing" && os.Args[1] != "usb-ids" && os.Args[1] != "usb") {
		return errors.New("usage: go run ./ios/ci/apple ids|signing|usb-ids|usb")
	}
	base, dir := os.Getenv("PM_BUNDLE"), os.Getenv("PM_KEYS")
	issuer, kid := os.Getenv("ASC_ISSUER"), os.Getenv("ASC_KEY_ID")
	if !regexp.MustCompile(`^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$`).MatchString(base) || !regexp.MustCompile(`^[A-Z0-9]{10}$`).MatchString(kid) || !regexp.MustCompile(`(?i)^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$`).MatchString(issuer) {
		return errors.New("set PM_BUNDLE, ASC_KEY_ID and ASC_ISSUER")
	}
	if _, err := os.Stat("ios/ci/apple/main.go"); err != nil {
		return errors.New("run from the passkey-manager repository root")
	}
	if os.Args[1] == "signing" {
		if _, err := exec.LookPath("openssl"); err != nil {
			return errors.New("signing requires OpenSSL 3")
		}
	}
	if !filepath.IsAbs(dir) {
		return errors.New("PM_KEYS must be absolute")
	}
	repo, err := filepath.Abs(".")
	if err != nil {
		return err
	}
	repo, err = filepath.EvalSymlinks(repo)
	if err != nil {
		return err
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 || strings.HasPrefix(dir+"/", repo+"/") {
		return errors.New("PM_KEYS must be a private directory outside the repository (mode 0700)")
	}
	lock, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return errors.New("cannot exclusively lock PM_KEYS")
	}
	p := portal{base: base, dir: dir, client: &http.Client{Timeout: 45 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	p.associated = !strings.HasPrefix(os.Args[1], "usb") && os.Getenv("PM_UNLOCK_DOMAIN") != ""
	p8, err := p.read("AuthKey_" + kid + ".p8")
	if err != nil {
		return err
	}
	defer clear(p8)
	p.token, err = jwt(p8, issuer, kid)
	if err != nil {
		return err
	}
	return p.run(os.Args[1])
}
func main() {
	if err := setup(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
