package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"strings"
)

type object = map[string]any
type descriptor struct{ Type, ID string }
type inputs struct{ First, Second *string }
type prfRequest struct {
	Eval             *inputs
	EvalByCredential map[string]inputs
}
type options struct {
	Challenge        string
	RP               struct{ ID string }
	RPID             string
	User             struct{ ID, Name, DisplayName string }
	PubKeyCredParams []struct {
		Type string
		Alg  int
	}
	AllowCredentials, ExcludeCredentials []descriptor
	AuthenticatorSelection               struct{ AuthenticatorAttachment string }
	Extensions                           struct {
		PRF       *prfRequest
		CredProps bool
	}
}

var errRequest = errors.New("invalid WebAuthn request")

// IP literals and native app origins are unsupported. The browser also
// validates registrability before forwarding a request.
func validRP(rp string) bool {
	if len(rp) > 253 || !strings.Contains(rp, ".") {
		return false
	}
	for _, label := range strings.Split(rp, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	return strings.ContainsAny(rp[strings.LastIndexByte(rp, '.')+1:], "abcdefghijklmnopqrstuvwxyz")
}

// ICANN and private rules, normalized to match the browser's ASCII hostname.
// Public suffix data is bundled at build time. No DNS or network lookup.
//
//go:embed public_suffix_list.dat
var suffixes string

// The pinned browser enforces WebAuthn scope. Independently require a
// complete label boundary and never cross a shared suffix such as co.uk.
// A PSL exception makes its immediate parent the public suffix.
func permitsRP(host, rp string) bool {
	if host == rp {
		return true
	}
	if !validRP(rp) || !strings.HasSuffix(host, "."+rp) {
		return false
	}
	rule := func(s string) bool { return strings.Contains(suffixes, "\n"+s+"\n") }
	for name := host; ; {
		_, parent, _ := strings.Cut(name, ".")
		if rule("!" + name) {
			return name == rp
		}
		if rule(name) || rule("*."+parent) {
			return false
		}
		if name == rp {
			return true
		}
		name = parent
	}
}

func parse(raw, origin string, create bool) (*options, error) {
	var o options
	if len(raw) > 1<<20 || json.Unmarshal([]byte(raw), &o) != nil || o.Challenge == "" {
		return nil, errRequest
	}
	if _, err := decode(o.Challenge); err != nil {
		return nil, errRequest
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.User != nil || !validRP(u.Hostname()) || strings.TrimSuffix(origin, "/") != "https://"+u.Host || strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("invalid HTTPS origin")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return nil, errRequest
		}
	}
	if create {
		o.RPID = o.RP.ID
	}
	if o.RPID == "" {
		o.RPID = u.Hostname()
	}
	if !permitsRP(u.Hostname(), o.RPID) {
		return nil, errors.New("RP ID is outside this origin's domain")
	}

	if p := o.Extensions.PRF; p != nil && p.EvalByCredential != nil {
		if create {
			return nil, errRequest
		}
		for id := range p.EvalByCredential {
			if _, err := decode(id); err != nil || id == "" || !includes(o.AllowCredentials, id) {
				return nil, errRequest
			}
		}
	}
	return &o, nil
}

func includes(list []descriptor, id string) bool {
	for _, d := range list {
		if d.Type == "public-key" && d.ID == id {
			return true
		}
	}
	return false
}

func (o *options) clientData(origin, kind string, browserHash []byte) (string, []byte, error) {
	// In a privileged browser request the browser owns clientDataJSON.
	// Android requires a placeholder; sign the browser's hash unchanged.
	if len(browserHash) != 0 {
		if len(browserHash) != 32 {
			return "", nil, errors.New("invalid browser client data hash")
		}
		return encode([]byte("{}")), browserHash, nil
	}
	// Standalone client for host tests (never a substitute for a browser hash).
	data, err := json.Marshal(struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}{kind, o.Challenge, strings.TrimSuffix(origin, "/"), false})
	digest := sha256.Sum256(data)
	return encode(data), digest[:], err
}

// WebAuthn Level 3 §10.1.4: preprocess raw eval inputs exactly once.
// The credential is already the HMAC key, including on CXF import.
func evaluate(seed, input []byte) string {
	hash := sha256.New()
	hash.Write([]byte("WebAuthn PRF\x00"))
	hash.Write(input)
	mac := hmac.New(sha256.New, seed)
	mac.Write(hash.Sum(nil))
	return encode(mac.Sum(nil))
}

func (o *options) extensions(c credential, create bool) (object, error) {
	out := object{}
	if create && o.Extensions.CredProps {
		out["credProps"] = object{"rk": true}
	}
	p := o.Extensions.PRF
	if p == nil {
		return out, nil
	}
	prf := object{}
	out["prf"] = prf
	h := c.Extensions.HMAC
	if create {
		prf["enabled"] = h != nil
	}
	ev := p.Eval
	if specific, ok := p.EvalByCredential[c.ID]; ok {
		ev = &specific
	}
	if ev == nil || h == nil {
		return out, nil
	}
	if ev.First == nil {
		return nil, errRequest
	}
	seed, err := decode(h.With)
	if err != nil {
		return nil, err
	}
	defer clear(seed)
	results := object{}
	for name, encoded := range map[string]*string{"first": ev.First, "second": ev.Second} {
		if encoded == nil {
			continue
		}
		value, err := decode(*encoded)
		if err != nil {
			return nil, errRequest
		}
		results[name] = evaluate(seed, value)
	}
	prf["results"] = results
	return out, nil
}

// All credentials are discoverable, backup eligible (BE), and require
// presence and verification (UP, UV). BS is unknown, counter always zero.
func authData(rp string, registration bool) []byte {
	digest := sha256.Sum256([]byte(rp))
	flags := byte(0x01 | 0x04 | 0x08)
	if registration {
		flags |= 0x40
	}
	return append(digest[:], flags, 0, 0, 0, 0)
}

// Fixed canonical CBOR for a P-256 ES256 key and the "none" attestation.
// The credential ID is always 32 bytes. authData is always 164 bytes.
func attestation(rp string, id, point []byte) ([]byte, []byte) {
	data := authData(rp, true)
	data = append(data, make([]byte, 16)...) // AAGUID
	data = append(data, 0, 32)
	data = append(data, id...)
	// COSE_Key {1:2, 3:-7, -1:1, -2:x, -3:y}.
	data = append(data, 0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32)
	data = append(data, point[1:33]...)
	data = append(data, 0x22, 0x58, 32)
	data = append(data, point[33:]...)
	att := []byte("\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58")
	att = append(att, byte(len(data)))
	return data, append(att, data...)
}

func (o *options) response(c credential, fields object, create bool) (string, error) {
	ext, err := o.extensions(c, create)
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(object{
		"id": c.ID, "rawId": c.ID, "type": "public-key",
		"authenticatorAttachment": "platform", "response": fields,
		"clientExtensionResults": ext,
	})
	return string(data), err
}

func random32() []byte {
	b := make([]byte, 32)
	rand.Read(b)
	return b
}

// Create produces an ES256 resident passkey and returns a NEW plaintext
// snapshot. Persist its sealed form successfully before returning the response.
func Create(vault []byte, optionsJSON, origin string, clientDataHash []byte) ([]byte, string, error) {
	o, err := parse(optionsJSON, origin, true)
	if err != nil {
		return nil, "", err
	}
	es256 := false
	for _, p := range o.PubKeyCredParams {
		if p.Type == "public-key" && p.Alg == -7 {
			es256 = true
		}
	}
	if !es256 || o.AuthenticatorSelection.AuthenticatorAttachment == "cross-platform" {
		return nil, "", errors.New("requires platform ES256")
	}
	user, err := decode(o.User.ID)
	if err != nil || len(user) == 0 || len(user) > 64 || o.User.Name == "" {
		return nil, "", errRequest
	}
	client, _, err := o.clientData(origin, "webauthn.create", clientDataHash)
	if err != nil {
		return nil, "", err
	}
	s, err := load(vault)
	if err != nil {
		return nil, "", err
	}
	for _, c := range s.Credentials {
		if c.RP == o.RPID && includes(o.ExcludeCredentials, c.ID) {
			return nil, "", errors.New("excluded credential already registered")
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	secret, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, "", err
	}
	defer clear(secret)
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, "", err
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		return nil, "", err
	}
	id := random32()
	c := credential{Type: "passkey", ID: encode(id), RP: o.RPID, Name: o.User.Name, Display: o.User.DisplayName, User: o.User.ID, Key: encode(secret)}
	c.Extensions.HMAC = &hmacCredentials{"hmac-sha256", encode(random32()), encode(random32())}
	auth, att := attestation(c.RP, id, point)
	response, err := o.response(c, object{
		"clientDataJSON": client, "attestationObject": encode(att),
		"authenticatorData": encode(auth), "transports": []string{"internal"},
		"publicKeyAlgorithm": -7, "publicKey": encode(public),
	}, true)
	if err != nil {
		return nil, "", err
	}
	s.Credentials = append(s.Credentials, c)
	snapshot, err := s.save()
	if err != nil {
		return nil, "", err
	}
	return snapshot, response, nil
}

// Get requires an unambiguous match. Use GetFor after account selection.
func Get(vault []byte, optionsJSON, origin string, clientDataHash []byte) (string, error) {
	return GetFor(vault, optionsJSON, origin, clientDataHash, "")
}

func GetFor(vault []byte, optionsJSON, origin string, clientDataHash []byte, id string) (string, error) {
	o, err := parse(optionsJSON, origin, false)
	if err != nil {
		return "", err
	}
	client, digest, err := o.clientData(origin, "webauthn.get", clientDataHash)
	if err != nil {
		return "", err
	}
	s, err := load(vault)
	if err != nil {
		return "", err
	}
	var selected *credential
	for i, c := range s.Credentials {
		if c.RP != o.RPID || (id != "" && id != c.ID) || (len(o.AllowCredentials) > 0 && !includes(o.AllowCredentials, c.ID)) {
			continue
		}
		if selected != nil {
			return "", errors.New("choose a credential")
		}
		selected = &s.Credentials[i]
	}
	if selected == nil {
		return "", errors.New("no matching passkey")
	}
	c := *selected
	key, err := c.privateKey()
	if err != nil {
		return "", err
	}
	auth := authData(c.RP, false)
	input := sha256.Sum256(append(auth, digest...))
	sig, err := ecdsa.SignASN1(rand.Reader, key, input[:])
	if err != nil {
		return "", err
	}
	return o.response(c, object{"clientDataJSON": client, "authenticatorData": encode(auth),
		"signature": encode(sig), "userHandle": c.User}, false)
}
