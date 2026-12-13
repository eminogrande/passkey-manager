// Package core implements a small software WebAuthn authenticator. The host
// must check browser identity, get the privileged origin and obtain fresh user
// verification BEFORE calling Create, Get or GetFor. Never persist plaintext.
package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
)

const (
	magic      = "PMV1"
	headerSize = len(magic) + 16
	vaultInfo  = "passkey-manager/v1/vault/aes-256-gcm"
	maxSize    = 8 << 20
)

var errVault = errors.New("invalid or unsupported vault")
var errEncoding = errors.New("invalid base64url value")

func encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func decode(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || strings.ContainsAny(s, "\r\n") {
		return nil, errEncoding
	}
	return b, nil
}

func aead(root, salt []byte) (cipher.AEAD, error) {
	if len(root) != 32 {
		return nil, errors.New("expected 32-byte root PRF result")
	}
	key, err := hkdf.Key(sha256.New, root, salt, vaultInfo, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// Seal uses a fresh HKDF salt and GCM nonce for every snapshot. Layout:
// PMV1 || salt[16] || nonce[12] || ciphertext || tag[16].
func Seal(rootPRF, vault []byte) ([]byte, error) {
	if len(vault) > maxSize {
		return nil, errVault
	}
	header := make([]byte, headerSize)
	copy(header, magic)
	rand.Read(header[len(magic):])
	c, err := aead(rootPRF, header[len(magic):])
	if err != nil {
		return nil, err
	}
	return c.Seal(header, nil, vault, header), nil
}

// Open authenticates the version, salt and contents; it does not detect replay.
func Open(rootPRF, blob []byte) ([]byte, error) {
	if len(blob) < headerSize || string(blob[:len(magic)]) != magic {
		return nil, errVault
	}
	c, err := aead(rootPRF, blob[len(magic):headerSize])
	if err != nil {
		return nil, err
	}
	if len(blob) > headerSize+c.Overhead()+maxSize {
		return nil, errVault
	}
	return c.Open(nil, nil, blob[headerSize:], blob[:headerSize])
}

// Only this metadata may leave the provider for the local account selector.
type Entry struct {
	ID         string `json:"id"`
	RP         string `json:"rp"`
	Name       string `json:"name"`
	PRF        bool   `json:"prf"`
	UserHandle string `json:"userHandle"`
}

// Keep passkeys in the FIDO Credential Exchange Format (CXF) representation.
// An absent extension is meaningful: a new seed cannot recover an old identity.
type credential struct {
	Type       string `json:"type"`
	ID         string `json:"credentialId"`
	RP         string `json:"rpId"`
	Name       string `json:"username"`
	Display    string `json:"userDisplayName"`
	User       string `json:"userHandle"`
	Key        string `json:"key"`
	Extensions struct {
		HMAC *hmacCredentials `json:"hmacCredentials,omitempty"`
	} `json:"fido2Extensions"`
}
type hmacCredentials struct {
	Algorithm string `json:"algorithm"`
	With      string `json:"credWithUV"`
	Without   string `json:"credWithoutUV"`
}
type store struct {
	Version     int          `json:"version"`
	Credentials []credential `json:"credentials"`
}

func (c credential) privateKey() (*ecdsa.PrivateKey, error) {
	der, err := decode(c.Key)
	if err != nil {
		return nil, errVault
	}
	defer clear(der)
	anyKey, err := x509.ParsePKCS8PrivateKey(der)
	key, ok := anyKey.(*ecdsa.PrivateKey)
	if err != nil || !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("expected PKCS#8 P-256 key")
	}
	return key, nil
}

func (s store) validate() error {
	if s.Version != 1 || s.Credentials == nil {
		return errVault
	}
	seen := make(map[string]bool)
	for _, c := range s.Credentials {
		id, err := decode(c.ID)
		if err != nil || len(id) == 0 || len(id) > 1023 || seen[c.ID] {
			return errors.New("invalid or duplicate credential ID")
		}
		seen[c.ID] = true
		user, err := decode(c.User)
		if c.Type != "passkey" || !validRP(c.RP) || c.Name == "" || err != nil || len(user) == 0 || len(user) > 64 {
			return errVault
		}
		if len(c.Key) > 1024 {
			return errVault
		}
		if _, err = c.privateKey(); err != nil {
			return err
		}
		if h := c.Extensions.HMAC; h != nil {
			if h.Algorithm != "hmac-sha256" {
				return errors.New("unsupported HMAC algorithm")
			}
			for _, seed := range []string{h.With, h.Without} {
				b, e := decode(seed)
				if e != nil || len(b) != 32 {
					return errors.New("expected 32-byte HMAC credential")
				}
				clear(b)
			}
		}
	}
	return nil
}

func load(vault []byte) (store, error) {
	var s store
	if len(vault) == 0 {
		return store{1, []credential{}}, nil
	}
	if len(vault) > maxSize || json.Unmarshal(vault, &s) != nil {
		return s, errVault
	}
	return s, s.validate()
}

func (s store) save() ([]byte, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(s)
	if len(b) > maxSize {
		return nil, errVault
	}
	return b, err
}

func List(vault []byte) ([]Entry, error) {
	s, err := load(vault)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(s.Credentials))
	for _, c := range s.Credentials {
		out = append(out, Entry{ID: c.ID, RP: c.RP, Name: c.Name, PRF: c.Extensions.HMAC != nil, UserHandle: c.User})
	}
	return out, nil
}

// Merge appends unseen passkeys in incoming order. A shared ID must match
// every field, including the private key and both HMAC credentials.
func Merge(vault, incoming []byte) ([]byte, error) {
	local, err := load(vault)
	if err != nil {
		return nil, err
	}
	remote, err := load(incoming)
	if err != nil {
		return nil, err
	}

	byID := make(map[string]credential, len(local.Credentials))
	for _, c := range local.Credentials {
		byID[c.ID] = c
	}
	for _, c := range remote.Credentials {
		if old, ok := byID[c.ID]; !ok {
			local.Credentials = append(local.Credentials, c)
		} else if !reflect.DeepEqual(old, c) {
			return nil, errors.New("conflicting passkeys share a credential ID")
		}
	}
	if len(local.Credentials) == len(byID) {
		return append([]byte(nil), vault...), nil
	}
	return local.save()
}

// ImportCXF accepts a passkey dictionary, item, account or exchange payload.
// Non-passkey credentials and unrelated extension fields are ignored. A
// conflicting ID or malformed passkey aborts the whole import.
func ImportCXF(vault, exchange []byte) ([]byte, error) {
	s, err := load(vault)
	if err != nil {
		return nil, err
	}
	count := len(s.Credentials)
	type item struct {
		Credentials []json.RawMessage `json:"credentials"`
	}
	type account struct {
		Items []item `json:"items"`
	}
	var payload struct {
		item
		account
		Accounts []account `json:"accounts"`
		Type     string    `json:"type"`
	}
	if len(exchange) > maxSize || json.Unmarshal(exchange, &payload) != nil {
		return nil, errors.New("invalid CXF JSON")
	}
	items := append(payload.Items, payload.item)
	if payload.Type == "passkey" {
		items = append(items, item{[]json.RawMessage{exchange}})
	}
	for _, a := range payload.Accounts {
		items = append(items, a.Items...)
	}
	for _, i := range items {
		for _, raw := range i.Credentials {
			var meta struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(raw, &meta) != nil {
				return nil, errVault
			}
			if meta.Type != "passkey" {
				continue
			}
			var c credential
			if json.Unmarshal(raw, &c) != nil {
				return nil, errVault
			}
			s.Credentials = append(s.Credentials, c)
		}
	}
	if count == len(s.Credentials) {
		return nil, errors.New("no CXF passkeys found")
	}
	return s.save()
}
