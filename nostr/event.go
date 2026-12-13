package nostr

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"pm/core"
)

const (
	kind          = 30078 // NIP-78 application-specific, addressable data
	identifier    = "pm/pkv/v1"
	maxCiphertext = 1 << 20
	maxRelays     = 5
	subID         = "pkv" // one subscription per connection
)

type event struct {
	ID        string     `json:"id"`
	PubKey    string     `json:"pubkey"`
	CreatedAt int64      `json:"created_at"`
	Kind      int        `json:"kind"`
	Tags      [][]string `json:"tags"`
	Content   string     `json:"content"`
	Sig       string     `json:"sig"`
}

// Only our fixed tags, hexadecimal keys and padded base64 are accepted.
// Their JSON encodings need no HTML or Unicode escaping under NIP-01.
func (e event) digest() []byte {
	encoded, _ := json.Marshal([]any{0, e.PubKey, e.CreatedAt, e.Kind, e.Tags, e.Content})
	id := sha256.Sum256(encoded)
	return id[:]
}

func checkCiphertext(root, ciphertext []byte) error {
	if len(ciphertext) > maxCiphertext {
		return errors.New("nostr: encrypted backup exceeds 1 MiB")
	}
	plain, err := core.Open(root, ciphertext)
	clear(plain)
	if err != nil {
		return errors.New("nostr: expected an authenticated encrypted vault")
	}
	return nil
}

func snapshot(root, ciphertext []byte, createdAt int64) (event, error) {
	// Refuse plaintext or a vault sealed under a different root before dialing.
	if err := checkCiphertext(root, ciphertext); err != nil {
		return event{}, err
	}
	secret, err := derive(root)
	if err != nil {
		return event{}, err
	}
	e := event{
		PubKey:    hex.EncodeToString(bytes32(multiply(generator, secret).x)),
		CreatedAt: createdAt, Kind: kind,
		Tags:    [][]string{{"d", identifier}},
		Content: base64.StdEncoding.EncodeToString(ciphertext),
	}
	digest := e.digest()
	e.ID = hex.EncodeToString(digest)
	var aux [32]byte
	rand.Read(aux[:])
	sig, err := sign(secret, digest, aux[:])
	if err != nil {
		return event{}, err
	}
	e.Sig = hex.EncodeToString(sig)
	return e, nil
}

func (e event) validate(pub string) ([]byte, bool) {
	if len(pub) != 64 || e.PubKey != pub || e.Kind != kind || e.CreatedAt <= 0 ||
		len(e.Tags) != 1 || len(e.Tags[0]) != 2 || e.Tags[0][0] != "d" || e.Tags[0][1] != identifier ||
		len(e.Sig) != 128 || len(e.Content) > base64.StdEncoding.EncodedLen(maxCiphertext) ||
		strings.ContainsAny(e.Content, "\r\n") || strings.ToLower(pub) != pub || strings.ToLower(e.Sig) != e.Sig {
		return nil, false
	}
	msg := e.digest()
	if e.ID != hex.EncodeToString(msg) {
		return nil, false
	}
	key, err := hex.DecodeString(pub)
	if err != nil {
		return nil, false
	}
	sig, err := hex.DecodeString(e.Sig)
	if err != nil || !verify(key, msg, sig) {
		return nil, false
	}
	data, err := base64.StdEncoding.Strict().DecodeString(e.Content)
	if err != nil || len(data) == 0 || len(data) > maxCiphertext {
		return nil, false
	}
	return data, true
}

func (s *socket) sendJSON(parts ...any) error {
	msg, err := json.Marshal(parts)
	if err != nil {
		return err
	}
	return s.send(1, msg)
}

func (s *socket) next() (string, string, json.RawMessage, error) {
	data, err := s.receive()
	if err != nil {
		return "", "", nil, err
	}
	var parts [4]json.RawMessage
	var op, id string
	if json.Unmarshal(data, &parts) != nil || json.Unmarshal(parts[0], &op) != nil || json.Unmarshal(parts[1], &id) != nil {
		return "", "", nil, errors.New("nostr: malformed relay response")
	}
	return op, id, parts[2], nil
}

func (s *socket) finish() {
	s.send(8, []byte{3, 232}) // normal closure, 1000
	s.Close()
}

// Validate the whole list before dialing. Each worker owns its result slot.
func fanOut(relays []string, run func(int, string) error) (int, error) {
	if len(relays) == 0 || len(relays) > maxRelays {
		return 0, errors.New("nostr: supply one to five relays")
	}
	for i, relay := range relays {
		if _, err := parseRelay(relay); err != nil {
			return 0, err
		}
		if slices.Contains(relays[:i], relay) {
			return 0, errors.New("nostr: duplicate relay")
		}
	}
	var wg sync.WaitGroup
	failures := make([]error, len(relays))
	for i, relay := range relays {
		wg.Go(func() { failures[i] = run(i, relay) })
	}
	wg.Wait()
	count := 0
	for _, err := range failures {
		if err == nil {
			count++
		}
	}
	if count == 0 {
		return 0, failures[0]
	}
	return count, nil
}

// Prepare authenticates and signs a vault offline. Store the exact returned
// string for retries. It contains no secret other than the encrypted snapshot.
func Prepare(root, ciphertext []byte) (string, error) {
	e, err := snapshot(root, ciphertext, time.Now().Unix())
	if err != nil {
		return "", err
	}
	data, err := json.Marshal(e)
	return string(data), err
}

// PublishPrepared needs no vault keys. Verify the signature and the exact
// format produced by Prepare, then resend the original event on each retry.
// Only the writer and restore path can authenticate the inner GCM tag.
func PublishPrepared(raw string, relays []string) (int, error) {
	return publishPrepared(raw, relays, nil)
}

func publishPrepared(raw string, relays []string, roots *x509.CertPool) (int, error) {
	var e event
	if len(raw) > base64.StdEncoding.EncodedLen(maxCiphertext)+512 || json.Unmarshal([]byte(raw), &e) != nil {
		return 0, errors.New("nostr: malformed prepared event")
	}
	data, ok := e.validate(e.PubKey)
	if !ok || len(data) < 4+16+12+16 || string(data[:4]) != "PMV1" {
		return 0, errors.New("nostr: invalid signed vault")
	}
	// Reject extra or duplicate fields, including any unsigned metadata.
	canonical, _ := json.Marshal(e)
	if string(canonical) != raw {
		return 0, errors.New("nostr: invalid event encoding")
	}
	return e.broadcast(relays, roots)
}

// Publish signs once and counts positive acknowledgments from distinct relays.
// Acceptance does not prove that a relay will retain or return the event.
func Publish(root, ciphertext []byte, relays []string) (int, error) {
	return publish(root, ciphertext, relays, nil)
}

func publish(root, ciphertext []byte, relays []string, roots *x509.CertPool) (int, error) {
	e, err := snapshot(root, ciphertext, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return e.broadcast(relays, roots)
}

func (e event) broadcast(relays []string, roots *x509.CertPool) (int, error) {
	return fanOut(relays, func(_ int, relay string) error { return post(e, relay, roots) })
}

func post(e event, relay string, roots *x509.CertPool) error {
	s, err := connect(relay, roots)
	if err != nil {
		return err
	}
	defer s.finish()
	if err := s.sendJSON("EVENT", e); err != nil {
		return err
	}
	for {
		op, id, payload, err := s.next()
		if err != nil {
			return err
		}
		if op == "OK" && id == e.ID {
			if !bytes.Equal(payload, []byte("true")) {
				return errors.New("nostr: relay rejected backup")
			}
			return nil
		}
	}
}

// Fetch returns each distinct verified snapshot in relay order. Timestamps
// from different relays must not decide which vault changes survive a merge.
func Fetch(root []byte, relays []string) ([][]byte, error) {
	return fetch(root, relays, nil)
}

func fetch(root []byte, relays []string, roots *x509.CertPool) ([][]byte, error) {
	var blobs [maxRelays][]byte
	_, err := fanOut(relays, func(i int, relay string) error {
		data, err := restore(root, relay, roots)
		blobs[i] = data
		return err
	})
	if err != nil {
		return nil, err
	}
	var unique [][]byte
	for _, b := range blobs {
		if b != nil && !slices.ContainsFunc(unique, func(other []byte) bool { return bytes.Equal(b, other) }) {
			unique = append(unique, b)
		}
	}
	return unique, nil
}

func restore(root []byte, relay string, roots *x509.CertPool) ([]byte, error) {
	pub, err := Public(root)
	if err != nil {
		return nil, err
	}
	s, err := connect(relay, roots)
	if err != nil {
		return nil, err
	}
	defer s.finish()
	filter := map[string]any{"authors": []string{pub}, "kinds": []int{kind}, "#d": []string{identifier}, "limit": 1}
	if err = s.sendJSON("REQ", subID, filter); err != nil {
		return nil, err
	}
	defer s.sendJSON("CLOSE", subID)
	var best event
	var data []byte
	for {
		op, id, payload, err := s.next()
		if err != nil {
			return nil, err
		}
		if id != subID {
			continue
		}
		switch op {
		case "CLOSED":
			return nil, errors.New("nostr: relay refused subscription")
		case "EOSE":
			if data == nil {
				return nil, errors.New("nostr: no verified backup found")
			}
			if err = checkCiphertext(root, data); err != nil {
				return nil, err
			}
			return data, nil
		case "EVENT":
			var e event
			if json.Unmarshal(payload, &e) != nil {
				continue
			}
			// NIP-01 breaks equal timestamp ties by lowest event ID.
			if e.CreatedAt < best.CreatedAt || (e.CreatedAt == best.CreatedAt && e.ID >= best.ID) {
				continue
			}
			if ciphertext, ok := e.validate(pub); ok {
				best = e
				data = ciphertext
			}
		}
	}
}
