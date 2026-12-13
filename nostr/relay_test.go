package nostr

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"pm/core"
)

func readClientFrame(r io.Reader, wantOp byte) ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	if h[0] != 0x80|wantOp || h[1]&128 == 0 {
		return nil, fmt.Errorf("expected masked frame, got %x", h)
	}
	length := uint64(h[1] & 127)
	switch length {
	case 126:
		var count uint16
		if err := binary.Read(r, binary.BigEndian, &count); err != nil {
			return nil, err
		}
		length = uint64(count)
	case 127:
		if err := binary.Read(r, binary.BigEndian, &length); err != nil {
			return nil, err
		}
	}
	if length > maxMessage {
		return nil, errFrame
	}
	var mask [4]byte
	if _, err := io.ReadFull(r, mask[:]); err != nil {
		return nil, err
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	for i := range buf {
		buf[i] ^= mask[i%4]
	}
	return buf, nil
}

func frame(w io.Writer, op byte, data []byte) {
	size := len(data)
	switch {
	case size < 126:
		w.Write([]byte{op, byte(size)})
	case size <= 65535:
		w.Write(binary.BigEndian.AppendUint16([]byte{op, 126}, uint16(size)))
	default:
		w.Write(binary.BigEndian.AppendUint64([]byte{op, 127}, uint64(size)))
	}
	w.Write(data)
}

// Use a real TLS handshake and the RFC 6455 upgrade, on loopback only.
func fakeRelay(t *testing.T, reply func([]byte) [][]any) (string, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/backup" || !strings.HasPrefix(r.Host, "example.com:") || r.TLS.ServerName != "example.com" ||
			r.Header.Get("Upgrade") != "websocket" || r.Header.Get("Sec-WebSocket-Version") != "13" {
			t.Error("incorrect request target, SNI or handshake")
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(4 * time.Second))
		fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n", acceptKey(r.Header.Get("Sec-WebSocket-Key")))
		rw.Flush()
		request, err := readClientFrame(rw, 1)
		if err != nil {
			t.Error(err)
			return
		}
		messages := reply(request)
		for i, msg := range messages {
			data, err := json.Marshal(msg)
			if err != nil {
				t.Error(err)
				return
			}
			if i == 0 {
				frame(rw, 1, data[:2])
				frame(rw, 0x89, []byte("hello"))
				rw.Flush()
				if pong, err := readClientFrame(rw, 10); err != nil || string(pong) != "hello" {
					t.Error("expected pong", err)
					return
				}
				frame(rw, 0x80, data[2:])
			} else {
				frame(rw, 0x81, data)
			}
		}
		rw.Flush()
		// Drain the client subscription CLOSE and WebSocket close.
		io.Copy(io.Discard, rw)
	}))
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PM_RELAY_IP", host)
	return "wss://example.com:" + port + "/backup", roots
}

func TestBackupRestore(t *testing.T) {
	root := bytes.Repeat([]byte{0x12}, 32)
	secret := bytes.Repeat([]byte("never publish this text"), 3200)
	sealed, err := core.Seal(root, secret)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := Public(root)
	if err != nil {
		t.Fatal(err)
	}
	stored := make(chan event, 1)
	relay, roots := fakeRelay(t, func(request []byte) [][]any {
		var fields []json.RawMessage
		if json.Unmarshal(request, &fields) != nil || len(fields) < 2 {
			t.Error("bad request")
			return nil
		}
		if bytes.Contains(request, secret[:20]) {
			t.Error("plaintext leaked")
		}
		switch string(fields[0]) {
		case `"EVENT"`:
			var e event
			if json.Unmarshal(fields[1], &e) != nil || e.Content != base64.StdEncoding.EncodeToString(sealed) {
				t.Error("bad content")
			}
			if _, ok := e.validate(pub); !ok {
				t.Error("invalid event")
			}
			stored <- e
			return [][]any{{"NOTICE", "welcome"}, {"OK", "unrelated", false, ""}, {"OK", e.ID, true, ""}}
		case `"REQ"`:
			if len(fields) != 3 || string(fields[1]) != `"pkv"` ||
				string(fields[2]) != fmt.Sprintf(`{"#d":["pm/pkv/v1"],"authors":["%s"],"kinds":[30078],"limit":1}`, pub) {
				t.Errorf("bad filter %s", request)
			}
			e := <-stored
			bad := e
			bad.CreatedAt++
			return [][]any{{"EVENT", "pkv", bad}, {"EVENT", "pkv", e}, {"EOSE", "pkv"}}
		default:
			t.Error("unexpected command")
			return nil
		}
	})
	if err = backup(root, sealed, relay, roots); err != nil {
		t.Fatal(err)
	}
	got, err := restore(root, relay, roots)
	if err != nil || !bytes.Equal(got, sealed) {
		t.Fatal("restored ciphertext mismatch", err)
	}
}

func TestRejectInvalidData(t *testing.T) {
	root := make([]byte, 32)
	sealed, err := core.Seal(root, []byte("test"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Public(root[:31]); err == nil {
		t.Fatal("accepted short PRF")
	}
	if _, err = snapshot(root, []byte("plaintext"), 1); err == nil {
		t.Fatal("accepted plaintext")
	}
	if _, err = snapshot(root, make([]byte, maxCiphertext+1), 1); err == nil {
		t.Fatal("accepted oversized backup")
	}
	if _, err = snapshot(bytes.Repeat([]byte{2}, 32), sealed, 1); err == nil {
		t.Fatal("accepted wrong root")
	}
	e, err := snapshot(root, sealed, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*event){
		func(e *event) { e.ID = strings.Repeat("0", 64) },
		func(e *event) { e.Sig = strings.Repeat("a", 128) },
		func(e *event) { e.PubKey = strings.Repeat("b", 64) },
		func(e *event) { e.Kind++ },
		func(e *event) { e.Tags = [][]string{{"d", "other"}} },
		func(e *event) { e.Content = "bm8=" },
		func(e *event) { e.CreatedAt++ },
	} {
		bad := e
		change(&bad)
		if _, ok := bad.validate(e.PubKey); ok {
			t.Error("accepted altered event")
		}
	}
	relay, roots := fakeRelay(t, func(request []byte) [][]any {
		var args []json.RawMessage
		json.Unmarshal(request, &args)
		if string(args[0]) == `"EVENT"` {
			var posted event
			json.Unmarshal(args[1], &posted)
			return [][]any{{"OK", "unrelated", true, ""}, {"OK", posted.ID, false, "blocked"}}
		}
		e.Sig = strings.Repeat("0", 128)
		return [][]any{{"EVENT", "pkv", e}, {"EOSE", "pkv"}}
	})
	if backup(root, sealed, relay, roots) == nil {
		t.Error("accepted unrelated acknowledgement")
	}
	if _, err = restore(root, relay, roots); err == nil {
		t.Error("restored invalid event")
	}
}

func TestWebSocket(t *testing.T) {
	if acceptKey("dGhlIHNhbXBsZSBub25jZQ==") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatal("wrong RFC 6455 handshake")
	}
	for _, relay := range []string{"", "ws://127.0.0.1", "wss://", "wss://u:p@127.0.0.1", "https://127.0.0.1"} {
		if _, err := connect(relay, nil); err == nil {
			t.Fatal("accepted insecure relay")
		}
	}
	for _, input := range [][]byte{
		{0x81, 128},    // masked
		{0x80, 0},      // unexpected continuation
		{0x09, 0},      // fragmented ping
		{0x81, 1, 255}, // invalid UTF-8
		{0xc1, 0},      // reserved extension
		binary.BigEndian.AppendUint64([]byte{0x81, 127}, maxMessage+1),
	} {
		s := socket{reader: bufio.NewReader(bytes.NewReader(input))}
		if _, err := s.receive(); err != errFrame {
			t.Errorf("frame %x: %v", input, err)
		}
	}
}

// Pin the derivation and NIP-01 wire format independently of sign/verify.
// A change here can orphan every previously published snapshot.
func TestRecoveryCompatibility(t *testing.T) {
	root := make([]byte, 32)
	for i := range root {
		root[i] = byte(i)
	}
	pub, err := Public(root)
	if err != nil || pub != "e3094e0f0706c4c949d1f426dfcdabe5d6256623d9462165b69ece7620cbe990" {
		t.Fatal("Nostr identity changed", pub, err)
	}
	e := event{PubKey: pub, CreatedAt: 1700000000, Kind: kind, Tags: [][]string{{"d", identifier}}, Content: "AQI="}
	if fmt.Sprintf("%x", e.digest()) != "655b1f7d7ec773043ad8103913417d83988adab39586542c8af9b881d480d810" {
		t.Fatal("NIP-01 event serialization changed")
	}
}
