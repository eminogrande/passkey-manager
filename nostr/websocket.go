package nostr

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1" // Required by RFC 6455 for the upgrade handshake only.
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	maxMessage   = 2 << 20
	maxFrames    = 64
	relayTimeout = 20 * time.Second
	wsGUID       = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

type socket struct {
	net.Conn
	reader *bufio.Reader
	frames int
}

func acceptKey(key string) string {
	digest := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(digest[:])
}

func hasToken(header http.Header, name, token string) bool {
	for _, v := range header.Values(name) {
		for _, field := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(field), token) {
				return true
			}
		}
	}
	return false
}

func parseRelay(relay string) (*url.URL, error) {
	u, err := url.Parse(relay)
	if err != nil || u.Scheme != "wss" || u.Hostname() == "" || u.User != nil || strings.ContainsAny(relay, "?#") || len(relay) > 2048 {
		return nil, errors.New("nostr: supply a wss:// relay URL without credentials, queries or fragments")
	}
	if port, err := strconv.ParseUint(u.Port(), 10, 16); strings.HasSuffix(u.Host, ":") || (u.Port() != "" && (err != nil || port == 0)) {
		return nil, errors.New("nostr: invalid relay port")
	}
	return u, nil
}

// Reject non-public endpoints, including shared, benchmark
// and documentation ranges that IsGlobalUnicast alone would accept.
func publicIP(address string) bool {
	ip, err := netip.ParseAddr(address)
	if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	if ip.Is6() {
		return netip.MustParsePrefix("2000::/3").Contains(ip) && !netip.MustParsePrefix("2001:db8::/32").Contains(ip)
	}
	for _, cidr := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"} {
		if netip.MustParsePrefix(cidr).Contains(ip) {
			return false
		}
	}
	return true
}

// Android resolves each exact URL for the static executable. A missing
// result must never fall through to another relay's IP or a second lookup.
func destination(relay, host string) (string, error) {
	if raw, set := os.LookupEnv("PM_RELAY_IPS"); set {
		var ips map[string]string
		if json.Unmarshal([]byte(raw), &ips) != nil || !publicIP(ips[relay]) {
			return "", errors.New("nostr: missing or invalid public relay IP")
		}
		return ips[relay], nil
	}
	if ip := os.Getenv("PM_RELAY_IP"); ip != "" {
		if net.ParseIP(ip) == nil {
			return "", errors.New("nostr: invalid relay IP")
		}
		return ip, nil
	}
	return host, nil
}

// connect accepts only explicit secure relay URLs. No redirects, proxies,
// negotiated extensions or HTTP authentication. Production uses system roots.
func connect(relay string, roots *x509.CertPool) (*socket, error) {
	u, err := parseRelay(relay)
	if err != nil {
		return nil, err
	}
	dest, err := destination(relay, u.Hostname())
	if err != nil {
		return nil, err
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	deadline := time.Now().Add(relayTimeout)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	dialer := tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: u.Hostname()}}
	// Check the actual resolved address before connecting, including on iOS.
	// Only the local TLS fixture sets the explicit single-IP override.
	if os.Getenv("PM_RELAY_IP") == "" {
		dialer.NetDialer = &net.Dialer{Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil || !publicIP(host) {
				return errors.New("nostr: public relay address required")
			}
			return nil
		}}
	}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(dest, port))
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	if err = conn.SetDeadline(deadline); err != nil {
		return nil, err
	}

	var nonce [16]byte
	rand.Read(nonce[:])
	key := base64.StdEncoding.EncodeToString(nonce[:])
	req := &http.Request{Method: "GET", URL: u, Host: u.Host, Header: make(http.Header)}
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Key", key)
	req.Header.Set("Sec-WebSocket-Version", "13")
	if err = req.Write(conn); err != nil {
		return nil, err
	}

	// Bound response headers, preserving any buffered frame bytes after 101.
	limited := &io.LimitedReader{R: conn, N: 16 << 10}
	reader := bufio.NewReader(limited)
	res, err := http.ReadResponse(reader, req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != 101 || !hasToken(res.Header, "Connection", "upgrade") ||
		!hasToken(res.Header, "Upgrade", "websocket") ||
		res.Header.Get("Sec-WebSocket-Accept") != acceptKey(key) ||
		res.Header.Get("Sec-WebSocket-Extensions") != "" || res.Header.Get("Sec-WebSocket-Protocol") != "" {
		return nil, errors.New("nostr: relay rejected the WebSocket upgrade")
	}
	limited.N = 4 * maxMessage
	ok = true
	return &socket{Conn: conn, reader: reader}, nil
}

// All client frames have FIN set and an independent random mask.
func (s *socket) send(op byte, data []byte) error {
	if len(data) > maxMessage {
		return errors.New("nostr: outgoing message too big")
	}
	frame := make([]byte, 1, 14+len(data))
	frame[0] = 0x80 | op
	switch size := len(data); {
	case size < 126:
		frame = append(frame, 0x80|byte(size))
	case size <= 65535:
		frame = append(frame, 0xfe)
		frame = binary.BigEndian.AppendUint16(frame, uint16(size))
	default:
		frame = append(frame, 0xff)
		frame = binary.BigEndian.AppendUint64(frame, uint64(size))
	}
	var mask [4]byte
	rand.Read(mask[:])
	frame = append(frame, mask[:]...)
	for i, b := range data {
		frame = append(frame, b^mask[i%4])
	}
	_, err := s.Write(frame)
	return err
}

var errFrame = errors.New("nostr: malformed or unsupported WebSocket frame")

func (s *socket) receive() ([]byte, error) {
	var message []byte
	started := false
	for s.frames < maxFrames {
		s.frames++
		var h [2]byte
		if _, err := io.ReadFull(s.reader, h[:]); err != nil {
			return nil, err
		}
		final := h[0]&0x80 != 0
		op := h[0] & 15
		length := uint64(h[1] & 127)
		if h[0]&0x70 != 0 || h[1]&0x80 != 0 || (op >= 8 && (!final || length > 125)) {
			return nil, errFrame
		}
		switch length {
		case 126:
			var v uint16
			if err := binary.Read(s.reader, binary.BigEndian, &v); err != nil {
				return nil, err
			}
			length = uint64(v)
			if length < 126 {
				return nil, errFrame
			}
		case 127:
			if err := binary.Read(s.reader, binary.BigEndian, &length); err != nil {
				return nil, err
			}
			if length <= 65535 {
				return nil, errFrame
			}
		}
		if length > maxMessage {
			return nil, errFrame
		}
		data := make([]byte, int(length))
		if _, err := io.ReadFull(s.reader, data); err != nil {
			return nil, err
		}
		switch op {
		case 8:
			return nil, io.EOF
		case 9:
			if err := s.send(10, data); err != nil {
				return nil, err
			}
			continue
		case 10:
			continue
		case 0, 1:
			if (op == 0) != started || len(message)+len(data) > maxMessage {
				return nil, errFrame
			}
			started = true
			message = append(message, data...)
			if final {
				if !utf8.Valid(message) {
					return nil, errFrame
				}
				return message, nil
			}
		default:
			return nil, errFrame
		}
	}
	return nil, errors.New("nostr: relay frame limit exceeded")
}
