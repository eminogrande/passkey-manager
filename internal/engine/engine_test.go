package engine

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestAndroidPipe(t *testing.T) {
	call := func(req request) obj {
		t.Helper()
		response, err := run(req)
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	initial := call(request{Op: "init"})
	local, root, blob := initial["local"].(string), initial["root"].(string), initial["blob"].(string)
	if r := call(request{Op: "recovery", Local: local}); r["root"] != root {
		t.Fatal("inconsistent recovery")
	}
	if a, b := call(request{Op: "identity", Local: local, Blob: blob}), call(request{Op: "identity", Root: root, Blob: blob}); a["pubkey"] != b["pubkey"] {
		t.Fatal("identity changed")
	}
	enroll := request{Op: "create", Local: local, Blob: blob, Origin: "https://filekey.app", Options: json.RawMessage(
		`{"rp":{"id":"filekey.app"},"user":{"name":"test","id":"ZGVtbw"},"challenge":"AQID","pubKeyCredParams":[{"type":"public-key","alg":-7}],"extensions":{"prf":{}}}`)}
	saved := call(enroll)
	req := request{Op: "get", Root: root, Blob: saved["blob"].(string), Origin: enroll.Origin, Options: json.RawMessage(
		`{"rpId":"filekey.app","challenge":"AQID","extensions":{"prf":{"eval":{"first":"YQ"}}}}`)}
	if call(req)["response"] == nil {
		t.Fatal("no assertion")
	}
	req.Root = strings.Repeat("A", 43)
	if _, err := run(req); err == nil {
		t.Fatal("wrong key accepted")
	}
	if _, err := run(request{Op: "import", Local: local, Blob: blob, CXF: b64.EncodeToString([]byte("invalid JSON"))}); err == nil {
		t.Fatal("bad import accepted")
	}
}

func TestPublicDemo(t *testing.T) {
	read := func(name string) []byte {
		b, e := os.ReadFile("../../android/assets/" + name)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	salt := sha256.Sum256([]byte("FILEKEY-v1/prf-input/identity"))
	resp, e := run(request{Op: "get", Origin: "https://filekey.app", Root: strings.TrimSpace(string(read("key.txt"))), Blob: b64.EncodeToString(read("demo.pkv")), Options: json.RawMessage(
		`{"rpId":"filekey.app","challenge":"AQID","extensions":{"prf":{"eval":{"first":"` + b64.EncodeToString(salt[:]) + `"}}}}`)})
	if e != nil {
		t.Fatal(e)
	}
	var a struct {
		ClientExtensionResults struct {
			PRF struct{ Results struct{ First string } }
		}
	}
	if e := json.Unmarshal(resp["response"].(json.RawMessage), &a); e != nil {
		t.Fatal(e)
	}
	raw, e := b64.DecodeString(a.ClientExtensionResults.PRF.Results.First)
	if e != nil || len(raw) != 32 {
		t.Fatal("no PRF")
	}
	digest := sha256.Sum256(raw)
	if b64.EncodeToString(digest[:]) != "USHoSZ6Qvsn_y4BNZ94tOD3ugN2RMpE-vgdYagWbeNU" {
		t.Fatal("wrong demo key")
	}
}
