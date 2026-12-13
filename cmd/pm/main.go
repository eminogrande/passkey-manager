// Single-operation JSON pipe. Private material never enters argv or a log.
package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"pm/core"
)

var b64 = base64.RawURLEncoding.Strict()

type request struct {
	Op, Root, Local, Blob, Origin, Hash, ID, Relay, CXF string
	Options, Exchange                                   json.RawMessage
}
type obj map[string]any

func run(q request) (obj, error) {
	out := obj{}
	root, e := b64.DecodeString(q.Root)
	if e != nil {
		return nil, e
	}
	if handled, err := special(&q, &root, out); handled || err != nil {
		return out, err
	}
	if len(root) != 32 {
		return nil, errors.New("invalid recovery key")
	}
	defer clear(root)
	blob, e := b64.DecodeString(q.Blob)
	if e != nil {
		return nil, e
	}
	var vault []byte
	if len(blob) > 0 {
		vault, e = core.Open(root, blob)
		if e != nil {
			return nil, errors.New("wrong key or damaged vault")
		}
		defer clear(vault)
	}
	hash, e := b64.DecodeString(q.Hash)
	if e != nil {
		return nil, e
	}
	var reply string
	switch q.Op {
	case "create":
		vault, reply, e = core.Create(vault, string(q.Options), q.Origin, hash)
	case "get":
		reply, e = core.GetFor(vault, string(q.Options), q.Origin, hash, q.ID)
	case "import":
		if q.CXF != "" {
			q.Exchange, e = b64.DecodeString(q.CXF)
			if e != nil {
				return nil, e
			}
			defer clear(q.Exchange)
		}
		vault, e = core.ImportCXF(vault, q.Exchange)
	case "list", "empty":
	case "backup", "restore", "identity":
		return network(q, out, root, blob)
	default:
		return nil, errors.New("unknown operation")
	}
	if e != nil {
		return nil, e
	}
	if q.Op == "create" || q.Op == "import" || q.Op == "empty" {
		defer clear(vault)
		blob, e = core.Seal(root, vault)
		if e != nil {
			return nil, e
		}
		out["blob"] = b64.EncodeToString(blob)
	}
	if reply != "" {
		out["response"] = json.RawMessage(reply)
	} else {
		out["entries"], e = core.List(vault)
	}
	return out, e
}
func main() {
	var q request
	b, err := io.ReadAll(io.LimitReader(os.Stdin, 16<<20+1))
	var out obj
	if err != nil || len(b) > 16<<20 || json.Unmarshal(b, &q) != nil {
		err = errors.New("invalid request")
	} else {
		out, err = run(q)
	}
	if err != nil {
		out = obj{"error": err.Error()}
	}
	json.NewEncoder(os.Stdout).Encode(out)
}
