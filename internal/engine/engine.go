// Package engine implements the JSON protocol shared by the Android pipe and iOS bridge.
package engine

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"pm/core"
	"pm/nostr"
)

// MaxRequest bounds the size of a single request, including its encoded vault.
const MaxRequest = 16 << 20

var b64 = base64.RawURLEncoding.Strict()

type request struct {
	Op, Root, Local, Blob, Origin, Hash, ID, CXF, Event string
	Relays                                              []string
	Options, Exchange                                   json.RawMessage
}
type obj map[string]any

func run(q request) (obj, error) {
	if q.Op == "publish" {
		if q.Local != "" || q.Root != "" || q.Blob != "" || q.CXF != "" || q.Origin != "" || q.Hash != "" || q.ID != "" || len(q.Options)+len(q.Exchange) != 0 {
			return nil, errors.New("publish accepts only an event and relays")
		}
		n, err := nostr.PublishPrepared(q.Event, q.Relays)
		return obj{"accepted": n}, err
	}
	out := obj{}
	root, e := b64.DecodeString(q.Root)
	if e != nil {
		return nil, e
	}
	defer func() { clear(root) }()
	if handled, err := special(&q, &root, out); handled || err != nil {
		return out, err
	}
	if len(root) != 32 {
		return nil, errors.New("invalid recovery key")
	}
	blob, e := b64.DecodeString(q.Blob)
	if e != nil {
		return nil, e
	}
	if q.Op == "prepare" {
		if q.Local == "" || q.Root != "" || len(blob) == 0 || len(q.Relays) != 0 || q.Event != "" {
			return nil, errors.New("prepare requires an original device and a local vault only")
		}
		signed, err := nostr.Prepare(root, blob)
		return obj{"event": signed}, err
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
	case "backup", "restore", "pull", "identity":
		return network(q, out, root, blob, vault)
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

// Execute accepts one JSON object and returns one JSON object. No state is
// retained between calls. The caller owns and should clear both buffers.
func Execute(input []byte) []byte {
	var q request
	if len(input) > MaxRequest || json.Unmarshal(input, &q) != nil {
		return []byte(`{"error":"invalid request"}`)
	}
	out, err := run(q)
	if err != nil {
		out = obj{"error": err.Error()}
	}
	data, err := json.Marshal(out)
	if err != nil {
		return []byte(`{"error":"cannot encode response"}`)
	}
	return data
}
