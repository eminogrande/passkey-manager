package engine

import (
	"errors"
	"pm/core"
	"pm/nostr"
)

func special(q *request, root *[]byte, out obj) (bool, error) {
	if q.Op == "init" {
		local, r, err := core.NewRoot()
		if err != nil {
			return true, err
		}
		defer clear(local)
		defer clear(r)
		blob, err := core.Seal(r, nil)
		if err != nil {
			return true, err
		}
		out["blob"] = b64.EncodeToString(blob)
		out["local"] = b64.EncodeToString(local)
		out["root"] = b64.EncodeToString(r)
		return true, nil
	}
	if q.Local != "" {
		local, err := b64.DecodeString(q.Local)
		if err != nil {
			return true, err
		}
		defer clear(local)
		*root, err = core.RootPRF(local)
		if err != nil {
			return true, err
		}
	}
	if q.Op == "recovery" {
		if len(*root) != 32 {
			return true, errors.New("invalid root")
		}
		out["root"] = b64.EncodeToString(*root)
		return true, nil
	}
	return false, nil
}
func network(q request, out obj, root, blob []byte) (obj, error) {
	pub, e := nostr.Public(root)
	if e != nil {
		return nil, e
	}
	out["pubkey"] = pub
	if q.Op == "backup" {
		if len(blob) == 0 {
			return nil, errors.New("missing vault")
		}
		e = nostr.Backup(root, blob, q.Relay)
	} else if q.Op == "restore" {
		blob, e = nostr.Restore(root, q.Relay)
		if e != nil {
			return nil, e
		}
		plain, err := core.Open(root, blob)
		if err != nil {
			return nil, err
		}
		defer clear(plain)
		if _, err = core.List(plain); err != nil {
			return nil, err
		}
		out["blob"] = b64.EncodeToString(blob)
	}
	return out, e
}
