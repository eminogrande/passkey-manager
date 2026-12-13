package engine

import (
	"bytes"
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

func network(q request, out obj, root, blob, vault []byte) (obj, error) {
	if q.Op == "identity" || q.Op == "backup" {
		pub, err := nostr.Public(root)
		if err != nil {
			return nil, err
		}
		out["pubkey"] = pub
		if q.Op == "identity" {
			return out, nil
		}
	}
	switch q.Op {
	case "backup":
		if q.Local == "" || len(blob) == 0 {
			return nil, errors.New("publish from the original device only")
		}
		accepted, err := nostr.Publish(root, blob, q.Relays)
		out["accepted"] = accepted
		return out, err
	case "restore":
		if len(blob) != 0 || q.Local != "" {
			return nil, errors.New("restore requires an empty device")
		}
	case "pull":
		if len(blob) == 0 || q.Local != "" {
			return nil, errors.New("fetch updates on a restored device only")
		}
	}
	snapshots, err := nostr.Fetch(root, q.Relays)
	if err != nil {
		return nil, err
	}
	// Relays can return old snapshots. Only add records. Never erase local
	// keys or silently pick one of two conflicting entries by timestamp.
	changed := false
	defer func() { clear(vault) }()
	for _, encrypted := range snapshots {
		plain, err := core.Open(root, encrypted)
		if err != nil {
			return nil, err
		}
		next, err := core.Merge(vault, plain)
		clear(plain)
		if err != nil {
			return nil, err
		}
		if len(blob) == 0 {
			blob = encrypted
		} else if !bytes.Equal(next, vault) {
			changed = true
		}
		clear(vault)
		vault = next
	}
	if changed {
		blob, err = core.Seal(root, vault)
		if err != nil {
			return nil, err
		}
	}
	if len(blob) == 0 || len(blob) > 1<<20 {
		return nil, errors.New("invalid merged backup size")
	}
	out["blob"] = b64.EncodeToString(blob)
	return out, nil
}
