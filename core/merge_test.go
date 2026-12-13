package core

import (
	"bytes"
	"testing"
)

func TestMergeAppendOnly(t *testing.T) {
	shared, _ := register(t, nil)
	local, a := register(t, shared)
	remote, b := register(t, shared)
	want := func(vault, incoming []byte) []byte {
		t.Helper()
		got, err := Merge(vault, incoming)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	merged := want(local, remote)
	entries, err := List(merged)
	if err != nil || len(entries) != 3 || entries[1].ID != a.ID || entries[2].ID != b.ID {
		t.Fatal("expected common passkey, local additions, then remote additions")
	}
	for _, incoming := range [][]byte{nil, shared, local, remote, merged} {
		if !bytes.Equal(want(merged, incoming), merged) {
			t.Fatal("repeated or stale pull changed vault")
		}
	}
	if !bytes.Equal(want(nil, merged), merged) || len(want(nil, nil)) != 0 {
		t.Fatal("empty vault merge")
	}
	for id, source := range map[string][]byte{a.ID: local, b.ID: remote} {
		eval := func(v []byte) string {
			response, err := GetFor(v, getJSON(), origin, nil, id)
			if err != nil {
				t.Fatal(err)
			}
			return readReply(t, response).ClientExtensionResults.PRF.Results.First
		}
		if eval(source) != eval(merged) {
			t.Fatal("PRF changed during merge")
		}
	}
}

func TestMergeConflict(t *testing.T) {
	local, _ := register(t, nil)
	other, _ := register(t, nil)
	remote, err := load(other)
	if err != nil {
		t.Fatal(err)
	}
	first := remote.Credentials[0]
	for name, edit := range map[string]func(*credential){
		"private key":     func(c *credential) { c.Key = first.Key },
		"verified seed":   func(c *credential) { c.Extensions.HMAC.With = first.Extensions.HMAC.With },
		"unverified seed": func(c *credential) { c.Extensions.HMAC.Without = first.Extensions.HMAC.Without },
		"missing seeds":   func(c *credential) { c.Extensions.HMAC = nil },
		"RP":              func(c *credential) { c.RP = "other.example" },
		"user handle":     func(c *credential) { c.User = "AQ" },
		"name":            func(c *credential) { c.Name = "changed" },
		"display":         func(c *credential) { c.Display = "changed" },
	} {
		t.Run(name, func(t *testing.T) {
			incoming, err := load(local)
			if err != nil {
				t.Fatal(err)
			}
			edit(&incoming.Credentials[0])
			// A late conflict must also discard an earlier addition.
			incoming.Credentials = append([]credential{first}, incoming.Credentials...)
			data, err := incoming.save()
			if err != nil {
				t.Fatal(err)
			}
			if result, err := Merge(local, data); err == nil || result != nil {
				t.Fatal("partial merge or silent replacement")
			}
		})
	}
	invalid := []byte(`{"version":2,"credentials":[]}`)
	for _, pair := range [][2][]byte{{local, invalid}, {invalid, local}} {
		if result, err := Merge(pair[0], pair[1]); err == nil || result != nil {
			t.Fatal("invalid input accepted")
		}
	}
}
