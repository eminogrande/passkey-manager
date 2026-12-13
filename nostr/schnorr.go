// Package nostr stores encrypted vault snapshots on a user-selected relay.
// Proof of concept only. Go has no standard secp256k1 implementation. The
// math/big operations here are variable-time and expose side channels.
// Never use this signer with real credentials or funds.
package nostr

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
)

// secp256k1 is y² = x³ + 7 over the field modulo p. Its generator G has
// prime order n. Treat all points and constants as immutable.
var (
	p         = fromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F")
	n         = fromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141")
	generator = point{
		fromHex("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"),
		fromHex("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8"),
	}
)

func fromHex(s string) *big.Int {
	x, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("invalid secp256k1 constant")
	}
	return x
}

type point struct{ x, y *big.Int } // zero value is the point at infinity

func add(a, b point) point {
	if a.x == nil {
		return b
	}
	if b.x == nil {
		return a
	}

	var top, bottom big.Int
	if a.x.Cmp(b.x) == 0 {
		if a.y.Cmp(b.y) != 0 || a.y.Sign() == 0 {
			return point{}
		}
		top.Mul(a.x, a.x)
		top.Mul(&top, big.NewInt(3))
		bottom.Lsh(a.y, 1)
	} else {
		top.Sub(b.y, a.y)
		bottom.Sub(b.x, a.x)
	}

	slope := new(big.Int).Mul(&top, bottom.ModInverse(&bottom, p))
	slope.Mod(slope, p)
	x := new(big.Int).Mul(slope, slope)
	x.Sub(x, a.x).Sub(x, b.x).Mod(x, p)
	y := new(big.Int).Sub(a.x, x)
	y.Mul(y, slope).Sub(y, a.y).Mod(y, p)
	return point{x, y}
}

func multiply(a point, scalar *big.Int) point {
	var acc point
	for i := scalar.BitLen() - 1; i >= 0; i-- {
		acc = add(acc, acc)
		if scalar.Bit(i) == 1 {
			acc = add(acc, a)
		}
	}
	return acc
}

func bytes32(x *big.Int) []byte { return x.FillBytes(make([]byte, 32)) }

// BIP-340 uses x-only keys. Of the two possible y values choose the even one.
func evenScalar(s *big.Int, q point) *big.Int {
	if q.y.Bit(0) == 1 {
		return new(big.Int).Sub(n, s)
	}
	return s
}

func taggedHash(tag string, parts ...[]byte) []byte {
	digest := sha256.Sum256([]byte("BIP0340/" + tag))
	h := sha256.New()
	h.Write(digest[:])
	h.Write(digest[:])
	for _, part := range parts {
		h.Write(part)
	}
	return h.Sum(nil)
}

func challenge(r, pub, msg []byte) *big.Int {
	e := new(big.Int).SetBytes(taggedHash("challenge", r, pub, msg))
	return e.Mod(e, n)
}

func derive(root []byte) (*big.Int, error) {
	if len(root) != 32 {
		return nil, errors.New("nostr: expected a 32-byte PRF root")
	}
	secret, err := hkdf.Key(sha256.New, root, nil, "pm/nostr/secp256k1/v1", 32)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	d := new(big.Int).SetBytes(secret)
	if d.Sign() == 0 || d.Cmp(n) >= 0 {
		return nil, errors.New("nostr: derived scalar out of range")
	}
	return d, nil
}

// Public returns the lower-case, hexadecimal Nostr author key.
func Public(root []byte) (string, error) {
	d, err := derive(root)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes32(multiply(generator, d).x)), nil
}

func sign(d *big.Int, msg, aux []byte) ([]byte, error) {
	if d.Sign() <= 0 || d.Cmp(n) >= 0 || len(aux) != 32 {
		return nil, errors.New("nostr: invalid signing input")
	}
	pub := multiply(generator, d)
	px := bytes32(pub.x)
	d = evenScalar(d, pub)
	t := taggedHash("aux", aux)
	defer clear(t)
	for i, b := range bytes32(d) {
		t[i] ^= b
	}
	k := new(big.Int).SetBytes(taggedHash("nonce", t, px, msg))
	k.Mod(k, n)
	if k.Sign() == 0 {
		return nil, errors.New("nostr: invalid nonce")
	}
	r := multiply(generator, k)
	rx := bytes32(r.x)
	e := challenge(rx, px, msg)
	s := new(big.Int).Mul(e, d)
	s.Add(s, evenScalar(k, r)).Mod(s, n)
	sig := append(rx, bytes32(s)...)
	if !verify(px, msg, sig) {
		return nil, errors.New("nostr: signature self-check failed")
	}
	return sig, nil
}

func verify(pub, msg, sig []byte) bool {
	if len(pub) != 32 || len(sig) != 64 {
		return false
	}
	x := new(big.Int).SetBytes(pub)
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if x.Cmp(p) >= 0 || r.Cmp(p) >= 0 || s.Cmp(n) >= 0 {
		return false
	}
	y2 := new(big.Int).Exp(x, big.NewInt(3), p)
	y2.Add(y2, big.NewInt(7)).Mod(y2, p)
	y := new(big.Int).ModSqrt(y2, p)
	if y == nil {
		return false
	}
	if y.Bit(0) == 1 {
		y.Sub(p, y)
	}
	e := challenge(sig[:32], pub, msg)
	result := add(multiply(generator, s), multiply(point{x, y}, new(big.Int).Sub(n, e)))
	return result.x != nil && result.y.Bit(0) == 0 && result.x.Cmp(r) == 0
}
