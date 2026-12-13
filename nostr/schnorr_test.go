package nostr

import (
	"bytes"
	"encoding/csv"
	"encoding/hex"
	"math/big"
	"os"
	"testing"
)

// Official BIP-340 test vectors, used under CC0-1.0.
// https://github.com/bitcoin/bips/blob/master/bip-0340/test-vectors.csv
func TestBIP340(t *testing.T) {
	f, err := os.Open("testdata/bip340-vectors.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil || len(rows) != 20 {
		t.Fatal("expected 19 vectors and a header", err)
	}
	for _, row := range rows[1:] {
		t.Run(row[0], func(t *testing.T) {
			read := func(column int) []byte {
				result, err := hex.DecodeString(row[column])
				if err != nil {
					t.Fatal(err)
				}
				return result
			}
			pub, msg, sig := read(2), read(4), read(5)
			if verify(pub, msg, sig) != (row[6] == "TRUE") {
				t.Fatal(row[7])
			}
			if row[1] != "" {
				key := new(big.Int).SetBytes(read(1))
				if !bytes.Equal(pub, bytes32(multiply(generator, key).x)) {
					t.Fatal("wrong public key")
				}
				got, err := sign(key, msg, read(3))
				if err != nil || !bytes.Equal(got, sig) {
					t.Fatal("wrong signature", err)
				}
			}
		})
	}
}
