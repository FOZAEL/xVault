// SPDX-License-Identifier: AGPL-3.0-only
package backup

import (
	"bufio"
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/FOZAEL/xVault/server/internal/vcrypto"
)

type testKeys struct{ k []byte }

func (t testKeys) Wrap(p []byte, ctx string) (string, error) {
	return vcrypto.Seal(t.k, p, "t1", ctx, nil)
}
func (t testKeys) Unwrap(e, ctx string) ([]byte, error) { return vcrypto.Open(t.k, e, ctx, "t1") }

func write(t *testing.T, k testKeys, files map[string][]byte) []byte {
	var buf bytes.Buffer
	w, err := NewWriter(&buf, k, Header{ID: "abc", Created: time.Unix(1, 0).UTC(), Seal: SealConfig{Shares: 3, Threshold: 2}})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"tables/users.json", "attachments/big"} {
		if err := w.Add(n, int64(len(files[n])), bytes.NewReader(files[n])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func read(b []byte, k testKeys) (map[string][]byte, error) {
	br := bufio.NewReader(bytes.NewReader(b))
	h, err := ReadHeader(br)
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	err = Walk(br, h, k, func(name string, size int64, body io.Reader) error {
		v, err := io.ReadAll(body)
		out[name] = v
		return err
	})
	return out, err
}

func TestRoundTripAndTamper(t *testing.T) {
	k := testKeys{vcrypto.RandomBytes(32)}
	big := vcrypto.RandomBytes(3*frameSize + 123) // incompressible: several frames
	files := map[string][]byte{"tables/users.json": []byte(`[{"id":"1"}]`), "attachments/big": big}
	b := write(t, k, files)

	got, err := read(b, k)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got["attachments/big"], big) || string(got["tables/users.json"]) != `[{"id":"1"}]` {
		t.Fatal("round trip changed the data")
	}
	if strings.Contains(string(b), `"id":"1"`) {
		t.Fatal("table data is in clear")
	}

	if _, err := read(b, testKeys{vcrypto.RandomBytes(32)}); err == nil {
		t.Fatal("opened with the wrong key")
	}
	cut := b[:len(b)-200]
	if _, err := read(cut, k); err == nil {
		t.Fatal("a cut file opened")
	}
	// Drop the last (final) frame entirely: must fail, not end quietly.
	hdr := bytes.IndexByte(b, '\n') + 1
	offs := []int{}
	for o := hdr; o < len(b); {
		offs = append(offs, o)
		n := int(b[o])<<24 | int(b[o+1])<<16 | int(b[o+2])<<8 | int(b[o+3])
		o += 4 + n
	}
	if _, err := read(b[:offs[len(offs)-1]], k); err == nil {
		t.Fatal("a file without its final frame opened")
	}
	flip := bytes.Clone(b)
	flip[len(flip)-10] ^= 1
	if _, err := read(flip, k); err == nil {
		t.Fatal("a changed file opened")
	}
}
