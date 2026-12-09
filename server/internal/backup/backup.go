// SPDX-License-Identifier: AGPL-3.0-only

// Package backup writes and reads xVault backup files.
//
// A backup is one JSON header line, then framed ciphertext:
//
//	{"format":"xvault-backup/1", ...,"seal":{seal config}}\n
//	[u32 length][envelope] [u32 length][envelope] ...
//
// The frames carry a gzip'd tar of the database tables (JSON) and the
// attachment files, cut into 1 MiB pieces, each sealed with the server's data
// key and bound to the backup id and its position; the last one is marked
// final, so a reordered, cut or spliced file does not open. The data key comes
// from the seal config in the header, which only the unseal shares open: a
// backup is useless without them, and a restore asks for them like any unseal.
package backup

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	Format    = "xvault-backup/1"
	frameSize = 1 << 20
	maxFrame  = 4 << 20
)

// Sealer is the server's at-rest key (seal.Keys).
type Sealer interface {
	Wrap(plaintext []byte, context string) (string, error)
	Unwrap(env, context string) ([]byte, error)
}

// SealConfig mirrors store.SealConfig (it is already sealed by the unseal key).
type SealConfig struct {
	Shares     int    `json:"shares"`
	Threshold  int    `json:"threshold"`
	RootKeyEnc string `json:"root_key_enc"`
	KeyringEnc string `json:"keyring_enc"`
}

type Header struct {
	Format  string     `json:"format"`
	ID      string     `json:"id"`
	Created time.Time  `json:"created"`
	Version string     `json:"version"`
	Seal    SealConfig `json:"seal"`
}

func frameContext(id string, seq int, final bool) string {
	if final {
		return fmt.Sprintf("backup:%s:%d:final", id, seq)
	}
	return fmt.Sprintf("backup:%s:%d", id, seq)
}

// --- writing ---------------------------------------------------------------------

type frameWriter struct {
	w   io.Writer
	k   Sealer
	id  string
	seq int
	buf []byte
}

func (f *frameWriter) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		room := frameSize - len(f.buf)
		if room > len(p) {
			room = len(p)
		}
		f.buf = append(f.buf, p[:room]...)
		p = p[room:]
		if len(f.buf) == frameSize {
			if err := f.flush(false); err != nil {
				return 0, err
			}
		}
	}
	return n, nil
}

func (f *frameWriter) flush(final bool) error {
	env, err := f.k.Wrap(f.buf, frameContext(f.id, f.seq, final))
	if err != nil {
		return err
	}
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(env)))
	if _, err := f.w.Write(l[:]); err != nil {
		return err
	}
	if _, err := io.WriteString(f.w, env); err != nil {
		return err
	}
	f.seq++
	f.buf = f.buf[:0]
	return nil
}

// Writer builds a backup: add tables and files, then Close.
type Writer struct {
	fw  *frameWriter
	gz  *gzip.Writer
	tw  *tar.Writer
	now time.Time
}

func NewWriter(w io.Writer, k Sealer, h Header) (*Writer, error) {
	h.Format = Format
	line, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(append(line, '\n')); err != nil {
		return nil, err
	}
	fw := &frameWriter{w: w, k: k, id: h.ID, buf: make([]byte, 0, frameSize)}
	gz, _ := gzip.NewWriterLevel(fw, gzip.BestSpeed)
	return &Writer{fw: fw, gz: gz, tw: tar.NewWriter(gz), now: h.Created}, nil
}

// Add writes one file into the backup, reading size bytes from r.
func (b *Writer) Add(name string, size int64, r io.Reader) error {
	if err := b.tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: size, ModTime: b.now, Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	_, err := io.CopyN(b.tw, r, size)
	return err
}

func (b *Writer) Close() error {
	if err := b.tw.Close(); err != nil {
		return err
	}
	if err := b.gz.Close(); err != nil {
		return err
	}
	return b.fw.flush(true)
}

// --- reading ---------------------------------------------------------------------

// ReadHeader reads the clear header line (no keys needed).
func ReadHeader(r *bufio.Reader) (*Header, error) {
	line, err := r.ReadBytes('\n')
	if err != nil {
		return nil, fmt.Errorf("not an xVault backup: %w", err)
	}
	var h Header
	if err := json.Unmarshal(line, &h); err != nil || h.Format != Format {
		return nil, errors.New("not an xVault backup (unknown format)")
	}
	return &h, nil
}

type frameReader struct {
	r     *bufio.Reader
	k     Sealer
	id    string
	seq   int
	buf   []byte
	final bool
}

func (f *frameReader) Read(p []byte) (int, error) {
	for len(f.buf) == 0 {
		if f.final {
			return 0, io.EOF
		}
		var l [4]byte
		if _, err := io.ReadFull(f.r, l[:]); err != nil {
			return 0, errors.New("backup is cut short (no final frame)")
		}
		n := binary.BigEndian.Uint32(l[:])
		if n == 0 || n > maxFrame*2 {
			return 0, errors.New("backup frame has a bad length")
		}
		env := make([]byte, n)
		if _, err := io.ReadFull(f.r, env); err != nil {
			return 0, errors.New("backup is cut short")
		}
		pt, err := f.k.Unwrap(string(env), frameContext(f.id, f.seq, false))
		if err != nil {
			pt, err = f.k.Unwrap(string(env), frameContext(f.id, f.seq, true))
			if err != nil {
				return 0, fmt.Errorf("backup frame %d does not open (wrong server keys, or the file was changed)", f.seq)
			}
			f.final = true
			if _, err := f.r.ReadByte(); err != io.EOF {
				return 0, errors.New("backup has data after its final frame")
			}
		}
		f.seq++
		f.buf = pt
	}
	n := copy(p, f.buf)
	f.buf = f.buf[n:]
	return n, nil
}

// Walk opens the encrypted part and calls fn for every file in it, in order.
func Walk(r *bufio.Reader, h *Header, k Sealer, fn func(name string, size int64, body io.Reader) error) error {
	gz, err := gzip.NewReader(&frameReader{r: r, k: k, id: h.ID})
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		th, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := fn(th.Name, th.Size, tr); err != nil {
			return err
		}
	}
}
