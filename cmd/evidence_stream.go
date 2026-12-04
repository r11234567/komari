package cmd

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/komari-monitor/komari/internal/diagnosticrecords"
	"github.com/r11234567/komari-proto/diagnostics"
	"github.com/r11234567/komari-proto/signatures"
	"github.com/spf13/cobra"
)

func init() {
	var pub, key, out string
	c := &cobra.Command{Use: "restore-evidence-stream CHUNK.tar.gz ... MANIFEST.tar.gz", Short: "Verify a complete local import and restore its bytes to a new file", Args: cobra.RangeArgs(2, 257), RunE: func(c *cobra.Command, args []string) error {
		k, e := base64.StdEncoding.DecodeString(strings.TrimSpace(pub))
		if e != nil || signatures.PublicAlgorithm(k) == 0 {
			return diagnostics.ErrReceipt
		}
		f, e := os.Open(key)
		if e != nil {
			return e
		}
		defer f.Close()
		s, e := f.Stat()
		if e != nil || !s.Mode().IsRegular() || (s.Mode().Perm() != 0400 && s.Mode().Perm() != 0600) {
			return diagnostics.ErrKey
		}
		d, e := io.ReadAll(io.LimitReader(f, diagnostics.RecipientPrivateKeySize+1))
		defer clear(d)
		if e != nil || len(d) != diagnostics.RecipientPrivateKeySize {
			return diagnostics.ErrKey
		}
		return restoreStream(args, k, d, out)
	}}
	c.Flags().StringVar(&pub, "receipt-public-key", "", "trusted receipt public key, base64")
	c.Flags().StringVar(&key, "decryption-key-file", "", "private recipient key file")
	c.Flags().StringVar(&out, "output", "", "new file for the verified original")
	RootCmd.AddCommand(c)
}
func restoreStream(paths []string, pub []byte, private []byte, out string) error {
	if len(paths) < 2 || len(paths) > 257 || out == "" {
		return errors.New("provide one complete stream and a new output path")
	}
	tmp, e := os.CreateTemp(filepath.Dir(out), ".komari-restore-*")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	var first diagnostics.Header
	hash := sha256.New()
	var total int64
	for i, p := range paths {
		f, e := os.Open(p)
		if e != nil {
			return e
		}
		hdr, _, enc, e := diagnosticrecords.VerifyBundle(f, pub)
		f.Close()
		if e != nil {
			return e
		}
		if i == 0 {
			first = hdr
		}
		if hdr.Version != first.Version || hdr.Node != first.Node || hdr.Stream != first.Stream || hdr.KeyID != first.KeyID || hdr.Sequence != uint64(i+1) {
			return errors.New("mixed stream, duplicate or missing sequence")
		}
		b, e := decryptVerifiedRecord(hdr.Version, private, enc)
		if e != nil {
			return e
		}
		if i == len(paths)-1 {
			var m struct {
				Format string
				Chunks int
				Bytes  int64
				SHA256 string
			}
			good := len(b) > 1 && b[0] == 1 && json.Unmarshal(b[1:], &m) == nil && m.Format == "komari.local-evidence.v1" && m.Chunks == i && m.Bytes == total && m.SHA256 == hex.EncodeToString(hash.Sum(nil))
			clear(b)
			if !good {
				return errors.New("missing or invalid final manifest; output not published")
			}
		} else {
			if len(b) < 2 || len(b) > 1+128<<10 || b[0] != 0 {
				clear(b)
				return errors.New("invalid data chunk")
			}
			n, e := io.MultiWriter(tmp, hash).Write(b[1:])
			clear(b)
			if e != nil {
				return e
			}
			total += int64(n)
		}
	}
	if e = tmp.Sync(); e != nil {
		return e
	}
	if e = tmp.Close(); e != nil {
		return e
	}
	if e = os.Link(tmp.Name(), out); e != nil {
		return fmt.Errorf("publish verified file: %w", e)
	}
	return nil
}
