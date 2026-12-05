package cmd

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"github.com/komari-monitor/komari/internal/diagnosticrecords"
	"github.com/r11234567/komari-proto/diagnostics"
	"github.com/r11234567/komari-proto/signatures"
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"testing"
)

func TestCompleteEvidenceStream(t *testing.T) {
	t.Run("v1 historical records", func(t *testing.T) { testCompleteEvidenceStream(t, false) })
	t.Run("v2 post-quantum records", func(t *testing.T) { testCompleteEvidenceStream(t, true) })
}

func testCompleteEvidenceStream(t *testing.T, postQuantum bool) {
	t.Helper()
	pub, sig, e := ed25519.GenerateKey(nil)
	require.NoError(t, e)
	enc, dec, e := diagnostics.GenerateKey()
	require.NoError(t, e)
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	a, e := diagnosticrecords.Open(dir, sig)
	require.NoError(t, e)
	seal := diagnostics.Seal
	if postQuantum {
		h := diagnostics.Header{Node: [16]byte{3}, Stream: [16]byte{5}, Sequence: 1}
		historical, e := seal(enc, h, []byte("historical evidence"))
		require.NoError(t, e)
		_, e = a.Put(h.Node, historical)
		require.NoError(t, e)
		require.NoError(t, a.Close())

		legacyPublic := pub
		pqPublic, pqSigning, e := signatures.Generate(signatures.MLDSA65)
		require.NoError(t, e)
		pub = pqPublic
		enc, dec, e = diagnostics.GenerateKeyV2()
		require.NoError(t, e)
		a, e = diagnosticrecords.OpenV2(dir, pqSigning, legacyPublic)
		require.NoError(t, e)
		original, _, e := a.Read(h)
		require.NoError(t, e)
		require.Equal(t, historical, original)
		_, e = a.Put(h.Node, historical)
		require.ErrorIs(t, e, diagnostics.ErrEnvelope)
		seal = diagnostics.SealV2
	}
	defer a.Close()
	makeChunk := func(seq uint64, stream byte, b []byte) string {
		h := diagnostics.Header{Node: [16]byte{3}, Stream: [16]byte{stream}, Sequence: seq}
		blob, e := seal(enc, h, b)
		require.NoError(t, e)
		_, e = a.Put(h.Node, blob)
		require.NoError(t, e)
		return filepath.Join(dir, fmt.Sprintf("%x-%x-%020d.tar.gz", h.Node, h.Stream, seq))
	}
	d := makeChunk(1, 2, []byte{0, 'a'})
	d2 := makeChunk(2, 2, []byte{0, 'b'})
	other := makeChunk(2, 4, []byte{0, 'b'})
	m := makeChunk(3, 2, append([]byte{1}, []byte(fmt.Sprintf(`{"format":"komari.local-evidence.v1","chunks":2,"bytes":2,"sha256":"%x"}`, sha256.Sum256([]byte("ab"))))...))
	out := filepath.Join(dir, "verified")
	for _, bad := range [][]string{{d, m}, {d, d2}, {d2, d, m}, {d, other, m}, {d, d, m}} {
		require.Error(t, restoreStream(bad, pub, dec, out))
		_, e := os.Stat(out)
		require.True(t, os.IsNotExist(e))
	}
	require.NoError(t, restoreStream([]string{d, d2, m}, pub, dec, out))
	b, e := os.ReadFile(out)
	require.NoError(t, e)
	require.Equal(t, "ab", string(b))
	require.Error(t, restoreStream([]string{d, d2, m}, pub, dec, out))
}
