//go:build !windows

package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/r11234567/komari-proto/diagnostics"
)

func TestOpenVerifiedForensicRecord(t *testing.T) {
	public, key, err := diagnostics.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	data := []byte("synthetic QGA record")
	sealed, err := diagnostics.Seal(public, diagnostics.Header{Node: [16]byte{1}, Stream: [16]byte{2}, Sequence: 1}, data)
	if err != nil {
		t.Fatal(err)
	}
	keyPath, output := filepath.Join(t.TempDir(), "key"), filepath.Join(t.TempDir(), "record.json")
	if err := os.WriteFile(keyPath, key, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := openVerifiedForensicRecord(keyPath, output, diagnostics.Version, sealed); err == nil {
		t.Fatal("accepted a readable decryption key")
	}
	if _, err := os.Stat(output); !os.IsNotExist(err) {
		t.Fatal("failed decryption created output")
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := openVerifiedForensicRecord(keyPath, output, diagnostics.Version, sealed); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(output)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("invalid record permissions: %v", err)
	}
	got, err := os.ReadFile(output)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("record bytes changed: %v", err)
	}
	if err := openVerifiedForensicRecord(keyPath, output, diagnostics.Version, sealed); !os.IsExist(err) {
		t.Fatalf("overwrote existing disclosure file: %v", err)
	}
}

func TestInitForensicKeysDoesNotReplaceExistingKeys(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	var public bytes.Buffer
	if err := initForensicKeys(dir, &public); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(public.Bytes(), []byte("Recipient public key:")) || !bytes.Contains(public.Bytes(), []byte("Receipt public key:")) {
		t.Fatal("missing public keys")
	}
	for name, wantSize := range map[string]int64{"forensic-recipient-v2.key": diagnostics.RecipientPrivateKeySize, "forensic-receipt-v2.key": 32} {
		key := filepath.Join(dir, name)
		info, err := os.Stat(key)
		if err != nil || info.Mode().Perm() != 0o600 || info.Size() != wantSize {
			t.Fatalf("invalid private key file %s: %v", name, err)
		}
	}
	if err := initForensicKeys(dir, &public); !os.IsExist(err) {
		t.Fatalf("key setup replaced a pre-existing private key: %v", err)
	}
}
