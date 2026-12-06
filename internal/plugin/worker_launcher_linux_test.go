package plugin

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEnsureAndCheckExtractedWorkerLauncher(t *testing.T) {
	payload := []byte("#!/bin/sh\necho bwrap\n")
	sum := sha256.Sum256(payload)
	dir := filepath.Join(t.TempDir(), "bin")
	target := filepath.Join(dir, "komari-bwrap-"+hex.EncodeToString(sum[:8]))

	require.NoError(t, ensureExtractedWorkerLauncher(target, payload, sum))
	require.NoError(t, checkExtractedWorkerLauncher(target, sum))

	info, err := os.Stat(target)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), info.Mode().Perm())

	// Group/world-writable binary must be rejected and repaired by ensureExtractedWorkerLauncher.
	require.NoError(t, os.Chmod(target, 0o777))
	require.Error(t, checkExtractedWorkerLauncher(target, sum))
	require.NoError(t, ensureExtractedWorkerLauncher(target, payload, sum))
	require.NoError(t, checkExtractedWorkerLauncher(target, sum))

	// Corrupt payload must fail digest check and be replaced cleanly.
	require.NoError(t, os.WriteFile(target, []byte("corrupt"), 0o700))
	require.Error(t, checkExtractedWorkerLauncher(target, sum))
	require.NoError(t, ensureExtractedWorkerLauncher(target, payload, sum))
	require.NoError(t, checkExtractedWorkerLauncher(target, sum))

	// Symlink binary must be rejected by os.Lstat check.
	linkTarget := filepath.Join(dir, "link-bwrap")
	require.NoError(t, os.Symlink(target, linkTarget))
	require.Error(t, checkExtractedWorkerLauncher(linkTarget, sum))

	// Group/world-writable parent directory must be rejected.
	require.NoError(t, os.Chmod(dir, 0o777))
	require.Error(t, checkExtractedWorkerLauncher(target, sum))
	require.NoError(t, os.Chmod(dir, 0o700))
}
