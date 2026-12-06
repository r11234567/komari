package plugin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/komari-monitor/komari/internal/datadir"
)

const systemWorkerLauncher = "/usr/bin/bwrap"

var systemWorkerLaunchers = []string{
	"/usr/bin/bwrap",
	"/bin/bwrap",
}

func openWorkerLauncher() (string, *os.File, error) {
	var err error
	for _, candidate := range systemWorkerLaunchers {
		err = checkWorkerLauncher(candidate)
		if err == nil {
			return candidate, nil, nil
		}
	}
	// An installed launcher can have a host AppArmor rule tied to its path.
	// The Docker profile also requires this exact path for its transition.
	if len(bundledBubblewrap) == 0 || os.Getenv("KOMARI_DEPLOYMENT") == "docker" {
		return systemWorkerLauncher, nil, err
	}
	if extracted, extractErr := extractBundledBubblewrap(); extractErr == nil {
		probeErr := probeWorkerLauncherUserns(extracted)
		if probeErr == nil {
			return extracted, nil, nil
		}
		if diag := ClassifyWorkerSandboxError(probeErr); diag == "USERNS_RESTRICTED" || diag == "USERNS_APPARMOR_RESTRICTED" {
			return "", nil, probeErr
		}
	}
	file, err := openBundledBubblewrap()
	return "/proc/self/fd/4", file, err
}

func probeWorkerLauncherUserns(path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--unshare-user", "--die-with-parent", "--ro-bind", "/", "/", "--", "/bin/true")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return formatWorkerSandboxError(fmt.Errorf("plugin sandbox bwrap userns probe failed: %s", msg), apparmorUsernsRestricted())
		}
		return formatWorkerSandboxError(fmt.Errorf("plugin sandbox bwrap userns probe failed: %w", err), apparmorUsernsRestricted())
	}
	return nil
}

func extractBundledBubblewrap() (string, error) {
	sum := sha256.Sum256([]byte(bundledBubblewrap))
	target := datadir.Resolve(filepath.Join("./data/bin", "komari-bwrap-"+hex.EncodeToString(sum[:8])))
	if err := ensureExtractedWorkerLauncher(target, []byte(bundledBubblewrap), sum); err != nil {
		return "", err
	}
	return target, nil
}

func ensureExtractedWorkerLauncher(target string, payload []byte, sum [32]byte) error {
	if checkExtractedWorkerLauncher(target, sum) == nil {
		return nil
	}
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := checkExtractedLauncherDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".komari-bwrap-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := tmp.Write(payload); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(0o700); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return checkExtractedWorkerLauncher(target, sum)
}

func checkExtractedLauncherDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	euid := uint32(os.Geteuid())
	if !ok || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 ||
		(owner.Uid != 0 && owner.Uid != euid) || info.Mode().Perm()&0o022 != 0 {
		return errors.New("extracted bubblewrap directory failed permission check")
	}
	return nil
}

func checkExtractedWorkerLauncher(path string, expectedSum [32]byte) error {
	if err := checkExtractedLauncherDir(filepath.Dir(path)); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	euid := uint32(os.Geteuid())
	if !ok || info.Mode()&os.ModeSymlink != 0 || (owner.Uid != 0 && owner.Uid != euid) || !info.Mode().IsRegular() ||
		info.Mode().Perm()&0o022 != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return errors.New("extracted bubblewrap failed permission check")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	actual := sha256.Sum256(raw)
	if !bytes.Equal(actual[:], expectedSum[:]) {
		return fmt.Errorf("extracted bubblewrap digest mismatch")
	}
	return nil
}
