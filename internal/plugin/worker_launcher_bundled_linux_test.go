//go:build bundled_bubblewrap

package plugin

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestBundledBubblewrapLaunches(t *testing.T) {
	launcher, err := openBundledBubblewrap()
	if err != nil {
		t.Fatal(err)
	}
	defer launcher.Close()
	cmd := exec.Command("/proc/self/fd/3", "--version")
	cmd.ExtraFiles = []*os.File{launcher}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.HasPrefix(string(out), "bubblewrap ") {
		t.Fatalf("bundled Bubblewrap: %q, %v", out, err)
	}
}
