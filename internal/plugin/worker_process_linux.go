package plugin

import (
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"syscall"
	"time"
)

const (
	workerPackageDir = "/package"
	workerStorageDir = "/storage"
	workerHeapLimit  = "192MiB"
)

// pluginProcess owns the transport and the entire sandbox lifetime.
type pluginProcess struct {
	input  io.WriteCloser
	output io.ReadCloser
	exited chan struct{}
	err    error
	cancel context.CancelFunc
}

func startPluginProcess(ctx context.Context, executable, packageDir, storageDir, egress, streams string, args []string, logs io.Writer) (*pluginProcess, error) {
	launcher, bundled, err := openWorkerLauncher()
	if err != nil {
		return nil, fmt.Errorf("plugin sandbox: %w", err)
	}
	if bundled != nil {
		defer bundled.Close()
	}
	libraries, err := workerLibraries(executable)
	if err != nil {
		return nil, fmt.Errorf("plugin sandbox libraries: %w", err)
	}
	filter, err := workerSandboxFilter()
	if err != nil {
		return nil, fmt.Errorf("plugin sandbox seccomp: %w", err)
	}
	defer filter.Close()
	ctx, cancel := context.WithCancel(ctx)
	options := []string{
		"--unshare-user", "--unshare-ipc", "--unshare-pid", "--unshare-net", "--unshare-uts",
		"--die-with-parent", "--new-session", "--clearenv", "--seccomp", "3",
		"--cap-drop", "ALL", "--uid", "65534", "--gid", "65534",
		"--setenv", "LANG", "C.UTF-8", "--setenv", "HOME", workerStorageDir,
		"--setenv", "GOMEMLIMIT", workerHeapLimit, "--setenv", "GOMAXPROCS", "2",
		"--ro-bind", executable, "/worker",
		"--ro-bind", packageDir, workerPackageDir,
		"--bind", storageDir, workerStorageDir,
		"--chdir", workerPackageDir,
	}
	options = append(options, libraries...)
	for _, path := range []string{"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/localtime"} {
		options = append(options, "--ro-bind-try", path, path)
	}
	options = append(options, workerTimezoneArgs(os.Getenv("TZ"))...)
	if egress != "" {
		options = append(options, "--ro-bind", egress, workerEgressSocket)
	}
	if streams != "" {
		options = append(options, "--ro-bind", streams, workerStreamSocket)
	}
	options = append(options, "--remount-ro", "/", "--", "/worker")
	options = append(options, args...)
	cmd := exec.CommandContext(ctx, launcher, options...)
	cmd.ExtraFiles = []*os.File{filter}
	if bundled != nil {
		// Keep the seccomp filter at fd 3 and the launcher at fd 4.
		cmd.ExtraFiles = append(cmd.ExtraFiles, bundled)
	}
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stderr = logs
	cmd.WaitDelay = time.Second
	stdin, childInput, err := os.Pipe()
	if err != nil {
		cancel()
		return nil, err
	}
	output, stdout, err := os.Pipe()
	if err != nil {
		cancel()
		_ = stdin.Close()
		_ = childInput.Close()
		return nil, err
	}
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	err = cmd.Start()
	_ = stdin.Close()
	_ = stdout.Close()
	if err != nil {
		cancel()
		_ = childInput.Close()
		_ = output.Close()
		return nil, err
	}
	process := &pluginProcess{input: childInput, output: output, exited: make(chan struct{}), cancel: cancel}
	go func() {
		process.err = cmd.Wait()
		_ = process.input.Close()
		close(process.exited)
	}()
	return process, nil
}

func (p *pluginProcess) Close() {
	p.cancel()
	_ = p.output.Close()
	<-p.exited
}

var workerTimezoneName = regexp.MustCompile(`^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*$`)

func workerTimezoneArgs(tz string) []string {
	if tz == "UTC" {
		return []string{"--setenv", "TZ", tz}
	}
	if len(tz) > 128 || !workerTimezoneName.MatchString(tz) {
		return nil
	}
	zone := filepath.Join("/usr/share/zoneinfo", tz)
	if info, err := os.Stat(zone); err != nil || !info.Mode().IsRegular() {
		return nil
	}
	return []string{"--ro-bind", zone, zone, "--setenv", "TZ", tz}
}

func checkWorkerLauncher(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 || !info.Mode().IsRegular() ||
		info.Mode().Perm()&0022 != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return errors.New("bubblewrap must be a trusted non-setuid executable")
	}
	return nil
}

// Native distro builds may link libc dynamically. Mount their loader and
// dependency files at the paths the loader searches inside the sandbox.
func workerLibraries(executable string) ([]string, error) {
	program, err := elf.Open(executable)
	if err != nil {
		return nil, err
	}
	defer program.Close()
	var loader string
	for _, header := range program.Progs {
		if header.Type != elf.PT_INTERP {
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(header.Open(), 512))
		if err != nil || len(raw) < 2 || raw[len(raw)-1] != 0 {
			return nil, errors.New("invalid worker ELF interpreter")
		}
		loader = string(raw[:len(raw)-1])
		break
	}
	if loader == "" {
		return nil, nil
	}
	if !filepath.IsAbs(loader) || filepath.Clean(loader) != loader {
		return nil, errors.New("invalid worker ELF interpreter path")
	}
	mounts := []string{"--ro-bind", loader, loader}
	seen := map[string]bool{loader: true}
	libraries, err := program.ImportedLibraries()
	if err != nil {
		return nil, err
	}
	for len(libraries) != 0 {
		library := libraries[0]
		libraries = libraries[1:]
		path, err := resolveWorkerLibrary(loader, library)
		if err != nil {
			return nil, err
		}
		if seen[path] {
			continue
		}
		seen[path] = true
		dependency, err := elf.Open(path)
		if err != nil {
			return nil, err
		}
		imports, err := dependency.ImportedLibraries()
		_ = dependency.Close()
		if err != nil {
			return nil, err
		}
		libraries = append(libraries, imports...)
		mounts = append(mounts, "--ro-bind", path, path)
	}
	return mounts, nil
}

func resolveWorkerLibrary(loader, library string) (string, error) {
	if !filepath.IsLocal(library) || filepath.Base(library) != library {
		return "", errors.New("invalid worker library name")
	}
	multiarch := map[string]string{
		"386": "i386-linux-gnu", "amd64": "x86_64-linux-gnu",
		"arm": "arm-linux-gnueabihf", "arm64": "aarch64-linux-gnu", "loong64": "loongarch64-linux-gnu",
	}
	for _, dir := range []string{
		filepath.Dir(loader), filepath.Join("/lib", multiarch[runtime.GOARCH]),
		filepath.Join("/usr/lib", multiarch[runtime.GOARCH]),
		"/lib", "/lib64", "/usr/lib", "/usr/lib64",
	} {
		path := filepath.Join(dir, library)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return path, nil
		}
	}
	return "", fmt.Errorf("worker library %q is unavailable", library)
}
