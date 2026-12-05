package plugin

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/jsruntime"
	"github.com/komari-monitor/komari/pkg/jsruntime/require"
	"golang.org/x/sys/unix"
)

const workerIsolationTestFlag = "-komari-worker-isolation-fixture"

type sandboxTestRequest struct {
	HostOnly string
	URL      string
	Allow    bool
	SMTP     bool
}

func init() {
	if len(os.Args) == 2 && os.Args[1] == WorkerProcessArg {
		if err := RunWorker(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	if len(os.Args) == 2 && os.Args[1] == workerIsolationTestFlag {
		if err := runSandboxWorkerFixture(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
}

func TestSandboxWorkerProcess(t *testing.T) {
	if os.Getenv("KOMARI_TEST_PLUGIN_SANDBOX") != "1" {
		t.Skip("set KOMARI_TEST_PLUGIN_SANDBOX=1 on a Linux host with Bubblewrap and user namespaces")
	}
	packageDir, storageDir := t.TempDir(), t.TempDir()
	hostOnly := filepath.Join(t.TempDir(), "panel-fixture.txt")
	for path, data := range map[string]string{
		hostOnly:                               "panel fixture",
		filepath.Join(packageDir, "module.js"): "module.exports = 'plugin fixture';",
	} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	logs := newLogBuffer(4096)
	t.Setenv("KOMARI_WORKER_HOST_FIXTURE", "only-in-panel")
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "provider fixture")
	}))
	defer provider.Close()
	smtpConfig, smtpDone := prepareSandboxSMTP(t, packageDir)
	for _, allow := range []bool{false, true} {
		// Use a short private directory here because Unix socket addresses have
		// a tighter limit than arbitrary test paths.
		dir, err := os.MkdirTemp("/tmp", "komari-worker-test-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(dir) })
		broker, err := startWorkerEgress(ctx, dir, func(endpoint string, ip netip.Addr) (EgressGrant, bool, bool) {
			grant := EgressGrant{Endpoint: endpoint, IP: "127.0.0.1"}
			known := endpoint == strings.TrimPrefix(provider.URL, "http://") ||
				smtpConfig != nil && endpoint == fmt.Sprintf("127.0.0.1:%d", smtpConfig["port"])
			return grant, allow && known && grant.matchesIP(ip), allow && known
		})
		if err != nil {
			t.Fatal(err)
		}
		defer broker.Close()
		worker, err := startPluginProcess(ctx, executable, packageDir, storageDir, broker.path, "", []string{workerIsolationTestFlag}, logs)
		if err != nil {
			t.Fatal(err)
		}
		defer worker.Close()
		input := sandboxTestRequest{HostOnly: hostOnly, URL: provider.URL, Allow: allow, SMTP: allow && smtpConfig != nil}
		registered := make(chan pluginCallback, 1)
		peer := startWorkerControl(ctx, worker.output, worker.input, func(_ context.Context, peer *workerControl, method string, args json.RawMessage) (any, error) {
			if method != "host.registerNotification" || !input.SMTP {
				return nil, errors.New("unavailable sandbox fixture operation")
			}
			return nil, bindWorkerNotification(peer, args, func(id string, _ models.Configuration, callback pluginCallback) error {
				if id != "email" {
					return errors.New("unexpected SMTP channel id")
				}
				select {
				case registered <- callback:
					return nil
				default:
					return errors.New("duplicate SMTP channel")
				}
			})
		})
		if err := peer.call(ctx, "smoke", input, nil); err != nil {
			t.Fatalf("worker: %v; logs: %s", err, logs)
		}
		if input.SMTP {
			select {
			case callback := <-registered:
				_, err := callback.Invoke(ctx, []any{
					map[string]any{"title": "Compatibility title", "message": "Compatibility body"}, smtpConfig,
				}, false)
				if err != nil {
					t.Fatalf("SMTP over worker IPC: %v; logs: %s", err, logs)
				}
			default:
				t.Fatal("SMTP plugin did not register its callback")
			}
		}
		peer.cancel()
		worker.Close()
		broker.Close()
	}
	if smtpDone != nil {
		select {
		case err := <-smtpDone:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	data, err := os.ReadFile(filepath.Join(storageDir, "result.txt"))
	if err != nil || string(data) != "plugin fixture" {
		t.Fatalf("private plugin storage: %q %v", data, err)
	}
}

func runSandboxWorkerFixture(input io.ReadCloser, output io.WriteCloser) error {
	if err := restrictPluginWorker(); err != nil {
		return err
	}
	callbacks := &workerCallbacks{}
	peer := startWorkerControl(context.Background(), input, output, func(ctx context.Context, peer *workerControl, method string, params json.RawMessage) (any, error) {
		if method == workerInvokeMethod {
			return callbacks.invoke(ctx, params)
		}
		if method != "smoke" {
			return nil, errors.New("unknown sandbox fixture operation")
		}
		var request sandboxTestRequest
		if err := json.Unmarshal(params, &request); err != nil {
			return nil, err
		}
		if err := checkSandboxWorkerFixture(request); err != nil {
			return nil, err
		}
		if request.SMTP {
			return nil, loadSandboxSMTP(peer, callbacks)
		}
		return nil, nil
	})
	<-peer.ctx.Done()
	return nil
}

func prepareSandboxSMTP(t *testing.T, packageDir string) (map[string]any, <-chan error) {
	t.Helper()
	dir := os.Getenv("KOMARI_TEST_MARKET_DIR")
	if dir == "" {
		t.Log("SMTP fixture skipped because KOMARI_TEST_MARKET_DIR is unset")
		return nil, nil
	}
	archive, err := zip.OpenReader(filepath.Join(dir, "email-notification-plugin.zip"))
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	source, err := archive.Open(defaultEntry)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	raw, err := io.ReadAll(io.LimitReader(source, 1<<20))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(packageDir, defaultEntry), raw, 0600); err != nil {
		t.Fatal(err)
	}
	certificate := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(certificate.Close)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate().Raw})
	if err := os.WriteFile(filepath.Join(packageDir, "fixture-ca.pem"), certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	done := make(chan error, 1)
	go func() { done <- startTLSSMTPFixture(listener, certificate.TLS.Certificates[0]) }()
	return map[string]any{
		"host": "127.0.0.1", "port": listener.Addr().(*net.TCPAddr).Port, "username": "fixture", "password": "fixture",
		"sender": "source@example.test", "receiver": "target@example.test", "use_ssl": true, "use_login_auth": false,
	}, done
}

func loadSandboxSMTP(peer *workerControl, callbacks *workerCallbacks) error {
	pemData, err := os.ReadFile(filepath.Join(workerPackageDir, "fixture-ca.pem"))
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemData) {
		return errors.New("SMTP fixture CA could not be loaded")
	}
	if err := os.Setenv("GODEBUG", "x509usefallbackroots=1"); err != nil {
		return err
	}
	x509.SetFallbackRoots(pool)
	script, err := os.ReadFile(filepath.Join(workerPackageDir, defaultEntry))
	if err != nil {
		return err
	}
	rt, err := jsruntime.New(string(script), jsruntime.Options{
		BaseDir: workerPackageDir, StorageDir: workerStorageDir, NodeJS: true, Timeout: 5 * time.Second,
		OutboundDial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialWorkerEgress(ctx, workerEgressSocket, network, address)
		},
		ConfigureHost: func(host *jsruntime.Host, registry *require.Registry) {
			registerServerModule(host, registry, models.Plugin{Short: "email-notification-plugin"}, pluginServerOperations{
				Context: peer.ctx,
				Notification: func(id string, configuration models.Configuration, callback pluginCallback) error {
					return callbacks.addNotification(peer, id, configuration, callback)
				},
			})
		},
	})
	if err != nil {
		return err
	}
	if err := rt.CallVoid("load"); err != nil {
		rt.Close()
		return err
	}
	context.AfterFunc(peer.ctx, rt.Close)
	return nil
}

func checkSandboxWorkerFixture(request sandboxTestRequest) error {
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_DATA, &limit); err != nil {
		return fmt.Errorf("read sandbox data limit: %w", err)
	}
	if limit.Cur > workerDataLimit || limit.Max > workerDataLimit {
		return fmt.Errorf("sandbox data limit was not applied: %+v", limit)
	}
	mapped, err := unix.Mmap(-1, 0, workerDataLimit, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
	if err == nil {
		_ = unix.Munmap(mapped)
		return errors.New("sandbox allowed an oversized writable mapping")
	}
	if !errors.Is(err, unix.ENOMEM) {
		return fmt.Errorf("check sandbox data limit: %w", err)
	}
	if os.Getuid() != 65534 || os.Getgid() != 65534 {
		return errors.New("worker used the panel UID or GID")
	}
	if _, exists := os.LookupEnv("KOMARI_WORKER_HOST_FIXTURE"); exists {
		return errors.New("worker inherited panel environment")
	}
	if _, err := os.Stat(request.HostOnly); !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("panel fixture visible inside worker: %v", err)
	}
	if err := os.WriteFile(filepath.Join(workerPackageDir, "changed.txt"), []byte("fixture"), 0600); !errors.Is(err, syscall.EROFS) {
		return fmt.Errorf("package directory is writable: %v", err)
	}
	target, err := url.Parse(request.URL)
	if err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(target.Host)
	if err != nil {
		return err
	}
	if conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), time.Second); err == nil {
		_ = conn.Close()
		return errors.New("worker can reach the panel network without the broker")
	}
	vm, err := jsruntime.New(`
		const fs = require("fs");
		async function check(url, host, port, allow) {
			fs.writeFileSync(__storageDir__ + "/result.txt", require("./module.js"));
			let fetched = false;
			try {
				const response = await fetch(url);
				fetched = await response.text() === "provider fixture";
			} catch (_) {}
			const connected = await new Promise((resolve) => {
				const socket = require("net").connect({host, port: Number(port)});
				socket.on("connect", () => { socket.destroy(); resolve(true); });
				socket.on("error", () => resolve(false));
			});
			if (fetched !== allow || connected !== allow) {
				throw new Error("unexpected broker decision fetch=" + fetched + " net=" + connected);
			}
			return true;
		}
	`, jsruntime.Options{
		BaseDir: workerPackageDir, StorageDir: workerStorageDir, NodeJS: true, Timeout: 2 * time.Second,
		OutboundDial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialWorkerEgress(ctx, workerEgressSocket, network, address)
		},
	})
	if err != nil {
		return err
	}
	defer vm.Close()
	return vm.Call("check", request.URL, host, port, request.Allow)
}

func TestWorkerFrameRejectsOversizedHeaderBeforeReadingBody(t *testing.T) {
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], maxWorkerFrameBytes+1)
	r := bytes.NewReader(header[:])
	var data string
	if err := readWorkerFrame(r, &data, maxWorkerFrameBytes); err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("oversized frame accepted or body read: %v", err)
	}
}
