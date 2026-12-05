package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"runtime/metrics"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/jsruntime"
	"github.com/komari-monitor/komari/pkg/jsruntime/require"
	"golang.org/x/sys/unix"
)

type workerLoadRequest struct {
	Short       string
	Entry       string
	Digest      string
	APIVersion  uint32
	Permissions models.PluginPermissions
	AgentJobs   bool
}

const workerDataLimit = 512 << 20

type workerFunctionCall struct {
	Name string
	Args []any
	Void bool
}

type managedPluginWorker struct {
	process *pluginProcess
	peer    *workerControl
	egress  *workerEgress
	streams *workerStreams
	dir     string
	cancel  context.CancelFunc
	timeout time.Duration
	once    sync.Once
}

func (w *managedPluginWorker) Alive() bool {
	select {
	case <-w.process.exited:
		return false
	default:
		return w.peer.ctx.Err() == nil
	}
}

var workerExecutable = os.Executable

// CheckWorkerSandbox starts the same sandbox as an installed plugin and
// checks the control channel without loading a package.
func CheckWorkerSandbox() error {
	dir, err := os.MkdirTemp("/tmp", "komari-plugin-check-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	storage := filepath.Join(dir, "storage")
	if err := os.Mkdir(storage, 0700); err != nil {
		return err
	}
	executable, err := workerExecutable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	logs := newLogBuffer(defaultLogBufferSize)
	process, err := startPluginProcess(ctx, executable, dir, storage, "", "", []string{WorkerProcessArg}, logs)
	if err != nil {
		return err
	}
	defer process.Close()
	peer := startWorkerControl(ctx, process.output, process.input, nil)
	var ready bool
	if err := peer.call(ctx, "worker.ready", nil, &ready); err != nil || !ready {
		process.Close()
		return fmt.Errorf("plugin Worker sandbox is unavailable: %v (%s)", err, strings.TrimSpace(logs.String()))
	}
	return nil
}

func startManagedPluginWorker(m *Manager, inst *Instance, storageDir, digest string, logs *LogBuffer, agentJobs bool) (_ pluginRuntime, err error) {
	executable, err := workerExecutable()
	if err != nil {
		return nil, err
	}
	packageDir, err := filepath.Abs(inst.dir)
	if err != nil {
		return nil, err
	}
	storageDir, err = filepath.Abs(storageDir)
	if err != nil {
		return nil, err
	}
	for _, path := range []string{packageDir, storageDir} {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, errors.New("plugin Worker package and storage must be real directories")
		}
	}
	socketDir, err := os.MkdirTemp("/tmp", "komari-plugin-")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	info := inst.info
	timeout := time.Duration(info.Permissions.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	worker := &managedPluginWorker{dir: socketDir, cancel: cancel, timeout: timeout}
	defer func() {
		if err != nil {
			worker.Close()
		}
	}()
	approvedDigest := receiptDigest(inst.info.Short)
	worker.egress, err = startWorkerEgress(ctx, socketDir, func(endpoint string, ip netip.Addr) (EgressGrant, bool, bool) {
		state := m.stateStore().get(inst.info.Short)
		if inst.ctx.Err() != nil || approvedDigest == "" || state.ApprovedPackageDigest != approvedDigest {
			return EgressGrant{}, false, true
		}
		hasPolicy := false
		for _, grant := range state.WorkerEgressGrants {
			if grant.Endpoint == endpoint {
				hasPolicy = true
				if grant.matchesIP(ip) {
					return grant, true, true
				}
			}
		}
		return EgressGrant{}, false, hasPolicy
	})
	if err != nil {
		return nil, err
	}
	worker.streams, err = startWorkerStreams(ctx, socketDir)
	if err != nil {
		return nil, err
	}
	worker.process, err = startPluginProcess(ctx, executable, packageDir, storageDir, worker.egress.path, worker.streams.listener.Addr().String(), []string{WorkerProcessArg}, logs)
	if err != nil {
		return nil, err
	}
	host := workerHostOperations{
		server: m.serverOperations(inst),
		active: func() bool { return inst.ctx.Err() == nil && m.instanceFor(inst.info.Short) == inst },
		agent:  func(op string, args any) (any, error) { return m.callPluginAgentJobs(inst, op, args) },
		events: make(chan workerCallbackMessage, 64),
		logs:   logs,
		route: func(peer *workerControl, handle uint64) pluginRouteCallback {
			return worker.streams.route(peer, handle, logs)
		},
		hook: func(peer *workerControl, handle uint64) pluginHookCallback {
			return worker.streams.hook(peer, handle, worker.timeout)
		},
	}
	worker.peer = startWorkerControl(ctx, worker.process.output, worker.process.input, host.handle)
	go func() {
		for {
			select {
			case <-worker.peer.ctx.Done():
				return
			case event := <-host.events:
				callCtx, cancel := context.WithTimeout(worker.peer.ctx, 5*time.Second)
				_ = worker.peer.call(callCtx, workerInvokeMethod, event, nil)
				cancel()
			}
		}
	}()
	load := workerLoadRequest{
		Short: info.Short, Entry: info.Entry, Digest: digest, APIVersion: info.APIVersion,
		Permissions: info.Permissions, AgentJobs: agentJobs,
	}
	if err = worker.call("worker.load", load, nil); err != nil {
		if errors.Is(err, errPluginCallbackUnavailable) {
			return nil, fmt.Errorf("plugin sandbox exited during initialization; see plugin logs: %w", err)
		}
		return nil, err
	}
	if err = worker.call("worker.start", nil, nil); err != nil {
		return nil, fmt.Errorf("load() failed: %w", err)
	}
	inst.mu.Lock()
	inst.timeout = worker.timeout
	inst.mu.Unlock()
	go worker.watch(m, inst, logs)
	return worker, nil
}

func closeWorkerEgressGrant(short string, grant EgressGrant) {
	inst := global.instanceFor(short)
	if inst == nil {
		return
	}
	inst.mu.RLock()
	defer inst.mu.RUnlock()
	if worker, ok := inst.runtime.(*managedPluginWorker); ok {
		worker.egress.revoke(grant)
	}
}

func (w *managedPluginWorker) watch(m *Manager, inst *Instance, logs *LogBuffer) {
	select {
	case <-w.peer.ctx.Done():
	case <-w.process.exited:
	}
	inst.cancel()
	w.Close()
	packageMu.Lock()
	defer packageMu.Unlock()
	if m.instanceFor(inst.info.Short) != inst {
		return
	}
	reason := errors.New("plugin Worker disconnected")
	if errors.Is(context.Cause(w.peer.ctx), errWorkerControlWriteTimeout) {
		reason = errWorkerControlWriteTimeout
	} else if w.process.err != nil {
		reason = fmt.Errorf("plugin Worker exited: %w", w.process.err)
	}
	m.dropInstance(inst.info.Short, inst)
	_, _ = fmt.Fprintln(logs, "[plugin]", reason)
	_ = m.disableWithError(inst.info.Short, m.stateStore().get(inst.info.Short), reason)
}

func (w *managedPluginWorker) call(method string, request, reply any) error {
	ctx, cancel := context.WithTimeout(w.peer.ctx, w.timeout+time.Second)
	defer cancel()
	return w.peer.call(ctx, method, request, reply)
}

func (w *managedPluginWorker) HasFunction(name string) bool {
	var has bool
	return w.call("worker.hasFunction", name, &has) == nil && has
}

func (w *managedPluginWorker) Call(name string, args ...any) error {
	return w.call("worker.function", workerFunctionCall{Name: name, Args: args}, nil)
}

func (w *managedPluginWorker) CallVoid(name string, args ...any) error {
	return w.call("worker.function", workerFunctionCall{Name: name, Args: args, Void: true}, nil)
}

func (w *managedPluginWorker) Close() {
	w.once.Do(func() {
		w.cancel()
		if w.process != nil {
			w.process.Close()
		}
		if w.egress != nil {
			w.egress.Close()
		}
		if w.streams != nil {
			_ = w.streams.listener.Close()
		}
		_ = os.RemoveAll(w.dir)
	})
}

func RunWorker() error {
	if os.Getuid() != 65534 || os.Getgid() != 65534 {
		return errors.New("plugin Worker requires the sandbox identity")
	}
	if err := restrictPluginWorker(); err != nil {
		return err
	}
	go monitorWorkerMemory()
	var mu sync.Mutex
	var runtime *jsruntime.Runtime
	loading := false
	var started atomic.Bool
	callbacks := &workerCallbacks{streams: make(chan struct{}, 2*workerStreamLimit)}
	peer := startWorkerControl(context.Background(), os.Stdin, os.Stdout, func(ctx context.Context, peer *workerControl, method string, data json.RawMessage) (any, error) {
		if method == "worker.ready" {
			return true, nil
		}
		if method == "worker.load" {
			mu.Lock()
			if loading || runtime != nil {
				mu.Unlock()
				return nil, errors.New("plugin Worker can only load one runtime")
			}
			loading = true
			callbacks.ctx = peer.ctx
			mu.Unlock()
			var request workerLoadRequest
			if err := json.Unmarshal(data, &request); err != nil {
				return nil, err
			}
			rt, err := loadWorkerScript(peer, callbacks, request)
			if err != nil {
				return nil, err
			}
			mu.Lock()
			runtime = rt
			mu.Unlock()
			return nil, nil
		}
		mu.Lock()
		rt := runtime
		mu.Unlock()
		if rt == nil {
			return nil, errNotLoaded
		}
		switch method {
		case "worker.start":
			if !started.CompareAndSwap(false, true) {
				return nil, errors.New("plugin Worker was already started")
			}
			if rt.HasFunction("load") {
				return nil, rt.CallVoid("load")
			}
			return nil, nil
		case workerInvokeMethod:
			return callbacks.invoke(ctx, data)
		case workerStreamMethod:
			return nil, callbacks.openStream(ctx, data)
		case "worker.hasFunction":
			var name string
			if err := json.Unmarshal(data, &name); err != nil {
				return nil, err
			}
			return rt.HasFunction(name), nil
		case "worker.function":
			var request workerFunctionCall
			if err := json.Unmarshal(data, &request); err != nil {
				return nil, err
			}
			if request.Void {
				return nil, rt.CallVoid(request.Name, request.Args...)
			}
			return nil, rt.Call(request.Name, request.Args...)
		}
		return nil, errors.New("unknown plugin Worker operation")
	})
	<-peer.ctx.Done()
	return nil
}

func restrictPluginWorker() error {
	debug.SetMaxThreads(32)
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("set plugin Worker no-new-privileges: %w", err)
	}
	for kind, ceiling := range map[int]uint64{
		unix.RLIMIT_NOFILE: 256,
		unix.RLIMIT_CORE:   0,
		unix.RLIMIT_FSIZE:  128 << 20,
		// Limit the writable data mappings Go uses for its heap while allowing
		// it to reserve the virtual address space required by the runtime.
		unix.RLIMIT_DATA: workerDataLimit,
	} {
		var limit unix.Rlimit
		if err := unix.Getrlimit(kind, &limit); err != nil {
			return fmt.Errorf("read plugin Worker resource limit: %w", err)
		}
		limit.Cur = min(limit.Cur, ceiling)
		limit.Max = min(limit.Max, ceiling)
		if err := unix.Setrlimit(kind, &limit); err != nil {
			return fmt.Errorf("set plugin Worker resource limit: %w", err)
		}
	}
	return nil
}

func monitorWorkerMemory() {
	const memoryCeiling = 320 << 20
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	samples := []metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	for range ticker.C {
		metrics.Read(samples)
		if samples[0].Value.Uint64()-samples[1].Value.Uint64() > memoryCeiling {
			_, _ = fmt.Fprintln(os.Stderr, "plugin Worker exceeded its Go memory limit")
			os.Exit(1)
		}
	}
}

func loadWorkerScript(peer *workerControl, callbacks *workerCallbacks, request workerLoadRequest) (*jsruntime.Runtime, error) {
	if !validShort(request.Short) || !filepath.IsLocal(request.Entry) ||
		request.Permissions.AllowExec || request.Permissions.AllowListen || request.Permissions.AllowAllFileAccess {
		return nil, errors.New("plugin Worker rejected its load request")
	}
	script, err := os.ReadFile(filepath.Join(workerPackageDir, request.Entry))
	if err != nil {
		return nil, err
	}
	if scriptSHA256(script) != request.Digest {
		return nil, errors.New("plugin Worker entry digest changed during load")
	}
	info := models.Plugin{Short: request.Short, APIVersion: request.APIVersion, Permissions: request.Permissions}
	options := jsruntime.Options{
		BaseDir: workerPackageDir, StorageDir: workerStorageDir, NodeJS: info.Permissions.Node,
		MaxHTTPBodyBytes: info.Permissions.MaxHTTPBodyBytes, MaxChildOutputBytes: info.Permissions.MaxChildOutputBytes,
		Timeout: time.Duration(info.Permissions.TimeoutSeconds) * time.Second, Console: workerConsole{peer},
		OutboundDial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dialWorkerEgress(ctx, workerEgressSocket, network, address)
		},
		ConfigureHost: func(host *jsruntime.Host, registry *require.Registry) {
			registerServerModule(host, registry, info, callbacks.serverOperations(peer))
			if request.AgentJobs {
				registerPluginV2Module(registry, func(operation string, args any) (any, error) {
					var reply any
					err := peer.call(peer.ctx, "host.agent", workerHostCall{Method: operation, Params: args}, &reply)
					return reply, err
				})
			}
		},
	}
	if request.AgentJobs {
		options.RequireLoader = func(string) ([]byte, error) {
			return nil, errors.New("bundle V2 Agent plugin code into the approved entry")
		}
	}
	return jsruntime.New(string(script), options)
}

type workerConsole struct{ peer *workerControl }

func (w workerConsole) Write(data []byte) (int, error) {
	size := len(data)
	if len(data) > defaultLogBufferSize {
		data = data[len(data)-defaultLogBufferSize:]
	}
	payload, _ := json.Marshal(string(data))
	select {
	case w.peer.logs <- payload:
	default:
	}
	return size, nil
}
