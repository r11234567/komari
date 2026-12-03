package plugin

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Calcium-Ion/moejs"
	"github.com/Calcium-Ion/moejs/engine"
	"github.com/komari-monitor/komari/pkg/jsruntime/native"
	"github.com/komari-monitor/komari/pkg/rpc"
)

// registerRPC registers a plugin-owned RPC method. The handler is a
// JavaScript function receiving the JSON-RPC params and returning the result
// (or throwing an Error with optional code/data). Called from the plugin's
// own event loop during script evaluation; it takes the manager lock itself.
func (m *Manager) registerRPC(short, method string, handler moejs.Value) error {
	method = strings.TrimSpace(method)
	if method == "" || reservedRPCNamespace(method) {
		return fmt.Errorf("invalid RPC method name %q", method)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	inst, ok := m.instances[short]
	if !ok {
		return fmt.Errorf("plugin %q is not loaded", short)
	}
	inst.mu.Lock()
	if inst.rpcMethods == nil {
		inst.rpcMethods = make(map[string]moejs.Value)
	}
	if _, exists := inst.rpcMethods[method]; exists {
		inst.mu.Unlock()
		return nil // already registered in this load
	}
	inst.rpcMethods[method] = handler
	inst.mu.Unlock()
	if err := rpc.Register(method, m.rpcHandler(short, method, 0)); err != nil {
		inst.mu.Lock()
		delete(inst.rpcMethods, method)
		inst.mu.Unlock()
		return err
	}
	rpc.MarkPluginMethod(method)
	return nil
}

// rpcHandler bridges one registered RPC call into the plugin event loop.
func (m *Manager) rpcHandler(short, method string, generation uint64) rpc.Handler {
	return func(ctx context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
		inst := m.instanceFor(short)
		if inst == nil || (generation != 0 && inst.generation != generation) {
			return nil, &rpc.JsonRpcError{Code: rpc.Unavailable, Message: fmt.Sprintf("plugin %q is not loaded", short)}
		}
		inst.mu.RLock()
		handler := inst.rpcMethods[method]
		host := inst.host
		alive := inst.runtime != nil
		inst.mu.RUnlock()
		if !alive || handler.IsUndefined() || host == nil {
			return nil, &rpc.JsonRpcError{Code: rpc.MethodNotFound, Message: "method not found", Data: method}
		}

		type invocationResult struct {
			value any
			err   *rpc.JsonRpcError
		}
		resultCh := make(chan invocationResult, 1)
		finish := func(result invocationResult) {
			select {
			case resultCh <- result:
			default:
			}
		}
		queued := host.RunOnLoop(func(vm *moejs.Runtime) {
			if ctx.Err() != nil {
				return
			}
			runErr := host.RunJob(vm, "plugin rpc "+method, func() error {
				params := native.From(vm, req.Params)
				if params.IsUndefined() {
					params = moejs.Null()
				}
				value, callErr := vm.CallFunction(handler, moejs.Undefined(), params)
				if callErr != nil {
					finish(invocationResult{err: jsErrorToRPCError(vm, callErr)})
					return nil // error is captured, do not double-report
				}
				resolve := func(value moejs.Value) {
					exported, err := exportJSValue(vm, value)
					if err != nil {
						finish(invocationResult{err: rpc.MakeError(rpc.InternalError, "invalid plugin RPC result", nil)})
						return
					}
					finish(invocationResult{value: exported})
				}
				if _, _, promise := moejs.PromiseResult(value); !promise {
					resolve(value)
					return nil
				}
				then := native.Get(vm, native.Object(vm, value), "then")
				if !engine.IsCallable(then) {
					return errors.New("plugin RPC Promise has no then method")
				}
				fulfilled := native.Bind(vm, "rpcFulfilled", 1, func(_ *moejs.Realm, _ moejs.Value, args []moejs.Value) (moejs.Value, error) {
					resolve(moejs.Arg(args, 0))
					return moejs.Undefined(), nil
				})
				rejected := native.Bind(vm, "rpcRejected", 1, func(_ *moejs.Realm, _ moejs.Value, args []moejs.Value) (moejs.Value, error) {
					finish(invocationResult{err: jsErrorToRPCError(vm, &moejs.Exception{Value: moejs.Arg(args, 0)})})
					return moejs.Undefined(), nil
				})
				_, err := vm.CallFunction(then, value, fulfilled, rejected)
				return err
			})
			if runErr != nil {
				finish(invocationResult{err: rpc.MakeError(rpc.InternalError, "plugin RPC handler failed", nil)})
			}
		})
		if !queued {
			return nil, &rpc.JsonRpcError{Code: rpc.Unavailable, Message: "plugin runtime is closed"}
		}
		timer := time.NewTimer(host.Timeout())
		defer timer.Stop()
		select {
		case result := <-resultCh:
			return result.value, result.err
		case <-ctx.Done():
			return nil, rpc.MakeError(rpc.DeadlineExceeded, "plugin RPC request canceled", nil)
		case <-inst.ctx.Done():
			return nil, rpc.MakeError(rpc.Unavailable, "plugin runtime is closed", nil)
		case <-timer.C:
			return nil, &rpc.JsonRpcError{Code: rpc.DeadlineExceeded, Message: "plugin RPC handler timed out"}
		}
	}
}

// exportJSValue exports a native JavaScript value into a JSON-RPC result. Circular
// structures and other export failures become an error instead of panicking
// inside the event loop.
func exportJSValue(vm *moejs.Runtime, value moejs.Value) (result any, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			result = nil
			err = fmt.Errorf("export JavaScript value: %v", recovered)
		}
	}()
	return vm.ToGo(value)
}

// jsErrorToRPCError converts a thrown JavaScript error into a JSON-RPC error,
// honoring optional code/data properties.
func jsErrorToRPCError(vm *moejs.Runtime, err error) *rpc.JsonRpcError {
	code := rpc.InternalError
	message := err.Error()
	var data any
	var exception *moejs.Exception
	if errors.As(err, &exception) {
		if exception.Value.IsObject() {
			obj := exception.Value.AsObject()
			if value := native.Get(vm, obj, "code"); !value.IsUndefined() {
				if n := native.Int(vm, value); n != 0 {
					code = int(n)
				}
			}
			if value := native.Get(vm, obj, "message"); !value.IsUndefined() && native.String(vm, value) != "" {
				message = native.String(vm, value)
			}
			if value := native.Get(vm, obj, "data"); !value.IsUndefined() {
				if exported, exportErr := exportJSValue(vm, value); exportErr == nil {
					data = exported
				}
			}
		}
	}
	return &rpc.JsonRpcError{Code: code, Message: message, Data: data}
}

func reservedRPCNamespace(method string) bool {
	if strings.HasPrefix(strings.ToLower(method), "rpc.") {
		return true
	}
	namespace, _, found := strings.Cut(strings.ToLower(method), ":")
	if !found {
		return false
	}
	switch namespace {
	case "admin", "client", "public", "common", "rpc":
		return true
	}
	return false
}
