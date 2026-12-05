package plugin

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Calcium-Ion/moejs"
	"github.com/komari-monitor/komari/pkg/jsruntime/native"
	"github.com/komari-monitor/komari/pkg/rpc"
)

// registerRPC registers a plugin-owned RPC method. The handler is a
// JavaScript function receiving the JSON-RPC params and returning the result
// (or throwing an Error with optional code/data). Called from the plugin's
// own event loop during script evaluation; it takes the manager lock itself.
func (m *Manager) registerRPC(inst *Instance, method string, handler pluginCallback) error {
	method = strings.TrimSpace(method)
	if method == "" || reservedRPCNamespace(method) {
		return fmt.Errorf("invalid RPC method name %q", method)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.instances[inst.info.Short] != inst {
		return fmt.Errorf("plugin %q is not loaded", inst.info.Short)
	}
	inst.mu.Lock()
	if inst.rpcMethods == nil {
		inst.rpcMethods = make(map[string]pluginCallback)
	}
	if _, exists := inst.rpcMethods[method]; exists {
		inst.mu.Unlock()
		return nil // already registered in this load
	}
	inst.rpcMethods[method] = handler
	inst.mu.Unlock()
	if err := rpc.Register(method, m.rpcHandler(inst.info.Short, method, inst.generation)); err != nil {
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
		ready := inst.runtime != nil
		inst.mu.RUnlock()
		if !ready || inst.ctx.Err() != nil || handler == nil {
			return nil, &rpc.JsonRpcError{Code: rpc.MethodNotFound, Message: "method not found", Data: method}
		}

		callCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		stop := context.AfterFunc(inst.ctx, cancel)
		defer stop()
		value, err := handler.Invoke(callCtx, []any{req.Params}, true)
		if err == nil {
			return value, nil
		}
		var failure *rpc.JsonRpcError
		switch {
		case errors.As(err, &failure):
			return nil, failure
		case inst.ctx.Err() != nil || errors.Is(err, errPluginCallbackUnavailable):
			return nil, rpc.MakeError(rpc.Unavailable, "plugin runtime is closed", nil)
		case ctx.Err() != nil:
			return nil, rpc.MakeError(rpc.DeadlineExceeded, "plugin RPC request canceled", nil)
		case errors.Is(err, context.DeadlineExceeded):
			return nil, rpc.MakeError(rpc.DeadlineExceeded, "plugin RPC handler timed out", nil)
		default:
			return nil, rpc.MakeError(rpc.InternalError, "plugin RPC handler failed", nil)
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
