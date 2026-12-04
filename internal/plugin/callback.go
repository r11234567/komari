package plugin

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/Calcium-Ion/moejs"
	"github.com/Calcium-Ion/moejs/engine"
	"github.com/komari-monitor/komari/pkg/jsruntime"
	"github.com/komari-monitor/komari/pkg/jsruntime/native"
	"github.com/komari-monitor/komari/pkg/rpc"
)

// pluginCallback accepts only values that can be projected across the runtime
// boundary. Routes and hooks need a separate interface for HTTP and streams.
type pluginCallback interface {
	Invoke(context.Context, []any, bool) (any, error)
}

type pluginEventCallback interface {
	Post(context.Context, []any) bool
}

type localPluginCallback struct {
	host    *jsruntime.Host
	name    string
	fn      moejs.Value
	pending *atomic.Int32
}

type callbackResult struct {
	value any
	err   error
}

var errPluginCallbackUnavailable = errors.New("plugin runtime is closed")

// Post schedules an event without waiting for a returned Promise. Cron and
// presence events may overlap asynchronous work, as they did before IPC.
func (c localPluginCallback) Post(ctx context.Context, args []any) bool {
	const maxPendingEvents = maxLegacyInventory
	if ctx.Err() != nil {
		return false
	}
	if c.pending.Add(1) > maxPendingEvents {
		c.pending.Add(-1)
		return false
	}
	if !c.host.RunOnLoop(func(vm *moejs.Runtime) {
		defer c.pending.Add(-1)
		if ctx.Err() != nil {
			return
		}
		_ = c.host.RunJob(vm, c.name, func() error {
			_, err := vm.CallFunction(c.fn, moejs.Undefined(), callbackArguments(vm, args)...)
			return err
		})
	}) {
		c.pending.Add(-1)
		return false
	}
	return true
}

func callbackArguments(vm *moejs.Runtime, args []any) []moejs.Value {
	values := make([]moejs.Value, len(args))
	for i, arg := range args {
		values[i] = native.From(vm, arg)
		if values[i].IsUndefined() {
			values[i] = moejs.Null()
		}
	}
	return values
}

func (c localPluginCallback) Invoke(ctx context.Context, args []any, wantResult bool) (any, error) {
	ctx, cancel := context.WithTimeout(ctx, c.host.Timeout())
	defer cancel()
	result := make(chan callbackResult, 1)
	finish := func(out callbackResult) {
		select {
		case result <- out:
		default:
		}
	}
	if !c.host.RunOnLoop(func(vm *moejs.Runtime) {
		if ctx.Err() != nil {
			return
		}
		err := c.host.RunJob(vm, c.name, func() error {
			value, err := vm.CallFunction(c.fn, moejs.Undefined(), callbackArguments(vm, args)...)
			if err != nil {
				finish(callbackResult{err: jsErrorToRPCError(vm, err)})
				return nil
			}
			resolve := func(value moejs.Value) {
				if !wantResult {
					finish(callbackResult{})
					return
				}
				exported, err := exportJSValue(vm, value)
				if err != nil {
					err = rpc.MakeError(rpc.InternalError, "invalid plugin RPC result", nil)
				}
				finish(callbackResult{value: exported, err: err})
			}
			if _, _, promise := moejs.PromiseResult(value); !promise {
				resolve(value)
				return nil
			}
			then := native.Get(vm, native.Object(vm, value), "then")
			if !engine.IsCallable(then) {
				return errors.New("plugin callback Promise has no then method")
			}
			fulfilled := native.Bind(vm, "callbackFulfilled", 1, func(_ *moejs.Realm, _ moejs.Value, args []moejs.Value) (moejs.Value, error) {
				resolve(moejs.Arg(args, 0))
				return moejs.Undefined(), nil
			})
			rejected := native.Bind(vm, "callbackRejected", 1, func(_ *moejs.Realm, _ moejs.Value, args []moejs.Value) (moejs.Value, error) {
				finish(callbackResult{err: jsErrorToRPCError(vm, &moejs.Exception{Value: moejs.Arg(args, 0)})})
				return moejs.Undefined(), nil
			})
			_, err = vm.CallFunction(then, value, fulfilled, rejected)
			return err
		})
		if err != nil {
			finish(callbackResult{err: err})
		}
	}) {
		return nil, errPluginCallbackUnavailable
	}
	select {
	case out := <-result:
		return out.value, out.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
