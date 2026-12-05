package plugin

import (
	"bytes"
	"context"
	"net/http"

	"github.com/Calcium-Ion/moejs"
	"github.com/Calcium-Ion/moejs/engine"
	"github.com/komari-monitor/komari/pkg/jsruntime"
	"github.com/komari-monitor/komari/pkg/jsruntime/native"
	"github.com/komari-monitor/komari/web/connection"
)

type hookInvocation struct {
	Request    map[string]any
	Response   map[string]any
	Connection *connection.ConnInfo
	Frame      *hookFrame
}

type hookFrame struct {
	Type int
	Data []byte
}

type hookResult struct {
	Method  string
	URL     string
	Headers http.Header
	Body    *string
	Status  *int
	Deny    bool
	Reason  string
	Drop    bool
	Type    *int
	Data    []byte
}

type pluginHookCallback func(context.Context, hookInvocation) (hookResult, error)

func localHookCallback(host *jsruntime.Host, kind hookKind, fn moejs.Value) pluginHookCallback {
	return func(ctx context.Context, input hookInvocation) (hookResult, error) {
		timeout := host.Timeout()
		if input.Frame != nil {
			timeout = wsFrameHookTimeout
		}
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		type outcome struct {
			changes hookResult
			err     error
		}
		result := make(chan outcome, 1)
		if !host.RunOnLoop(func(vm *moejs.Runtime) {
			if ctx.Err() != nil {
				return
			}
			var changes hookResult
			err := host.RunJob(vm, "plugin "+string(kind)+" hook", func() error {
				var args []moejs.Value
				switch kind {
				case hookRequest:
					args = []moejs.Value{native.From(vm, input.Request)}
				case hookResponse:
					args = []moejs.Value{native.From(vm, input.Request), native.From(vm, input.Response)}
				default:
					args = []moejs.Value{engine.ObjectValue(wsHookContext(vm, input.Connection))}
					if frame := input.Frame; frame != nil {
						args = append(args, engine.ObjectValue(wsFrameObject(vm, input.Connection, frame.Type, frame.Data)))
					}
				}
				value, err := vm.CallFunction(fn, moejs.Undefined(), args...)
				if err != nil {
					return err
				}
				switch kind {
				case hookRequest:
					obj := native.Object(vm, args[0])
					changes.Method = hookString(vm, obj, "method")
					changes.URL = hookString(vm, obj, "url")
					readHTTPHookResult(vm, obj, &changes)
				case hookResponse:
					obj := native.Object(vm, args[1])
					changes.Status = hookInt(vm, obj, "statusCode")
					readHTTPHookResult(vm, obj, &changes)
				case hookWSConnect:
					if !value.IsNull() && !value.IsUndefined() {
						obj := native.Object(vm, value)
						changes.Deny = native.Bool(native.Get(vm, obj, "deny"))
						changes.Reason = hookString(vm, obj, "reason")
					}
				case hookWSMessage, hookWSSend:
					if !value.IsNull() && !value.IsUndefined() {
						obj := native.Object(vm, value)
						changes.Drop = native.Bool(native.Get(vm, obj, "drop"))
						changes.Type = hookInt(vm, obj, "type")
						if data := native.Get(vm, obj, "data"); !data.IsNull() && !data.IsUndefined() {
							changes.Data = bytes.Clone(wsFrameBytes(vm, data))
						}
					}
				}
				return nil
			})
			result <- outcome{changes, err}
		}) {
			return hookResult{}, errPluginCallbackUnavailable
		}
		select {
		case completed := <-result:
			return completed.changes, completed.err
		case <-ctx.Done():
			return hookResult{}, ctx.Err()
		}
	}
}

func hookString(vm *moejs.Runtime, obj *engine.Object, key string) string {
	if value := native.Get(vm, obj, key); !value.IsUndefined() {
		return native.String(vm, value)
	}
	return ""
}

func hookInt(vm *moejs.Runtime, obj *engine.Object, key string) *int {
	if value := native.Get(vm, obj, key); !value.IsUndefined() {
		number := int(native.Int(vm, value))
		return &number
	}
	return nil
}

func readHTTPHookResult(vm *moejs.Runtime, obj *engine.Object, changes *hookResult) {
	if value := native.Get(vm, obj, "headers"); !value.IsUndefined() {
		var raw map[string]any
		if err := native.ExportTo(vm, value, &raw); err == nil {
			changes.Headers = normalizeHeader(raw)
		}
	}
	if value := native.Get(vm, obj, "body"); !value.IsUndefined() {
		body := native.String(vm, value)
		changes.Body = &body
	}
}
