package plugin

import (
	"errors"

	"github.com/Calcium-Ion/moejs"
	"github.com/Calcium-Ion/moejs/engine"
	"github.com/komari-monitor/komari/pkg/jsruntime/native"
	"github.com/komari-monitor/komari/pkg/jsruntime/require"
)

func registerPluginV2Module(registry *require.Registry, call func(string, any) (any, error)) {
	registry.RegisterNativeModule("@komari/plugin-sdk", func(vm *moejs.Runtime, module *engine.Object) {
		exports := vm.Realm().NewObject()
		jobs := vm.Realm().NewObject()
		bind := func(name string, parse func([]moejs.Value) (any, error)) {
			_ = native.Function(vm, jobs, name, func(_ *moejs.Realm, _ moejs.Value, args []moejs.Value) (moejs.Value, error) {
				params, err := parse(args)
				if err != nil {
					return moejs.Undefined(), native.TypeError(vm, "%s", err)
				}
				value, err := call(name, params)
				if err != nil {
					return moejs.Undefined(), native.TypeError(vm, "%s", err)
				}
				return native.From(vm, value), nil
			})
		}
		bind("create", func(args []moejs.Value) (any, error) {
			if len(args) != 1 {
				return nil, errors.New("create requires a task type and an Agent ID")
			}
			var input map[string]any
			if err := native.ExportTo(vm, moejs.Arg(args, 0), &input); err != nil {
				return nil, errors.New("create requires a task type and an Agent ID")
			}
			return input, nil
		})
		parseID := func(args []moejs.Value) (any, error) {
			return native.String(vm, moejs.Arg(args, 0)), nil
		}
		bind("get", parseID)
		bind("cancel", parseID)
		_ = native.Set(vm, exports, "agentJobs", engine.ObjectValue(jobs))
		_ = native.Set(vm, module, "exports", engine.ObjectValue(exports))
	})
}
