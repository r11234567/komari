package plugin

import (
	"context"
	"fmt"
	"sync/atomic"

	"github.com/komari-monitor/komari/pkg/corn"
)

// cronJobSeq gives every registered cron job a process-unique id. Job names
// stay unique across plugin reloads because unload cancels every job of the
// plugin before a new load registers replacements.
var cronJobSeq atomic.Uint64

// registerCron registers one cron job for a plugin. The handler is a
// JavaScript function that runs on the plugin's own event loop each time the
// schedule fires. It is called from the plugin's own event loop during script
// evaluation and takes the manager lock itself; the critical section is short
// and never waits on the event loop, so no lock cycle is possible. The job is
// removed automatically when the plugin is unloaded or fails to load.
func (m *Manager) registerCron(inst *Instance, spec string, fn pluginEventCallback) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.instances[inst.info.Short] != inst {
		return fmt.Errorf("plugin %q is not loaded", inst.info.Short)
	}

	name := fmt.Sprintf("plugin:%s:%d", inst.info.Short, cronJobSeq.Add(1))
	if err := corn.AddContextFunc(name, spec, false, func(ctx context.Context) {
		inst.mu.RLock()
		ready := inst.runtime != nil
		inst.mu.RUnlock()
		if ready && ctx.Err() == nil && inst.ctx.Err() == nil {
			fn.Post(ctx, nil)
		}
	}); err != nil {
		return err
	}
	inst.mu.Lock()
	inst.cronJobs = append(inst.cronJobs, name)
	inst.mu.Unlock()
	return nil
}
