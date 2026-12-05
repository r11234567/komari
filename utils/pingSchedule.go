package utils

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/corn"
	v2 "github.com/komari-monitor/komari/protocol/v2"
	agent_runtime "github.com/komari-monitor/komari/web/agent"
)

// PingTaskManager 管理定时器和任务
type PingTaskManager struct {
	mu    sync.RWMutex
	tasks map[int][]models.PingTask
}

func IsPingTaskAssigned(taskID uint, clientUUID string) bool {
	if taskID == 0 || clientUUID == "" {
		return false
	}
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	for _, tasks := range manager.tasks {
		for _, task := range tasks {
			if task.Id == taskID && task.AppliesToClient(clientUUID) {
				return true
			}
		}
	}
	return false
}

var manager = &PingTaskManager{
	tasks: make(map[int][]models.PingTask),
}

// Reload 重载时间表
func (m *PingTaskManager) Reload(pingTasks []models.PingTask) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	corn.RemovePrefix("ping:")
	m.tasks = make(map[int][]models.PingTask)

	// 按Interval分组任务
	taskGroups := make(map[int][]models.PingTask)
	for _, task := range pingTasks {
		if task.Interval <= 0 {
			continue
		}
		taskGroups[task.Interval] = append(taskGroups[task.Interval], task)
	}

	// Spread task IDs across each interval. All clients assigned to the
	// same task are dispatched in the same slot.
	for interval, tasks := range taskGroups {
		m.tasks[interval] = tasks
		period := time.Duration(interval) * time.Second
		for _, slot := range staggerPingTasks(period, tasks) {
			task := slot.task
			if err := corn.AddPhasedFunc(fmt.Sprintf("ping:%d:%d", interval, task.Id), period, slot.phase, func(ctx context.Context) {
				executePingTask(ctx, task)
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

type pingTaskSlot struct {
	task  models.PingTask
	phase time.Duration
}

func staggerPingTasks(period time.Duration, tasks []models.PingTask) []pingTaskSlot {
	slots := make([]pingTaskSlot, len(tasks))
	for i, task := range tasks {
		slots[i].task = task
	}
	sort.Slice(slots, func(i, j int) bool { return slots[i].task.Id < slots[j].task.Id })
	if len(slots) > 0 {
		step := period / time.Duration(len(slots))
		for i := range slots {
			slots[i].phase = time.Duration(i) * step
		}
	}
	return slots
}

// executePingTask 执行单个PingTask
func executePingTask(ctx context.Context, task models.PingTask) {
	var message struct {
		TaskID  uint   `json:"ping_task_id"`
		Message string `json:"message"`
		Type    string `json:"ping_type"`
		Target  string `json:"ping_target"`
	}

	message.Message = "ping"
	message.TaskID = task.Id
	message.Type = task.Type
	message.Target = task.Target

	for _, clientUUID := range targetPingClientUUIDs(task) {
		select {
		case <-ctx.Done():
			// Context was canceled, stop sending pings.
			return
		default:
			// Context is still active, continue.
		}

		agent_runtime.DispatchPing(clientUUID, message, v2.PingParams{TaskID: task.Id, Type: task.Type, Target: task.Target})
	}
}

// targetPingClientUUIDs 根据任务配置计算本次调度需要下发的在线服务器列表。
func targetPingClientUUIDs(task models.PingTask) []string {
	return task.Clients
}

// ReloadPingSchedule 加载或重载时间表
func ReloadPingSchedule(pingTasks []models.PingTask) error {
	return manager.Reload(pingTasks)
}
