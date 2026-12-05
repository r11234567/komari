package utils

import (
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
)

func TestPingTasksStaggerByTaskAcrossNodes(t *testing.T) {
	tasks := make([]models.PingTask, 21)
	for i := range tasks {
		tasks[i] = models.PingTask{Id: uint(len(tasks) - i), Interval: 60, Clients: models.StringArray{"a", "b"}}
	}
	period := time.Minute
	for i, slot := range staggerPingTasks(period, tasks) {
		if slot.task.Id != uint(i+1) || slot.phase != time.Duration(i)*(period/21) {
			t.Fatalf("slot %d = %v, %v", i, slot.task.Id, slot.phase)
		}
		if got := targetPingClientUUIDs(slot.task); len(got) != 2 || got[0] != "a" || got[1] != "b" {
			t.Fatalf("task %d lost a client: %v", slot.task.Id, got)
		}
	}
}

func TestIsPingTaskAssignedUsesCurrentSchedule(t *testing.T) {
	manager.mu.Lock()
	previous := manager.tasks
	manager.tasks = map[int][]models.PingTask{
		5: {{Id: 7, Clients: models.StringArray{"client-a"}, Interval: 5}},
	}
	manager.mu.Unlock()
	t.Cleanup(func() {
		manager.mu.Lock()
		manager.tasks = previous
		manager.mu.Unlock()
	})

	if !IsPingTaskAssigned(7, "client-a") {
		t.Fatal("assigned ping task was rejected")
	}
	if IsPingTaskAssigned(7, "client-b") || IsPingTaskAssigned(99, "client-a") {
		t.Fatal("unassigned ping task was accepted")
	}
}
