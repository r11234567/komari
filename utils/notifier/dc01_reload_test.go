package notifier

import (
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/corn"
)

func TestLoadNotificationReloadSkipsInvalidInterval(t *testing.T) {
	t.Cleanup(corn.StopAll)
	svc := &LoadNotificationService{
		tasks:        make(map[int][]models.LoadNotification),
		lastNotified: make(map[uint]time.Time),
	}
	err := svc.Reload([]models.LoadNotification{
		{Id: 1, Name: "bad-neg", Clients: models.StringArray{"n1"}, Metric: "cpu", Threshold: 80, Ratio: 0.5, Interval: -5},
		{Id: 2, Name: "bad-zero", Clients: models.StringArray{"n1"}, Metric: "cpu", Threshold: 80, Ratio: 0.5, Interval: 0},
		{Id: 3, Name: "valid", Clients: models.StringArray{"n1"}, Metric: "cpu", Threshold: 80, Ratio: 0.5, Interval: 10},
	})
	if err != nil {
		t.Fatalf("Reload must skip invalid intervals instead of failing: %v", err)
	}
	if _, ok := svc.tasks[-5]; ok {
		t.Fatal("negative interval task must not be scheduled")
	}
	if _, ok := svc.tasks[0]; ok {
		t.Fatal("zero interval task must not be scheduled")
	}
	if len(svc.tasks[10]) != 1 || svc.tasks[10][0].Id != 3 {
		t.Fatalf("expected valid task 3 to remain scheduled, got %+v", svc.tasks)
	}
}
