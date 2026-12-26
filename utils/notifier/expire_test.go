package notifier

import (
	"strings"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
)

func TestFormatExpireNotificationMessageIncludesAlreadyExpired(t *testing.T) {
	now := time.Date(2026, 12, 26, 1, 0, 0, 0, time.UTC)
	expired := now.Add(-2 * time.Hour)
	soon := now.Add(3 * 24 * time.Hour)
	far := now.Add(30 * 24 * time.Hour)

	msg := formatExpireNotificationMessage([]models.Client{
		{Name: "overdue-node", ExpiredAt: &expired},
		{Name: "soon-node", ExpiredAt: &soon},
		{Name: "far-node", ExpiredAt: &far},
		{Name: "longterm-node", ExpiredAt: nil},
	}, now, 7)

	if !strings.Contains(msg, "• overdue-node (expired)\n") {
		t.Fatalf("expected overdue node in expire message, got %q", msg)
	}
	if !strings.Contains(msg, "• soon-node (3d)\n") {
		t.Fatalf("expected soon node in expire message, got %q", msg)
	}
	if strings.Contains(msg, "far-node") || strings.Contains(msg, "longterm-node") {
		t.Fatalf("unexpected node in expire message: %q", msg)
	}
}
