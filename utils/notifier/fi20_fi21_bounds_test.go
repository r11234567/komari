package notifier

import (
	"strings"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/stretchr/testify/assert"
)

func TestFI20ExpireNotificationLeadDaysClamped(t *testing.T) {
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	soon := now.Add(3 * 24 * time.Hour)
	msg := formatExpireNotificationMessage([]models.Client{{Name: "soon-node", ExpiredAt: &soon}}, now, 200000)
	assert.True(t, strings.Contains(msg, "soon-node (3d)"), "oversized lead days must clamp rather than overflow negative: %q", msg)
}

func TestFI21NormalizeOfflineGracePeriod(t *testing.T) {
	assert.Equal(t, 5*time.Minute, normalizeOfflineGracePeriod(0))
	assert.Equal(t, 5*time.Minute, normalizeOfflineGracePeriod(-10))
	assert.Equal(t, 90*time.Second, normalizeOfflineGracePeriod(90))
	assert.Equal(t, maxOfflineGracePeriodSeconds*time.Second, normalizeOfflineGracePeriod(maxOfflineGracePeriodSeconds))
	assert.Equal(t, maxOfflineGracePeriodSeconds*time.Second, normalizeOfflineGracePeriod(9223372037))
}
