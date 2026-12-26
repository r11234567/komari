package client

import (
	"testing"
	"time"
)

func TestPresenceTTLForTracksConfiguredReportInterval(t *testing.T) {
	t.Cleanup(func() {
		agentReportIntervals.Delete("node-default")
		agentReportIntervals.Delete("node-30s")
		agentReportIntervals.Delete("node-huge")
	})

	if got := presenceTTLFor("node-default"); got != postPresenceTTL {
		t.Fatalf("default TTL = %v, want %v", got, postPresenceTTL)
	}
	SetAgentReportInterval("node-30s", 30*time.Second)
	if got := presenceTTLFor("node-30s"); got != 105*time.Second {
		t.Fatalf("30s interval TTL = %v, want 105s", got)
	}
	SetAgentReportInterval("node-huge", 15*time.Minute)
	if got := presenceTTLFor("node-huge"); got != maxPostPresenceTTL {
		t.Fatalf("capped TTL = %v, want %v", got, maxPostPresenceTTL)
	}
}
