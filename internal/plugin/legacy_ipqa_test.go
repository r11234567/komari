package plugin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/web/api"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestOriginalV1IPQAUsesSelectedSnapshotTasks(t *testing.T) {
	dir := os.Getenv("KOMARI_TEST_MARKET_DIR")
	if dir == "" {
		t.Skip("set KOMARI_TEST_MARKET_DIR to the audited market release fixtures")
	}
	const short = "ipqa-alert-report"
	const prefix = "/api/plugin/" + short
	withTempDataDir(t)
	engine := gin.New()
	engine.Use(func(c *gin.Context) {
		if c.GetHeader("X-Fixture-Admin") == "yes" {
			api.SetPrincipal(c, rpc.NewUserPrincipal("fixture-admin"))
		}
		c.Next()
	})
	MountLegacyIPQAAdminRoutes(engine, func(c *gin.Context) {
		if api.GetPrincipal(c) == nil {
			c.AbortWithStatus(http.StatusForbidden)
		}
	})
	engine.GET("/api/plugin/:short/*filepath", func(c *gin.Context) {
		if !ServeLegacyIPQARead(c) {
			c.Status(http.StatusNotFound)
		}
	})
	Init(gin.New())
	queue := PluginJobs
	PluginJobs = newPluginJobQueue()
	t.Cleanup(func() {
		_ = CloseAll()
		PluginJobs = queue
	})

	db := dbcore.GetDBInstance()
	nodes := []models.Client{
		{UUID: "fixture-ipqa-selected", Token: "ipqa-only-selected", Name: "Selected"},
		{UUID: "fixture-ipqa-other", Token: "ipqa-only-other", Name: "Other"},
	}
	require.NoError(t, db.Create(&nodes).Error)
	t.Cleanup(func() {
		_ = db.Delete(&models.Client{}, "uuid IN ?", []string{nodes[0].UUID, nodes[1].UUID}).Error
		_ = db.Delete(&models.PluginConfiguration{}, "short = ?", short).Error
	})
	staged, err := InstallOrStageZip(filepath.Join(dir, short+".zip"), "market fixture", short, "0.2.6", "test")
	require.NoError(t, err)
	require.Equal(t, legacyIPQAZIP, staged.Digest)
	require.NoError(t, SaveConfiguration(short, map[string]any{"all_nodes": true, "sync_archives": false}))
	require.NoError(t, DecidePackage(short, staged.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
	require.NotNil(t, global.instanceFor(short).agentAdapter)
	require.NoError(t, SetPluginJobTargets(short, staged.Digest, []string{nodes[0].UUID}, 0, func() error { return nil }))

	task := pluginjobv1.PluginTask_PLUGIN_TASK_IPQA_READ_SNAPSHOT
	attach := func(node, challenge string) *PluginJobAgent {
		stream, err := PluginJobs.Attach(&pluginjobv1.LeasePluginJobsRequest{
			AgentId: node, StreamChallenge: []byte(strings.Repeat(challenge, 32)),
			Availability: pluginjobv1.Availability_AVAILABILITY_READY, SupportedTasks: []pluginjobv1.PluginTask{task},
			Grants: []*pluginjobv1.PluginGrant{{PluginId: short, PackageSha256: staged.Digest, Task: task, GrantId: strings.Repeat("a", 32)}},
		})
		require.NoError(t, err)
		return stream
	}
	allowed := attach(nodes[0].UUID, "a")
	other := attach(nodes[1].UUID, "b")
	challenge := 'c'

	now := time.Now().UTC().Add(-time.Minute)
	filename := now.In(time.FixedZone("UTC+8", 8*3600)).Format("2006-01-02_150405") + ".json"
	snapshot, err := json.Marshal(map[string]any{
		"version": 1,
		"alerts": []map[string]any{
			{"time": now, "level": "WARNING", "message": "Fixture IPQA alert", "protocol": "v4"},
			{"time": now.Add(-48 * time.Hour), "level": "WARNING", "message": "Outside the window", "protocol": "v4"},
		},
		"archives": []map[string]any{
			{"protocol": "v4", "filename": filename, "modifiedAt": now, "report": map[string]any{"fixture": "archive sample"}},
		},
	})
	require.NoError(t, err)

	request := func(ctx context.Context, method, path, body string, admin bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, prefix+path, strings.NewReader(body)).WithContext(ctx)
		if admin {
			req.Header.Set("X-Fixture-Admin", "yes")
		}
		recorder := httptest.NewRecorder()
		engine.ServeHTTP(recorder, req)
		return recorder
	}
	denied := request(t.Context(), http.MethodPost, "/sync", "", false)
	require.Equal(t, http.StatusForbidden, denied.Code, denied.Body.String())
	require.Empty(t, allowed.Jobs)

	run := func(path, body string, expectedLeases int) string {
		ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
		defer cancel()
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { done <- request(ctx, http.MethodPost, path, body, true) }()
		for range expectedLeases {
			select {
			case job := <-allowed.Jobs:
				require.NotNil(t, job.Lease.GetIpqaReadSnapshot())
				require.True(t, PluginJobs.ConfirmDispatch(allowed, job))
				report := &pluginjobv1.ReportPluginJobRequest{
					AgentId: nodes[0].UUID, StreamChallenge: job.Lease.StreamChallenge, JobId: job.Lease.JobId, LeaseId: job.Lease.LeaseId,
					Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED,
					Result: &pluginjobv1.ReportPluginJobRequest_IpqaReadSnapshot{IpqaReadSnapshot: &pluginjobv1.IpqaReadSnapshotResult{
						ObservedAt: timestamppb.Now(), SnapshotJson: string(snapshot),
					}},
				}
				require.NoError(t, PluginJobs.Report(report))
				require.NoError(t, PluginJobs.Report(report))
				// The Connect handler closes its stream after each completed lease.
				PluginJobs.Detach(allowed)
				allowed = attach(nodes[0].UUID, string(challenge))
				challenge++
			case response := <-done:
				t.Fatalf("response arrived before the expected snapshot lease: %d %s", response.Code, response.Body.String())
			case <-ctx.Done():
				t.Fatalf("timed out waiting for snapshot lease: %+v", GetLogs(short))
			}
		}
		select {
		case response := <-done:
			require.Equal(t, http.StatusOK, response.Code, response.Body.String())
			require.Empty(t, allowed.Jobs)
			require.Empty(t, other.Jobs)
			return response.Body.String()
		case <-ctx.Done():
			t.Fatalf("timed out waiting for the original plugin route: %+v", GetLogs(short))
			return ""
		}
	}

	require.Contains(t, run("/test", `{"window":"last_24h"}`, 1), `"alertCount":1`)
	require.Contains(t, run("/sync", "", 1), `"fetchedArchives":1`)
	require.Contains(t, run("/sync", "", 1), `"fetchedArchives":0`)
	public := request(t.Context(), http.MethodGet, "/v1/overview", "", false)
	require.Equal(t, http.StatusOK, public.Code, public.Body.String())
	require.Contains(t, public.Body.String(), nodes[0].UUID)
	require.NotContains(t, public.Body.String(), nodes[1].UUID)
}
