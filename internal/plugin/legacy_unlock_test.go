package plugin

import (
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

func TestOriginalV1UnlockUsesOnlySelectedSandboxJobs(t *testing.T) {
	directory := os.Getenv("KOMARI_TEST_MARKET_DIR")
	if directory == "" {
		t.Skip("set KOMARI_TEST_MARKET_DIR to the audited market release fixtures")
	}
	withTempDataDir(t)
	Init(gin.New())
	previousQueue := PluginJobs
	PluginJobs = newPluginJobQueue()
	t.Cleanup(func() {
		_ = CloseAll()
		PluginJobs = previousQueue
	})
	db := dbcore.GetDBInstance()
	const selected, other, hidden = "fixture-unlock-selected", "fixture-unlock-other", "fixture-unlock-hidden"
	require.NoError(t, db.Create(&[]models.Client{
		{UUID: selected, Token: "fixture-unlock-a", Name: "Selected"},
		{UUID: other, Token: "fixture-unlock-b", Name: "Other"},
		{UUID: hidden, Token: "fixture-unlock-c", Name: "Hidden", Hidden: true},
	}).Error)
	t.Cleanup(func() {
		_ = db.Delete(&models.Client{}, "uuid IN ?", []string{selected, other, hidden}).Error
		_ = db.Delete(&models.PluginConfiguration{}, "short = ?", legacyUnlockShort).Error
	})

	staged, err := InstallOrStageZip(filepath.Join(directory, legacyUnlockShort+".zip"), "market fixture", legacyUnlockShort, "26.1024.1", "test")
	require.NoError(t, err)
	require.Equal(t, legacyUnlockZIP, staged.Digest)
	require.NoError(t, SaveConfiguration(legacyUnlockShort, map[string]any{"auto_probe_on_save": false, "ip_mode": "4"}))
	require.NoError(t, DecidePackage(legacyUnlockShort, staged.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
	require.NoError(t, SetPluginJobTargets(legacyUnlockShort, staged.Digest, []string{selected, hidden}, 0, func() error { return nil }))
	attach := func(node string, approved bool) *PluginJobAgent {
		request := &pluginjobv1.LeasePluginJobsRequest{
			AgentId: node, StreamChallenge: make([]byte, 32), Availability: pluginjobv1.Availability_AVAILABILITY_READY,
			SupportedTasks: []pluginjobv1.PluginTask{legacyUnlockTask},
		}
		if approved {
			request.Grants = []*pluginjobv1.PluginGrant{{PluginId: legacyUnlockShort, PackageSha256: staged.Digest,
				Task: legacyUnlockTask, GrantId: strings.Repeat("a", 32)}}
		}
		agent, err := PluginJobs.Attach(request)
		require.NoError(t, err)
		return agent
	}
	selectedAgent, otherAgent, hiddenAgent := attach(selected, true), attach(other, true), attach(hidden, false)
	inst := global.instanceFor(legacyUnlockShort)
	require.NotNil(t, inst.agentAdapter)
	require.Empty(t, global.injects)
	page, err := OpenAdminPageFile(legacyUnlockShort, legacyUnlockPage)
	require.NoError(t, err)
	require.NoError(t, page.Close())

	post := func(body string) *httptest.ResponseRecorder {
		recorder := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(recorder)
		c.Request = httptest.NewRequest(http.MethodPost, "/bridge", nil)
		api.SetPrincipal(c, rpc.NewUserPrincipal("unlock-fixture-admin"))
		ServeLegacyAdminPageHTTP(c, legacyUnlockShort, legacyUnlockPage, inst.generation, inst.legacyPageToken,
			http.MethodPost, legacyUnlockPath+"/probe", body)
		return recorder
	}
	denied := post(`{"clients":["fixture-unlock-other"]}`)
	require.Equal(t, http.StatusServiceUnavailable, denied.Code, denied.Body.String())
	fired := post("{}")
	require.Equal(t, http.StatusOK, fired.Code, fired.Body.String())
	require.Contains(t, fired.Body.String(), `"triggered":true`)
	var job *PluginJob
	select {
	case job = <-selectedAgent.Jobs:
	case <-time.After(2 * time.Second):
		t.Fatal("selected and locally approved Agent did not receive a lease")
	}
	require.Empty(t, otherAgent.Jobs)
	require.Empty(t, hiddenAgent.Jobs)
	require.True(t, PluginJobs.ConfirmDispatch(selectedAgent, job))
	require.Equal(t, uint32(4), job.Lease.GetMediaUnlockProbe().IpMode)
	require.Equal(t, []uint32{0, 11}, job.Lease.GetMediaUnlockProbe().Groups)
	require.NoError(t, PluginJobs.Report(&pluginjobv1.ReportPluginJobRequest{
		AgentId: selected, StreamChallenge: job.Lease.StreamChallenge, JobId: job.Lease.JobId, LeaseId: job.Lease.LeaseId,
		Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED,
		Result: &pluginjobv1.ReportPluginJobRequest_MediaUnlockProbe{MediaUnlockProbe: &pluginjobv1.MediaUnlockProbeResult{
			ObservedAt: timestamppb.Now(), Services: []*pluginjobv1.MediaUnlockServiceResult{{
				Service: "Netflix", IpFamily: 4, Status: pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_AVAILABLE, Region: "JP",
			}},
		}},
	}))
	public := gin.New()
	public.GET("/api/plugin/:short/*filepath", func(c *gin.Context) { require.True(t, ServeLegacyUnlockRead(c)) })
	var body string
	require.Eventually(t, func() bool {
		response := httptest.NewRecorder()
		public.ServeHTTP(response, httptest.NewRequest(http.MethodGet, legacyUnlockPath+"/snapshot", nil))
		body = response.Body.String()
		return response.Code == http.StatusOK && strings.Contains(body, "Netflix")
	}, 8*time.Second, 250*time.Millisecond, "plugin logs: %+v", GetLogs(legacyUnlockShort))
	require.Contains(t, body, `"region":"JP"`)
	require.NotContains(t, body, "rawOutput")
	require.NotContains(t, body, other)
	require.NotContains(t, body, hidden)
	pageResponse := httptest.NewRecorder()
	public.ServeHTTP(pageResponse, httptest.NewRequest(http.MethodGet, legacyUnlockPath+"/"+legacyUnlockPublicPage, nil))
	require.Equal(t, http.StatusOK, pageResponse.Code)
	require.Contains(t, pageResponse.Header().Get("Content-Security-Policy"), "default-src 'none'")
	require.Contains(t, pageResponse.Body.String(), "Netflix")
	require.NotContains(t, pageResponse.Body.String(), "/unlock-test/probe")
	require.NotContains(t, pageResponse.Body.String(), hidden)
}
