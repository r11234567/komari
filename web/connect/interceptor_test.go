package connectapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/pkg/rpc"
	adminv1 "github.com/r11234567/komari-proto/gen/go/komari/admin/v1"
	credentialv1connect "github.com/r11234567/komari-proto/gen/go/komari/credential/v1/credentialv1connect"
	metricsv1connect "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1/metricsv1connect"
	networkv1connect "github.com/r11234567/komari-proto/gen/go/komari/network/v1/networkv1connect"
	"github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1/pluginjobv1connect"
)

func TestPolicyDeclaresEveryGeneratedProcedure(t *testing.T) {
	interceptor := newPolicyInterceptor()
	expected := []string{
		sealedRecordProcedure,
		listSealedProcedure,
		downloadSealedProcedure,
		credentialv1connect.PasskeyLoginServiceGetPasskeyStatusProcedure,
		credentialv1connect.PasskeyLoginServiceBeginPasskeyLoginProcedure,
		credentialv1connect.PasskeyLoginServiceCompletePasskeyLoginProcedure,
		credentialv1connect.PasskeyManagementServiceListPasskeysProcedure,
		credentialv1connect.PasskeyManagementServiceBeginPasskeyRegistrationProcedure,
		credentialv1connect.PasskeyManagementServiceCompletePasskeyRegistrationProcedure,
		credentialv1connect.PasskeyManagementServiceDeletePasskeyProcedure,
		credentialv1connect.PasswordLoginServiceBeginPasswordLoginProcedure,
		credentialv1connect.PasswordLoginServiceBeginLoginVerificationProcedure,
		credentialv1connect.PasswordLoginServiceCompletePasswordLoginProcedure,
		credentialv1connect.PasswordLoginServiceCancelPasswordLoginProcedure,
		credentialv1connect.TrustedCredentialServiceListTrustedCredentialProvidersProcedure,
		credentialv1connect.TrustedCredentialServiceBeginVerificationProcedure,
		credentialv1connect.TrustedCredentialServiceCompleteVerificationProcedure,
		credentialv1connect.TrustedCredentialServiceCancelVerificationProcedure,
		credentialv1connect.TrustedCredentialServiceGetCredentialContactsProcedure,
		credentialv1connect.TrustedCredentialServiceBeginContactBindingProcedure,
		credentialv1connect.TrustedCredentialServiceSaveCredentialContactProcedure,
		credentialv1connect.TrustedCredentialServiceDeleteCredentialContactProcedure,
		"/komari.workspace.v1.WorkspaceService/UnlockWorkspace",
		"/komari.workspace.v1.WorkspaceService/GetWorkspace",
		"/komari.workspace.v1.WorkspaceService/TouchWorkspace",
		"/komari.workspace.v1.WorkspaceService/LockWorkspace",
		"/komari.config.v1.PrivilegedDeliveryService/GetNodeConfigState",
		"/komari.host.v1.HostService/NegotiateHostProtocol",
		"/komari.host.v1.HostService/PrepareHostOperation",
		"/komari.host.v1.HostService/ReportHostOperation",
		"/komari.host.v1.HostService/GetHostOperation",
		"/komari.admin.v1.DashboardService/GetDashboardSummary",
		"/komari.admin.v1.DashboardService/GetDashboardCharts",
		"/komari.admin.v1.DashboardService/GetDashboardTrafficToday",
		"/komari.admin.v1.DashboardService/ListDashboardAlertItems",
		"/komari.admin.v1.MaintenanceService/ListSessions",
		"/komari.admin.v1.MaintenanceService/DeleteSession",
		"/komari.admin.v1.MaintenanceService/DeleteAllSessions",
		"/komari.admin.v1.MaintenanceService/ListAuditLogs",
		"/komari.admin.v1.MaintenanceService/ListClipboardEntries",
		"/komari.admin.v1.MaintenanceService/GetClipboardEntry",
		"/komari.admin.v1.MaintenanceService/CreateClipboardEntry",
		"/komari.admin.v1.MaintenanceService/UpdateClipboardEntry",
		"/komari.admin.v1.MaintenanceService/DeleteClipboardEntries",
		"/komari.admin.v1.MaintenanceService/ClearRecords",
		"/komari.admin.v1.MaintenanceService/GetDatabaseStatus",
		"/komari.admin.v1.MaintenanceService/UpdateTrafficMonitoringRetention",
		"/komari.admin.v1.MaintenanceService/VacuumDatabase",
		"/komari.admin.v1.PingTaskService/ListPingTasks",
		"/komari.admin.v1.PingTaskService/CreatePingTask",
		"/komari.admin.v1.PingTaskService/UpdatePingTasks",
		"/komari.admin.v1.PingTaskService/DeletePingTasks",
		"/komari.admin.v1.PingTaskService/ReorderPingTasks",
		"/komari.admin.v1.TerminalSettingsService/GetTerminalSettings",
		"/komari.admin.v1.TerminalSettingsService/SetTerminalSettings",
		"/komari.admin.v1.ApiTokenService/ListApiTokens",
		"/komari.admin.v1.ApiTokenService/CreateApiToken",
		"/komari.admin.v1.ApiTokenService/RevokeApiToken",
		"/komari.admin.v1.ApiTokenService/DisableLegacyApiKey",
		"/komari.file.v1.FileService/ListDirectory",
		"/komari.file.v1.FileService/ListRoots",
		"/komari.file.v1.FileService/StatFile",
		"/komari.file.v1.FileService/CreateEntry",
		"/komari.file.v1.FileService/DeleteEntry",
		"/komari.file.v1.FileService/MoveEntry",
		"/komari.file.v1.FileService/CopyEntry",
		"/komari.file.v1.FileService/ChmodEntry",
		"/komari.file.v1.FileService/ChownEntry",
		"/komari.file.v1.FileService/SearchFiles",
		"/komari.file.v1.FileService/LeaseFileOperations",
		"/komari.file.v1.FileService/AttachFileOperations",
		"/komari.browser.v1.BrowserService/GetPublicInfo",
		"/komari.browser.v1.BrowserService/ListAgents",
		"/komari.browser.v1.BrowserService/GetAgent",
		"/komari.browser.v1.BrowserService/GetSession",
		"/komari.browser.v1.BrowserService/WatchAgentStatus",
		"/komari.browser.v1.BrowserService/GetThemeContract",
		"/komari.browser.v1.BrowserService/GetTrafficTrend",
		"/komari.config.v1.ConfigService/InitializeNodeConfig",
		"/komari.config.v1.ConfigService/GetDesiredConfig",
		"/komari.config.v1.ConfigService/WatchDesiredConfig",
		"/komari.config.v1.ConfigService/AcknowledgeConfig",
		"/komari.config.v1.ConfigService/UpdateDesiredConfig",
		"/komari.deployment.v1.DeploymentService/GetDeployment",
		"/komari.deployment.v1.DeploymentService/SaveDeploymentProfile",
		"/komari.deployment.v1.DeploymentService/GenerateInstallCommand",
		"/komari.report.v1.AgentReportService/SubmitReport",
		"/komari.metrics.v1.MetricsService/SubmitMetrics",
		"/komari.metrics.v1.MetricsService/SubmitTrafficSamples",
		"/komari.metrics.v1.MetricsService/SubmitTrafficEvidence",
		metricsv1connect.MetricsServiceListTrafficEvidenceProcedure,
		metricsv1connect.MetricsServiceGetTrafficEvidenceOverviewProcedure,
		metricsv1connect.MetricsServiceMarkTrafficEvidenceReadProcedure,
		metricsv1connect.MetricsServiceGetTrafficEvidenceIncidentProcedure,
		"/komari.metrics.v1.MetricsService/UploadMetrics",
		metricsv1connect.MetricsServiceStreamMetricsProcedure,
		"/komari.metrics.v1.MetricsService/QueryMetrics",
		metricsv1connect.MetricsServiceListMetricDefinitionsProcedure,
		metricsv1connect.MetricsServiceListPingTasksProcedure,
		metricsv1connect.MetricsServiceGetPingStatsProcedure,
		"/komari.metrics.v1.MetricsService/WatchMetrics",
		metricsv1connect.MetricsServiceUpdateMetricDefinitionProcedure,
		metricsv1connect.MetricsServiceGetDownsamplingPolicyProcedure,
		metricsv1connect.MetricsServiceSetDownsamplingPolicyProcedure,
		metricsv1connect.MetricsServiceGetMetricMigrationStatusProcedure,
		metricsv1connect.MetricsServiceStartMetricMigrationProcedure,
		metricsv1connect.MetricsServiceCancelMetricMigrationProcedure,
		"/komari.plugin.v1.PluginService/ListPlugins",
		"/komari.plugin.v1.PluginService/SetPluginEnabled",
		"/komari.plugin.v1.PluginService/GetPluginLogs",
		"/komari.plugin.v1.PluginService/DeletePlugin",
		"/komari.plugin.v1.PluginService/GetPluginConfiguration",
		"/komari.plugin.v1.PluginService/SetPluginConfiguration",
		"/komari.plugin.v1.PluginService/ListPluginPackages",
		"/komari.plugin.v1.PluginService/DecidePluginPackage",
		"/komari.plugin.v1.PluginService/SetLegacyPluginDataAccess",
		networkv1connect.NetworkProbeServiceLeasePingProbeProcedure,
		networkv1connect.NetworkProbeServiceSubmitPingProbeResultProcedure,
		networkv1connect.NetworkProbeServiceLeaseReturnRouteProbeProcedure,
		networkv1connect.NetworkProbeServiceSubmitReturnRouteProbeResultProcedure,
		"/komari.exec.v1.ExecutionService/CreateExecution",
		"/komari.exec.v1.ExecutionService/WatchExecution",
		"/komari.exec.v1.ExecutionService/CancelExecution",
		"/komari.exec.v1.ExecutionService/GetExecution",
		"/komari.exec.v1.ExecutionService/LeaseExecution",
		"/komari.exec.v1.ExecutionService/ReportExecutionEvent",
		"/komari.webssh.v1.WebSSHService/CreateSession",
		"/komari.webssh.v1.WebSSHService/SendSessionCommand",
		"/komari.webssh.v1.WebSSHService/WatchSession",
		"/komari.webssh.v1.WebSSHService/AcknowledgeSessionEvents",
		"/komari.webssh.v1.WebSSHService/CloseSession",
		"/komari.webssh.v1.WebSSHService/LeaseSessions",
		"/komari.webssh.v1.WebSSHService/AttachSession",
		"/komari.agent.v1.AgentEventService/PublishEvent",
		"/komari.agent.v1.AgentEventService/SubscribeEvents",
		"/komari.agent.v1.AgentEventService/AcknowledgeEvent",
		"/komari.rescue.v1.RescueService/GetRescueStatus",
		"/komari.rescue.v1.RescueService/CreateRescueSession",
		"/komari.rescue.v1.RescueService/WatchRescueSession",
		"/komari.rescue.v1.RescueService/CancelRescueSession",
		"/komari.rescue.v1.RescueService/LeaseRescueSessions",
		"/komari.rescue.v1.RescueService/ReportRescueEvent",
		"/komari.rescue.v1.RescueService/ReportRescueStatus",
		pluginjobv1connect.PluginJobServiceLeasePluginJobsProcedure,
		pluginjobv1connect.PluginJobServiceReportPluginJobProcedure,
		pluginjobv1connect.PluginJobServiceGetPluginJobTargetsProcedure,
		pluginjobv1connect.PluginJobServiceWatchPluginJobTargetsProcedure,
		pluginjobv1connect.PluginJobServiceSetPluginJobTargetsProcedure,
		"/komari.enrollment.v1.EnrollmentAdminService/ListPendingEnrollments",
		"/komari.enrollment.v1.EnrollmentAdminService/GetPendingEnrollment",
		"/komari.enrollment.v1.EnrollmentAdminService/ApproveEnrollment",
		"/komari.enrollment.v1.EnrollmentAdminService/DenyEnrollment",
		"/komari.config.v1.PrivilegedDeliveryService/ListPrivilegedRevisions",
		"/komari.config.v1.PrivilegedDeliveryService/GetPrivilegedDelivery",
		"/komari.config.v1.PrivilegedDeliveryService/WatchPrivilegedDelivery",
		"/komari.config.v1.PrivilegedDeliveryService/UpdatePrivilegedDelivery",
		"/komari.config.v1.PrivilegedDeliveryService/ConfirmPrivilegedDelivery",
		"/komari.config.v1.PrivilegedDeliveryService/ReportPrivilegedDelivery",
		"/komari.config.v1.PrivilegedDeliveryService/CompleteManualUpgrade",
		"/komari.enrollment.v1.EnrollmentService/BeginEnrollment",
		"/komari.enrollment.v1.EnrollmentService/PollEnrollment",
		"/komari.enrollment.v1.EnrollmentService/RefreshCredentials",
		"/komari.enrollment.v1.EnrollmentService/RevokeCredentials",
		"/komari.enrollment.v1.EnrollmentService/GetTrustBundle",
	}
	for _, procedure := range expected {
		if _, ok := interceptor.policies[procedure]; !ok {
			t.Errorf("procedure policy missing for %s", procedure)
		}
	}
	if len(interceptor.policies) != len(expected) {
		t.Fatalf("policy count = %d, expected %d", len(interceptor.policies), len(expected))
	}
}

func TestPolicyRejectsAnonymousAgentProcedure(t *testing.T) {
	ctx := rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{Principal: rpc.NewAnonymousPrincipal()})
	_, cancel, err := newPolicyInterceptor().authorize(ctx, "/komari.report.v1.AgentReportService/SubmitReport")
	cancel()
	var connectErr *connect.Error
	if !errors.As(err, &connectErr) || connectErr.Code() != connect.CodePermissionDenied {
		t.Fatalf("authorize error = %v, want permission denied", err)
	}
}

func TestPolicyPreservesShorterClientDeadline(t *testing.T) {
	clientDeadline := time.Now().Add(2 * time.Second)
	ctx, clientCancel := context.WithDeadline(context.Background(), clientDeadline)
	defer clientCancel()
	ctx = rpc.NewContextWithMeta(ctx, &rpc.ContextMeta{Principal: rpc.NewAnonymousPrincipal()})
	bounded, cancel, err := newPolicyInterceptor().authorize(ctx, "/komari.browser.v1.BrowserService/GetPublicInfo")
	defer cancel()
	if err != nil {
		t.Fatalf("authorize error = %v", err)
	}
	deadline, ok := bounded.Deadline()
	if !ok || !deadline.Equal(clientDeadline) {
		t.Fatalf("deadline = %v, want %v", deadline, clientDeadline)
	}
}

func TestRequireAgentRejectsSpoofedAgentID(t *testing.T) {
	meta := &rpc.ContextMeta{Principal: rpc.NewAgentPrincipal("node-a")}
	if _, err := requireAgent(meta, "node-b"); err == nil {
		t.Fatal("spoofed agent ID was accepted")
	}
	if got, err := requireAgent(meta, "node-a"); err != nil || got != "node-a" {
		t.Fatalf("authenticated agent rejected: id=%q err=%v", got, err)
	}
}

func TestMaintenanceProceduresRejectAnonymousRequests(t *testing.T) {
	router := gin.New()
	Register(router)
	service := adminv1.File_komari_admin_v1_maintenance_proto.Services().ByName("MaintenanceService")
	for i := 0; i < service.Methods().Len(); i++ {
		method := service.Methods().Get(i)
		t.Run(string(method.Name()), func(t *testing.T) {
			procedure := "/" + string(service.FullName()) + "/" + string(method.Name())
			request := httptest.NewRequest(http.MethodPost, procedure, strings.NewReader("{}"))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Connect-Protocol-Version", "1")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusForbidden {
				t.Fatalf("anonymous access to %s: %d %s", procedure, response.Code, response.Body.String())
			}
		})
	}
}
