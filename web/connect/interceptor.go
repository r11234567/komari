package connectapi

import (
	"context"
	"errors"
	"time"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari/pkg/rpc"
)

type procedurePolicy struct {
	role        string
	maxDuration time.Duration
}

type policyInterceptor struct {
	policies map[string]procedurePolicy
}

func newPolicyInterceptor() *policyInterceptor {
	const (
		dashboard        = "/komari.admin.v1.DashboardService/"
		maintenance      = "/komari.admin.v1.MaintenanceService/"
		apiToken         = "/komari.admin.v1.ApiTokenService/"
		pingTask         = "/komari.admin.v1.PingTaskService/"
		terminalSettings = "/komari.admin.v1.TerminalSettingsService/"
		fileService      = "/komari.file.v1.FileService/"
		browser          = "/komari.browser.v1.BrowserService/"
		config           = "/komari.config.v1.ConfigService/"
		privileged       = "/komari.config.v1.PrivilegedDeliveryService/"
		host             = "/komari.host.v1.HostService/"
		enroll           = "/komari.enrollment.v1.EnrollmentService/"
		enrollAdmin      = "/komari.enrollment.v1.EnrollmentAdminService/"
		deploy           = "/komari.deployment.v1.DeploymentService/"
		report           = "/komari.report.v1.AgentReportService/"
		metrics          = "/komari.metrics.v1.MetricsService/"
		plugin           = "/komari.plugin.v1.PluginService/"
		pluginJob        = "/komari.pluginjob.v1.PluginJobService/"
		network          = "/komari.network.v1.NetworkProbeService/"
		exec             = "/komari.exec.v1.ExecutionService/"
		webssh           = "/komari.webssh.v1.WebSSHService/"
		events           = "/komari.agent.v1.AgentEventService/"
		rescue           = "/komari.rescue.v1.RescueService/"
	)
	policies := map[string]procedurePolicy{}
	policies[sealedRecordProcedure] = procedurePolicy{role: rpc.RoleClient, maxDuration: 5 * time.Second}
	policies[listSealedProcedure] = procedurePolicy{role: rpc.RoleAdmin, maxDuration: 5 * time.Second}
	policies[downloadSealedProcedure] = procedurePolicy{role: rpc.RoleAdmin, maxDuration: 8 * time.Second}
	add := func(prefix, role string, timeout time.Duration, methods ...string) {
		for _, method := range methods {
			policies[prefix+method] = procedurePolicy{role: role, maxDuration: timeout}
		}
	}
	add("/komari.workspace.v1.WorkspaceService/", rpc.RoleAdmin, 30*time.Second, "UnlockWorkspace", "GetWorkspace", "TouchWorkspace", "LockWorkspace")
	add(apiToken, rpc.RoleAdmin, 30*time.Second, "ListApiTokens", "CreateApiToken", "RevokeApiToken", "DisableLegacyApiKey")
	add("/komari.credential.v1.TrustedCredentialService/", rpc.RoleAdmin, 30*time.Second, "ListTrustedCredentialProviders", "BeginVerification", "CompleteVerification", "CancelVerification", "GetCredentialContacts", "BeginContactBinding", "SaveCredentialContact", "DeleteCredentialContact")
	add("/komari.credential.v1.PasskeyLoginService/", rpc.RoleGuest, 30*time.Second, "GetPasskeyStatus", "BeginPasskeyLogin", "CompletePasskeyLogin")
	add("/komari.credential.v1.PasskeyManagementService/", rpc.RoleAdmin, 30*time.Second, "ListPasskeys", "BeginPasskeyRegistration", "CompletePasskeyRegistration", "DeletePasskey")
	add("/komari.credential.v1.PasswordLoginService/", rpc.RoleGuest, 30*time.Second, "BeginPasswordLogin", "BeginLoginVerification", "CompletePasswordLogin", "CancelPasswordLogin")
	add(dashboard, rpc.RoleAdmin, 30*time.Second, "GetDashboardSummary", "GetDashboardCharts", "ListDashboardAlertItems")
	add(dashboard, rpc.RoleAdmin, 5*time.Second, "GetDashboardTrafficToday")
	add(maintenance, rpc.RoleAdmin, 30*time.Second, "ListSessions", "DeleteSession", "DeleteAllSessions", "ListAuditLogs",
		"ListClipboardEntries", "GetClipboardEntry", "CreateClipboardEntry", "UpdateClipboardEntry", "DeleteClipboardEntries",
		"ClearRecords", "GetDatabaseStatus", "UpdateTrafficMonitoringRetention")
	// Reclaiming storage rewrites whole tables and routinely outlives a normal
	// admin request on large SQLite deployments.
	add(maintenance, rpc.RoleAdmin, 30*time.Minute, "VacuumDatabase")
	add(pingTask, rpc.RoleAdmin, 30*time.Second, "ListPingTasks", "CreatePingTask", "UpdatePingTasks", "DeletePingTasks", "ReorderPingTasks")
	add(terminalSettings, rpc.RoleAdmin, 30*time.Second, "GetTerminalSettings", "SetTerminalSettings")
	add(fileService, rpc.RoleAdmin, 30*time.Second,
		"ListDirectory", "ListRoots", "StatFile", "CreateEntry", "DeleteEntry",
		"MoveEntry", "CopyEntry", "ChmodEntry", "ChownEntry", "SearchFiles")
	add(fileService, rpc.RoleClient, 30*time.Minute, "LeaseFileOperations", "AttachFileOperations")
	add(browser, rpc.RoleGuest, 30*time.Second, "GetPublicInfo", "ListAgents", "GetAgent", "GetSession", "GetThemeContract")
	add(browser, rpc.RoleAdmin, 30*time.Second, "GetTrafficTrend")
	add(browser, rpc.RoleGuest, 30*time.Minute, "WatchAgentStatus")
	add(config, rpc.RoleClient, 30*time.Second, "InitializeNodeConfig", "GetDesiredConfig", "AcknowledgeConfig")
	add(config, rpc.RoleClient, 30*time.Minute, "WatchDesiredConfig")
	add(config, rpc.RoleAdmin, 30*time.Second, "UpdateDesiredConfig")
	add(privileged, rpc.RoleClient, 30*time.Second, "GetPrivilegedDelivery", "ReportPrivilegedDelivery", "CompleteManualUpgrade")
	add(privileged, rpc.RoleClient, 30*time.Minute, "WatchPrivilegedDelivery")
	add(privileged, rpc.RoleAdmin, 30*time.Second, "UpdatePrivilegedDelivery", "ConfirmPrivilegedDelivery")
	// Beginning and polling an enrollment are necessarily unauthenticated: an
	// Agent that has never enrolled holds no credential. Neither grants
	// anything by itself, since approval happens in the panel behind a session,
	// and polling requires a device code the server issued to one caller.
	add(enroll, rpc.RoleGuest, 30*time.Second, "BeginEnrollment", "PollEnrollment", "RefreshCredentials", "GetTrustBundle")
	add(enroll, rpc.RoleAdmin, 30*time.Second, "RevokeCredentials")
	add(deploy, rpc.RoleAdmin, 30*time.Second, "GetDeployment", "SaveDeploymentProfile", "GenerateInstallCommand")
	add(report, rpc.RoleClient, 15*time.Second, "SubmitReport")
	add(metrics, rpc.RoleClient, 30*time.Second, "SubmitMetrics", "SubmitTrafficSamples")
	add(metrics, rpc.RoleClient, 5*time.Second, "SubmitTrafficEvidence")
	add(metrics, rpc.RoleAdmin, 5*time.Second, "ListTrafficEvidence", "GetTrafficEvidenceIncident", "GetTrafficEvidenceOverview", "MarkTrafficEvidenceRead")
	add(metrics, rpc.RoleClient, 5*time.Minute, "UploadMetrics")
	add(metrics, rpc.RoleClient, 30*time.Minute, "StreamMetrics")
	add(metrics, rpc.RoleGuest, 30*time.Second, "QueryMetrics", "ListMetricDefinitions", "ListPingTasks", "GetPingStats")
	add(metrics, rpc.RoleAdmin, 30*time.Minute, "WatchMetrics")
	add(metrics, rpc.RoleAdmin, 30*time.Second, "UpdateMetricDefinition", "GetDownsamplingPolicy", "SetDownsamplingPolicy", "GetMetricMigrationStatus", "StartMetricMigration", "CancelMetricMigration")
	add(plugin, rpc.RoleAdmin, 30*time.Second, "ListPlugins", "SetPluginEnabled", "GetPluginLogs", "DeletePlugin", "GetPluginConfiguration", "SetPluginConfiguration", "ListPluginPackages", "DecidePluginPackage", "SetLegacyPluginDataAccess")
	add(pluginJob, rpc.RoleClient, 30*time.Minute, "LeasePluginJobs")
	add(pluginJob, rpc.RoleClient, 5*time.Second, "ReportPluginJob")
	add(pluginJob, rpc.RoleAdmin, 15*time.Second, "GetPluginJobTargets", "SetPluginJobTargets")
	add(pluginJob, rpc.RoleAdmin, 30*time.Minute, "WatchPluginJobTargets")
	add(network, rpc.RoleClient, 30*time.Second, "LeasePingProbe", "SubmitPingProbeResult", "LeaseReturnRouteProbe", "SubmitReturnRouteProbeResult")
	add(exec, rpc.RoleAdmin, 30*time.Second, "CreateExecution", "CancelExecution", "GetExecution")
	add(exec, rpc.RoleAdmin, 30*time.Minute, "WatchExecution")
	add(exec, rpc.RoleClient, 30*time.Minute, "LeaseExecution")
	add(exec, rpc.RoleClient, 30*time.Second, "ReportExecutionEvent")
	add(webssh, rpc.RoleAdmin, 30*time.Minute, "WatchSession")
	add(webssh, rpc.RoleAdmin, 15*time.Second, "CreateSession", "SendSessionCommand", "AcknowledgeSessionEvents", "CloseSession")
	add(webssh, rpc.RoleClient, 30*time.Minute, "LeaseSessions")
	add(webssh, rpc.RoleClient, 2*time.Hour, "AttachSession")
	add(events, rpc.RoleClient, 30*time.Second, "PublishEvent", "AcknowledgeEvent")
	add(events, rpc.RoleClient, 30*time.Minute, "SubscribeEvents")
	add(rescue, rpc.RoleAdmin, 30*time.Second, "GetRescueStatus", "CreateRescueSession", "CancelRescueSession")
	add(rescue, rpc.RoleAdmin, 30*time.Minute, "WatchRescueSession")
	add(rescue, rpc.RoleClient, 30*time.Minute, "LeaseRescueSessions")
	add(rescue, rpc.RoleClient, 30*time.Second, "ReportRescueEvent", "ReportRescueStatus")
	add(enrollAdmin, rpc.RoleAdmin, 30*time.Second, "ListPendingEnrollments", "GetPendingEnrollment", "ApproveEnrollment", "DenyEnrollment")
	add(privileged, rpc.RoleAdmin, 30*time.Second, "ListPrivilegedRevisions", "GetNodeConfigState")
	add(host, rpc.RoleClient, 30*time.Second, "NegotiateHostProtocol", "PrepareHostOperation", "ReportHostOperation", "GetHostOperation")
	return &policyInterceptor{policies: policies}
}

func (i *policyInterceptor) authorize(ctx context.Context, procedure string) (context.Context, context.CancelFunc, error) {
	policy, ok := i.policies[procedure]
	if !ok {
		return ctx, func() {}, connect.NewError(connect.CodePermissionDenied, errors.New("procedure policy is not declared"))
	}
	meta := rpc.MetaFromContext(ctx)
	if meta == nil || meta.Principal == nil {
		return ctx, func() {}, connect.NewError(connect.CodeUnauthenticated, errors.New("authentication context is missing"))
	}
	if meta.Principal.APIToken != nil {
		if policy.role == rpc.RoleClient || !meta.Principal.AllowsAPIProcedure(procedure) {
			return ctx, func() {}, connect.NewError(connect.CodePermissionDenied, errors.New("API token lacks permission for this procedure"))
		}
	} else {
		if !meta.Principal.AllowsAPIProcedure(procedure) {
			return ctx, func() {}, connect.NewError(connect.CodePermissionDenied, errors.New("API token lacks permission for this procedure"))
		}
		if policy.role != rpc.RoleGuest && !meta.Principal.HasRole(policy.role) {
			return ctx, func() {}, connect.NewError(connect.CodePermissionDenied, errors.New("permission denied"))
		}
	}
	if policy.maxDuration <= 0 {
		return ctx, func() {}, nil
	}
	deadline := time.Now().Add(policy.maxDuration)
	if existing, ok := ctx.Deadline(); ok && existing.Before(deadline) {
		return ctx, func() {}, nil
	}
	bounded, cancel := context.WithDeadline(ctx, deadline)
	return bounded, cancel, nil
}

func (i *policyInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		bounded, cancel, err := i.authorize(ctx, req.Spec().Procedure)
		if err != nil {
			return nil, err
		}
		defer cancel()
		return next(bounded, req)
	}
}

func (i *policyInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (i *policyInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		// Small terminal output and file leases must not wait for a proxy buffer
		// to fill before reaching the other end of an interactive stream.
		conn.ResponseHeader().Set("X-Accel-Buffering", "no")
		conn.ResponseHeader().Set("Cache-Control", "no-store, no-transform")
		bounded, cancel, err := i.authorize(ctx, conn.Spec().Procedure)
		if err != nil {
			return err
		}
		defer cancel()
		return next(bounded, conn)
	}
}
