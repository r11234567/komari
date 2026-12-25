package connectapi

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/trafficledger"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/rpc"
	legacyv1 "github.com/komari-monitor/komari/protocol/v1"
	"github.com/komari-monitor/komari/utils"
	agent_runtime "github.com/komari-monitor/komari/web/agent"
	dashboardapp "github.com/komari-monitor/komari/web/dashboard"
	browserv1 "github.com/r11234567/komari-proto/gen/go/komari/browser/v1"
	browserv1connect "github.com/r11234567/komari-proto/gen/go/komari/browser/v1/browserv1connect"
	reportv1 "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type browserService struct {
	browserv1connect.UnimplementedBrowserServiceHandler
}

func (s *browserService) GetPublicInfo(ctx context.Context, _ *connect.Request[browserv1.GetPublicInfoRequest]) (*connect.Response[browserv1.GetPublicInfoResponse], error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	info, err := database.GetPublicInfo()
	if err != nil {
		return nil, connectError(connect.CodeInternal, err)
	}
	themeSettings, err := structValue(info, "theme_settings")
	if err != nil {
		return nil, connectError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&browserv1.GetPublicInfoResponse{
		SiteName:               stringValue(info, "sitename"),
		SiteDescription:        stringValue(info, "description"),
		Version:                utils.CurrentVersion,
		DefaultTheme:           stringValue(info, "theme"),
		CorsOriginCheckEnabled: boolValue(info, "cors_origin_check_enabled"),
		CustomBody:             stringValue(info, "custom_body"),
		CustomHead:             stringValue(info, "custom_head"),
		DisablePasswordLogin:   boolValue(info, "disable_password_login"),
		OauthProvider:          stringValue(info, "oauth_provider"),
		OauthEnabled:           boolValue(info, "oauth_enable"),
		MetricRetentionDays:    uint32(max(intValue(info, "record_preserve_time")/24, 0)),
		PrivateSite:            boolValue(info, "private_site") && !isTemporaryShare(ctx),
		ThemeSettings:          themeSettings,
		VisitorAuditEnabled:    boolValue(info, "visitor_audit_enabled"),
		BuildHash:              utils.VersionHash,
	}), nil
}

func isTemporaryShare(ctx context.Context) bool {
	meta := rpc.MetaFromContext(ctx)
	return meta != nil && meta.TempShareValid
}

func (s *browserService) ListAgents(ctx context.Context, req *connect.Request[browserv1.ListAgentsRequest]) (*connect.Response[browserv1.ListAgentsResponse], error) {
	list, err := clients.GetAllClientBasicInfo()
	if err != nil {
		return nil, connectError(connect.CodeInternal, err)
	}
	latest := agent_runtime.GetLatestReport()
	now := time.Now().UTC()
	cycleUsages, _ := trafficledger.CurrentCalibratedCycleUsages(ctx, dbcore.GetDBInstance(), now)
	online := stringSet(agent_runtime.GetAllOnlineUUIDs())
	meta := rpc.MetaFromContext(ctx)
	isAdmin := meta != nil && meta.Principal != nil && (meta.Principal.HasRole(rpc.RoleAdmin) || meta.Principal.APIToken != nil)
	showGuestIP, _ := config.GetAs[bool](config.SendIpAddrToGuestKey, false)
	filter := stringSet(req.Msg.AgentIds)
	search := strings.ToLower(strings.TrimSpace(req.Msg.Search))
	result := make([]*browserv1.AgentSummary, 0, len(list))
	for _, item := range list {
		if meta != nil && !meta.Principal.AllowsAgent(item.UUID) {
			continue
		}
		if item.Hidden && !isAdmin {
			continue
		}
		if len(filter) > 0 && !filter[item.UUID] {
			continue
		}
		if search != "" && !strings.Contains(strings.ToLower(item.Name+" "+item.UUID), search) {
			continue
		}
		summary := browserSummary(item, latest[item.UUID], online[item.UUID], isAdmin, showGuestIP)
		summary.TrafficAccounting = browserTrafficAccounting(item, latest[item.UUID], cycleUsages, now)
		result = append(result, summary)
	}
	return connect.NewResponse(&browserv1.ListAgentsResponse{Agents: result}), nil
}

func (s *browserService) GetAgent(ctx context.Context, req *connect.Request[browserv1.GetAgentRequest]) (*connect.Response[browserv1.GetAgentResponse], error) {
	if meta := rpc.MetaFromContext(ctx); meta != nil && !meta.Principal.AllowsAgent(req.Msg.AgentId) {
		return nil, connectError(connect.CodePermissionDenied, errors.New("node is outside API token scope"))
	}
	if strings.TrimSpace(req.Msg.AgentId) == "" {
		return nil, connectError(connect.CodeInvalidArgument, errors.New("agent ID is required"))
	}
	item, err := clients.GetClientByUUID(req.Msg.AgentId)
	if err != nil {
		return nil, connectError(connect.CodeNotFound, errors.New("agent not found"))
	}
	meta := rpc.MetaFromContext(ctx)
	isAdmin := meta != nil && meta.Principal != nil && (meta.Principal.HasRole(rpc.RoleAdmin) || meta.Principal.APIToken != nil)
	showGuestIP, _ := config.GetAs[bool](config.SendIpAddrToGuestKey, false)
	if item.Hidden && !isAdmin {
		return nil, connectError(connect.CodeNotFound, errors.New("agent not found"))
	}
	report := agent_runtime.GetLatestReport()[item.UUID]
	now := time.Now().UTC()
	cycleUsages, _ := trafficledger.CurrentCalibratedCycleUsages(ctx, dbcore.GetDBInstance(), now)
	accounting := browserTrafficAccounting(item, report, cycleUsages, now)
	report = reportWithTrafficUsage(report, cycleUsages, item.UUID)
	online := stringSet(agent_runtime.GetAllOnlineUUIDs())
	summary := browserSummary(item, report, online[item.UUID], isAdmin, showGuestIP)
	summary.TrafficAccounting = accounting
	return connect.NewResponse(&browserv1.GetAgentResponse{
		Agent:        summary,
		LatestReport: legacyReportToProto(item, report, isAdmin),
	}), nil
}

// GetSession reports the caller's own login state. It is guest-answerable and
// deliberately returns no credential material: a theme only needs to know
// whether to show a login prompt or link to the admin console.
func (s *browserService) GetSession(ctx context.Context, _ *connect.Request[browserv1.GetSessionRequest]) (*connect.Response[browserv1.GetSessionResponse], error) {
	meta := rpc.MetaFromContext(ctx)
	if meta == nil || meta.Principal == nil || meta.Principal.Type != rpc.PrincipalUser || meta.SessionToken == "" {
		return connect.NewResponse(&browserv1.GetSessionResponse{Username: "Guest"}), nil
	}
	user, err := accounts.GetUserBySession(meta.SessionToken)
	if err != nil || user.UUID != meta.Principal.UserUUID {
		return connect.NewResponse(&browserv1.GetSessionResponse{Username: "Guest"}), nil
	}
	return connect.NewResponse(&browserv1.GetSessionResponse{
		LoggedIn:         true,
		UserId:           user.UUID,
		Username:         user.Username,
		TwoFactorEnabled: user.TwoFactor != "",
		SsoProvider:      user.SSOType,
		Language:         user.Language,
		Color:            user.Color,
	}), nil
}

func (s *browserService) GetThemeContract(context.Context, *connect.Request[browserv1.GetThemeContractRequest]) (*connect.Response[browserv1.GetThemeContractResponse], error) {
	return connect.NewResponse(&browserv1.GetThemeContractResponse{
		SchemaVersion:          1,
		ManifestName:           "komari-theme.json",
		ConnectBasePath:        "/komari.browser.v1.BrowserService/",
		LegacyJsonRpcAvailable: true,
	}), nil
}

func (s *browserService) GetTrafficTrend(ctx context.Context, req *connect.Request[browserv1.GetTrafficTrendRequest]) (*connect.Response[browserv1.GetTrafficTrendResponse], error) {
	window, err := browserDuration(req.Msg.Window, dashboardapp.DefaultTrafficTrendWindow)
	if err != nil {
		return nil, connectError(connect.CodeInvalidArgument, fmt.Errorf("invalid traffic trend window: %w", err))
	}
	interval, err := browserDuration(req.Msg.Interval, dashboardapp.DefaultTrafficTrendInterval)
	if err != nil {
		return nil, connectError(connect.CodeInvalidArgument, fmt.Errorf("invalid traffic trend interval: %w", err))
	}
	items, err := clients.GetAllClientBasicInfo()
	if err != nil {
		return nil, connectError(connect.CodeInternal, err)
	}
	clientIDs := make([]string, 0, len(items))
	for _, item := range items {
		clientIDs = append(clientIDs, item.UUID)
	}
	now := time.Now().UTC()
	// Bound the wait for the store's heavy-read slot. Without a deadline a burst
	// of panels holds its connections open for as long as the client will wait,
	// and each abandoned request keeps scanning after the browser has retried.
	loadCtx, cancel := context.WithTimeout(ctx, trafficTrendLoadBudget)
	defer cancel()
	trend, err := dashboardapp.LoadTrafficTrendSnapshot(loadCtx, clientIDs, now, window, interval)
	if err != nil {
		// Only a bad window/interval is the caller's fault. Reporting a store
		// timeout as InvalidArgument tells the dashboard its request was malformed,
		// so it retries immediately and the retries pile onto the very contention
		// that caused the timeout.
		return nil, connectError(trafficTrendErrorCode(ctx, err), err)
	}
	response := &browserv1.GetTrafficTrendResponse{
		Buckets:           make([]*browserv1.TrafficTrendBucket, 0, len(trend.Buckets)),
		Interval:          durationpb.New(trend.Interval),
		GeneratedAt:       timestamppb.New(now),
		RequestedInterval: durationpb.New(interval),
		Coverage:          trend.Coverage,
		CatchingUp:        trend.CatchingUp,
		MissingClients:    uint32(trend.MissingClients),
		Warning:           trend.Warning,
		DataEnd:           timestamppb.New(trend.DataEnd),
	}
	if !trend.AccountingThrough.IsZero() {
		response.AccountingThrough = timestamppb.New(trend.AccountingThrough)
	}
	for _, bucket := range trend.Buckets {
		response.Buckets = append(response.Buckets, &browserv1.TrafficTrendBucket{
			StartTime:     timestamppb.New(bucket.Start),
			UploadBytes:   uint64(max(bucket.Up, 0)),
			DownloadBytes: uint64(max(bucket.Down, 0)),
		})
	}
	return connect.NewResponse(response), nil
}

// trafficTrendLoadBudget caps how long one panel waits for the shared traffic
// scan. Long enough for a cold scan on a slow disk, short enough that a client
// gets a definite answer instead of an open connection.
const trafficTrendLoadBudget = 8 * time.Second

// trafficTrendErrorCode maps a traffic trend failure onto the status the
// dashboard should act on. Contention and cancellation are transient, so they
// must not be reported as a malformed request: the client treats that as
// permanent-but-retryable and hammers the store while it is already saturated.
func trafficTrendErrorCode(ctx context.Context, err error) connect.Code {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(ctx.Err(), context.Canceled):
		return connect.CodeCanceled
	case errors.Is(err, context.DeadlineExceeded), errors.Is(ctx.Err(), context.DeadlineExceeded):
		return connect.CodeUnavailable
	case errors.Is(err, dashboardapp.ErrTrafficTrendBadRequest):
		return connect.CodeInvalidArgument
	default:
		return connect.CodeInternal
	}
}

func browserDuration(value *durationpb.Duration, fallback time.Duration) (time.Duration, error) {
	if value == nil {
		return fallback, nil
	}
	if err := value.CheckValid(); err != nil {
		return 0, err
	}
	result := value.AsDuration()
	if result <= 0 {
		return 0, errors.New("duration must be positive")
	}
	return result, nil
}

func (s *browserService) WatchAgentStatus(ctx context.Context, req *connect.Request[browserv1.WatchAgentStatusRequest], stream *connect.ServerStream[browserv1.WatchAgentStatusResponse]) error {
	meta := rpc.MetaFromContext(ctx)
	isAdmin := meta != nil && meta.Principal != nil && meta.Principal.HasRole(rpc.RoleAdmin)
	showGuestIP, _ := config.GetAs[bool](config.SendIpAddrToGuestKey, false)
	requested := stringSet(req.Msg.AgentIds)
	last := make(map[string]string)
	ticks, stopHeartbeat := heartbeatTicks(req.Header())
	defer stopHeartbeat()

	for {
		items, err := clients.GetAllClientBasicInfo()
		if err != nil {
			return connectError(connect.CodeInternal, err)
		}
		latest := agent_runtime.GetLatestReport()
		now := time.Now().UTC()
		cycleUsages, _ := trafficledger.CurrentCalibratedCycleUsages(ctx, dbcore.GetDBInstance(), now)
		online := stringSet(agent_runtime.GetAllOnlineUUIDs())
		seen := make(map[string]bool, len(items))
		for _, item := range items {
			if item.Hidden && !isAdmin || len(requested) > 0 && !requested[item.UUID] {
				continue
			}
			seen[item.UUID] = true
			report := reportWithTrafficUsage(latest[item.UUID], cycleUsages, item.UUID)
			summary := browserSummary(item, report, online[item.UUID], isAdmin, showGuestIP)
			summary.TrafficAccounting = browserTrafficAccounting(item, report, cycleUsages, now)
			version := browserStatusVersion(summary, report)
			if last[item.UUID] == version {
				continue
			}
			if err := stream.Send(&browserv1.WatchAgentStatusResponse{
				Agent:        summary,
				LatestReport: legacyReportToProto(item, report, isAdmin),
			}); err != nil {
				return err
			}
			last[item.UUID] = version
		}
		for id := range last {
			if seen[id] {
				continue
			}
			if err := stream.Send(&browserv1.WatchAgentStatusResponse{
				Agent: &browserv1.AgentSummary{
					AgentId: id,
					Status:  browserv1.AgentStatus_AGENT_STATUS_UNSPECIFIED,
				},
			}); err != nil {
				return err
			}
			delete(last, id)
		}

		if err := waitForWatchPoll(ctx, 2*time.Second, ticks, func() error {
			return stream.Send(&browserv1.WatchAgentStatusResponse{})
		}); err != nil {
			return err
		}
	}
}

func browserStatusVersion(summary *browserv1.AgentSummary, report *legacyv1.Report) string {
	updated := ""
	if report != nil {
		updated = fmt.Sprintf("%s:%d:%d", report.UpdatedAt.UTC().Format(time.RFC3339Nano), report.Network.TotalUp, report.Network.TotalDown)
	}
	capabilities := ""
	if value := summary.Capabilities; value != nil {
		capabilities = fmt.Sprintf("%d:%t:%s:%t:%s:%t:%s",
			value.PrivilegeMode,
			capabilityEnabled(value.Execution), capabilityLimitation(value.Execution),
			capabilityEnabled(value.Webssh), capabilityLimitation(value.Webssh),
			capabilityEnabled(value.ReturnRouteProbe), capabilityLimitation(value.ReturnRouteProbe),
		)
	}
	return strings.Join([]string{
		summary.AgentId,
		summary.Status.String(),
		updated,
		fmt.Sprintf("%.6f", summary.CpuPercent),
		fmt.Sprintf("%.6f", summary.MemoryPercent),
		capabilities,
		summary.TrafficAccounting.String(),
	}, "|")
}

func capabilityEnabled(value *reportv1.CapabilityState) bool {
	return value != nil && value.Available
}

func capabilityLimitation(value *reportv1.CapabilityState) string {
	if value == nil {
		return ""
	}
	return value.Limitation
}

func browserSummary(client models.Client, report *legacyv1.Report, online, includePrivate, showGuestIP bool) *browserv1.AgentSummary {
	result := &browserv1.AgentSummary{
		AgentId:      client.UUID,
		Name:         client.Name,
		Status:       browserStatus(online),
		Capabilities: agent_runtime.GetConnectCapabilities(client.UUID),
		BasicInfo:    browserBasicInfo(client, includePrivate, showGuestIP),
	}
	if report != nil {
		result.LastSeen = timestamppb.New(report.UpdatedAt)
		result.CpuPercent = report.CPU.Usage
		if report.Ram.Total > 0 {
			result.MemoryPercent = float64(report.Ram.Used) * 100 / float64(report.Ram.Total)
		}
	}
	return result
}

func browserBasicInfo(client models.Client, includePrivate, showGuestIP bool) *browserv1.AgentBasicInfo {
	trafficLimit := client.EffectiveTrafficLimit
	if trafficLimit == 0 && client.TrafficLimit > 0 {
		trafficLimit = client.TrafficLimit
	}
	trafficLimitType := client.EffectiveTrafficType
	if trafficLimitType == "" {
		trafficLimitType = trafficledger.TrafficCountingRule(client)
	}
	result := &browserv1.AgentBasicInfo{
		CpuName:           client.CpuName,
		Virtualization:    client.Virtualization,
		Architecture:      client.Arch,
		CpuCores:          uint32(max(client.CpuCores, 0)),
		Os:                client.OS,
		KernelVersion:     client.KernelVersion,
		GpuName:           client.GpuName,
		Region:            client.Region,
		MemoryTotalBytes:  uint64(max(client.MemTotal, 0)),
		SwapTotalBytes:    uint64(max(client.SwapTotal, 0)),
		DiskTotalBytes:    uint64(max(client.DiskTotal, 0)),
		Weight:            int32(client.Weight),
		Price:             client.Price,
		Tags:              client.Tags,
		BillingCycleDays:  uint32(max(client.BillingCycle, 0)),
		BillingOneTime:    client.BillingCycle < 0,
		AutoRenewal:       client.AutoRenewal,
		PublicRemark:      client.PublicRemark,
		Currency:          client.Currency,
		Group:             client.Group,
		TrafficLimitBytes: uint64(max(trafficLimit, 0)),
		TrafficLimitType:  trafficLimitType,
		CreatedAt:         timestamppb.New(client.CreatedAt),
		UpdatedAt:         timestamppb.New(client.UpdatedAt),
	}
	if client.ExpiredAt != nil {
		result.ExpiresAt = timestamppb.New(*client.ExpiredAt)
	}
	if includePrivate {
		result.AgentVersion = client.Version
		result.Ipv4, result.Ipv6 = client.IPv4, client.IPv6
	} else if showGuestIP {
		result.Ipv4, result.Ipv6 = maskGuestIP(client.IPv4, client.IPv6)
	}
	return result
}

func maskGuestIP(ipv4, ipv6 string) (string, string) {
	if ipv4 != "" {
		ipv4 = strings.Split(ipv4, ".")[0] + ".*.*.*"
	}
	if ipv6 != "" {
		ipv6 = strings.Split(ipv6, ":")[0] + ":*:*:*:*:*:*:*"
	}
	return ipv4, ipv6
}

func legacyReportToProto(client models.Client, report *legacyv1.Report, includePrivate bool) *reportv1.AgentReport {
	if report == nil {
		return nil
	}
	result := &reportv1.AgentReport{
		AgentId:    client.UUID,
		ObservedAt: timestamppb.New(report.UpdatedAt),
		System: &reportv1.SystemInfo{
			Hostname:         client.Name,
			Os:               client.OS,
			KernelVersion:    client.KernelVersion,
			Architecture:     client.Arch,
			CpuCount:         uint32(max(client.CpuCores, 0)),
			MemoryTotalBytes: uint64(max(report.Ram.Total, 0)),
			Uptime:           durationpb.New(time.Duration(report.Uptime) * time.Second),
		},
		Resources: &reportv1.ResourceUsage{
			CpuPercent:           report.CPU.Usage,
			MemoryUsedBytes:      uint64(max(report.Ram.Used, 0)),
			MemoryAvailableBytes: uint64(max(report.Ram.Total-report.Ram.Used, 0)),
			SwapUsedBytes:        uint64(max(report.Swap.Used, 0)),
			SwapTotalBytes:       uint64(max(report.Swap.Total, 0)),
			LoadAverage:          []float64{report.Load.Load1, report.Load.Load5, report.Load.Load15},
			ProcessCount:         uint64(max(report.Process, 0)),
			TcpConnectionCount:   uint64(max(report.Connections.TCP, 0)),
			UdpConnectionCount:   uint64(max(report.Connections.UDP, 0)),
		},
		Metadata:          &reportv1.AgentMetadata{},
		DiagnosticMessage: report.Message,
	}
	if includePrivate {
		result.Metadata.Version = client.Version
	}
	if report.Ram.Total > 0 {
		result.Resources.MemoryPercent = float64(report.Ram.Used) * 100 / float64(report.Ram.Total)
	}
	if report.GPU != nil && len(report.GPU.DetailedInfo) > 0 {
		result.Resources.Gpus = make([]*reportv1.GpuUsage, 0, len(report.GPU.DetailedInfo))
		for index, gpu := range report.GPU.DetailedInfo {
			item := &reportv1.GpuUsage{
				Id:   strconv.Itoa(index),
				Name: gpu.Name,
			}
			utilization := gpu.Utilization
			item.UtilizationPercent = &utilization
			if gpu.MemoryUsed >= 0 {
				memUsed := uint64(gpu.MemoryUsed)
				item.MemoryUsedBytes = &memUsed
			}
			if gpu.MemoryTotal >= 0 {
				memTotal := uint64(gpu.MemoryTotal)
				item.MemoryTotalBytes = &memTotal
			}
			if gpu.Temperature != nil {
				temp := *gpu.Temperature
				item.TemperatureCelsius = &temp
			}
			result.Resources.Gpus = append(result.Resources.Gpus, item)
		}
	} else if report.GPU != nil && (client.GpuName != "" || report.GPU.AverageUsage > 0) {
		name := client.GpuName
		if name == "" {
			name = "GPU"
		}
		utilization := report.GPU.AverageUsage
		result.Resources.Gpus = []*reportv1.GpuUsage{{
			Id:                 "0",
			Name:               name,
			UtilizationPercent: &utilization,
		}}
	}
	result.NetworkInterfaces = []*reportv1.NetworkInterface{{
		Name:                   "aggregate",
		BytesSent:              uint64(max(report.Network.TotalUp, 0)),
		BytesReceived:          uint64(max(report.Network.TotalDown, 0)),
		BytesSentPerSecond:     uint64(max(report.Network.Up, 0)),
		BytesReceivedPerSecond: uint64(max(report.Network.Down, 0)),
	}}
	result.Disks = []*reportv1.DiskInfo{{
		MountPoint: "aggregate", TotalBytes: uint64(max(report.Disk.Total, 0)), UsedBytes: uint64(max(report.Disk.Used, 0)),
	}}
	if report.Disk.Total > 0 {
		result.Disks[0].UsagePercent = float64(report.Disk.Used) * 100 / float64(report.Disk.Total)
	}
	return result
}

func browserStatus(online bool) browserv1.AgentStatus {
	if online {
		return browserv1.AgentStatus_AGENT_STATUS_ONLINE
	}
	return browserv1.AgentStatus_AGENT_STATUS_OFFLINE
}

func stringSet(values []string) map[string]bool {
	result := make(map[string]bool, len(values))
	for _, value := range values {
		result[value] = true
	}
	return result
}

func stringValue(values map[string]interface{}, key string) string {
	value, _ := values[key].(string)
	return value
}

func boolValue(values map[string]interface{}, key string) bool {
	value, _ := values[key].(bool)
	return value
}

func intValue(values map[string]interface{}, key string) int {
	switch value := values[key].(type) {
	case int:
		return value
	case int64:
		return int(value)
	case float64:
		return int(value)
	default:
		return 0
	}
}

func structValue(values map[string]interface{}, key string) (*structpb.Struct, error) {
	switch value := values[key].(type) {
	case map[string]interface{}:
		return structpb.NewStruct(value)
	case gin.H:
		return structpb.NewStruct(map[string]interface{}(value))
	default:
		return structpb.NewStruct(map[string]interface{}{})
	}
}
