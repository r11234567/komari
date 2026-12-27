package jsonrpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/komari-monitor/komari/database"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/notification"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/utils/messageSender"
	"github.com/komari-monitor/komari/utils/notifier"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// admin.notification.go
// 通知相关 RPC2 方法（admin 命名空间）：负载告警、离线通知、流量报告、丢包告警。

func init() {
	// notification channels & send
	reg("listNotificationChannels", adminListNotificationChannels, "List notification channels")
	reg("getNotificationChannelConfiguration", adminGetNotificationChannelConfiguration, "Get notification channel configuration")
	reg("setNotificationChannelConfiguration", adminSetNotificationChannelConfiguration, "Set notification channel configuration")
	reg("sendNotification", adminSendNotification, "Send a notification")
	// load notifications
	reg("addLoadNotification", adminAddLoadNotification, "Create a load notification")
	reg("deleteLoadNotification", adminDeleteLoadNotification, "Delete load notifications by ids")
	reg("editLoadNotification", adminEditLoadNotification, "Edit load notifications")
	reg("getAllLoadNotifications", adminGetAllLoadNotifications, "List all load notifications")
	// offline notifications
	reg("listOfflineNotifications", adminListOfflineNotifications, "List offline notifications")
	reg("editOfflineNotification", adminEditOfflineNotification, "Edit offline notifications")
	reg("enableOfflineNotification", adminEnableOfflineNotification, "Enable offline notifications for clients")
	reg("disableOfflineNotification", adminDisableOfflineNotification, "Disable offline notifications for clients")
	// traffic report notifications
	reg("listTrafficReportNotifications", adminListTrafficReport, "List traffic report notifications")
	reg("editTrafficReportNotifications", adminEditTrafficReport, "Edit traffic report notifications")
	reg("enableTrafficReportNotifications", adminEnableTrafficReport, "Enable traffic report notifications")
	reg("disableTrafficReportNotifications", adminDisableTrafficReport, "Disable traffic report notifications")
	reg("sendDailyTrafficReport", adminSendDailyTrafficReport, "Send the daily traffic report immediately")
	// ping loss notifications
	reg("listPingLossNotifications", adminListPingLossNotifications, "List ping loss notifications")
	reg("addPingLossNotification", adminAddPingLossNotification, "Create a ping loss notification")
	reg("editPingLossNotifications", adminEditPingLossNotifications, "Edit ping loss notifications")
	reg("upsertPingLossNotifications", adminUpsertPingLossNotifications, "Create or edit ping loss notifications in a batch")
	reg("deletePingLossNotifications", adminDeletePingLossNotifications, "Delete ping loss notifications")
	reg("listPingLatencyNotifications", adminListPingLatencyNotifications, "List latency anomaly rules")
	reg("upsertPingLatencyNotifications", adminUpsertPingLatencyNotifications, "Create or edit latency anomaly rules in a batch")
	reg("deletePingLatencyNotifications", adminDeletePingLatencyNotifications, "Delete latency anomaly rules")
}

// reg 是 admin 命名空间方法的注册便捷封装。
func reg(name string, h rpc.Handler, summary string) {
	RegisterWithGroupAndMeta(name, rpc.RoleAdmin, h, &rpc.MethodMeta{Name: "admin:" + name, Summary: summary})
}

func adminListNotificationChannels(_ context.Context, _ *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	return messageSender.ListNotificationChannels(), nil
}

func adminGetNotificationChannelConfiguration(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var params struct {
		ID string `json:"id"`
	}
	req.BindParams(&params)
	if params.ID == "" {
		return nil, rpc.MakeError(rpc.InvalidParams, "Channel ID is required", nil)
	}
	configuration, values, exists, err := messageSender.GetNotificationChannelConfiguration(params.ID)
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "Failed to load notification channel configuration: "+err.Error(), nil)
	}
	if !exists {
		return nil, rpc.MakeError(rpc.NotFound, "Notification channel not found: "+params.ID, nil)
	}
	return map[string]any{
		"configuration": configuration,
		"values":        values,
	}, nil
}

func adminSetNotificationChannelConfiguration(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var params struct {
		ID   string         `json:"id"`
		Data map[string]any `json:"data"`
	}
	if err := req.BindParams(&params); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, "Invalid request data: "+err.Error(), nil)
	}
	if params.ID == "" {
		return nil, rpc.MakeError(rpc.InvalidParams, "Channel ID is required", nil)
	}
	if !messageSender.NotificationChannelRegistered(params.ID) {
		return nil, rpc.MakeError(rpc.NotFound, "Notification channel not found: "+params.ID, nil)
	}
	if params.Data == nil {
		params.Data = map[string]any{}
	}
	addition, err := json.Marshal(params.Data)
	if err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, "Invalid notification channel configuration: "+err.Error(), nil)
	}
	if err := database.SaveMessageSenderConfig(&models.MessageSenderProvider{
		Name:     params.ID,
		Addition: string(addition),
	}); err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "Failed to save notification channel configuration: "+err.Error(), nil)
	}
	return nil, nil
}

func adminSendNotification(ctx context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	event, err := bindNotificationEvent(req)
	if err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	if err := messageSender.SendNotificationContext(ctx, event); err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "Failed to send notification: "+err.Error(), nil)
	}
	return nil, nil
}

// Official plugins pass {event: EventMessage}; this fork also accepted a flat
// EventMessage. Keep both contracts without guessing from notification text.
func bindNotificationEvent(req *rpc.JsonRpcRequest) (models.EventMessage, error) {
	return messageSender.BindLegacyNotification(req)
}

func adminAddLoadNotification(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var params struct {
		Clients   []string `json:"clients"`
		Name      string   `json:"name"`
		Metric    string   `json:"metric"`
		Threshold *float32 `json:"threshold"`
		Ratio     float32  `json:"ratio"`
		Interval  int      `json:"interval"`
	}
	if err := req.BindParams(&params); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, "Invalid request data", nil)
	}
	metric := strings.TrimSpace(params.Metric)
	if len(params.Clients) == 0 || metric == "" || params.Threshold == nil || params.Ratio == 0 || params.Interval == 0 {
		return nil, rpc.MakeError(rpc.InvalidParams, "clients, metric, threshold, ratio and interval are required", nil)
	}
	threshold := *params.Threshold
	if math.IsNaN(float64(threshold)) || math.IsInf(float64(threshold), 0) || threshold < 0 {
		return nil, rpc.MakeError(rpc.InvalidParams, "Threshold must be a finite non-negative number", nil)
	}
	if params.Interval > 4*60 || params.Interval <= 0 {
		return nil, rpc.MakeError(rpc.InvalidParams, "Interval must be between 1 and 240 minutes", nil)
	}
	if math.IsNaN(float64(params.Ratio)) || math.IsInf(float64(params.Ratio), 0) || params.Ratio <= 0 || params.Ratio > 1 {
		return nil, rpc.MakeError(rpc.InvalidParams, "Ratio must be between 0 and 1", nil)
	}
	taskID, err := notification.AddLoadNotification(params.Clients, params.Name, metric, threshold, params.Ratio, params.Interval)
	if err != nil {
		return nil, mapTrafficReportNotificationError("Failed to add load notification", err)
	}
	return map[string]any{"task_id": taskID}, nil
}

func adminDeleteLoadNotification(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var params struct {
		ID []uint `json:"id"`
	}
	if err := req.BindParams(&params); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, "Invalid request body: "+err.Error(), nil)
	}
	if len(params.ID) == 0 {
		return nil, rpc.MakeError(rpc.InvalidParams, "id is required", nil)
	}
	for _, id := range params.ID {
		if id == 0 {
			return nil, rpc.MakeError(rpc.InvalidParams, "notification id must be positive", nil)
		}
	}
	if err := notification.DeleteLoadNotification(params.ID); err != nil {
		return nil, mapTrafficReportNotificationError("Failed to delete load notifications", err)
	}
	return nil, nil
}

func adminEditLoadNotification(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var params struct {
		Notifications []*models.LoadNotification `json:"notifications"`
	}
	if err := req.BindParams(&params); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, "Invalid request data", nil)
	}
	if len(params.Notifications) == 0 {
		return nil, rpc.MakeError(rpc.InvalidParams, "At least one notification is required", nil)
	}
	for _, n := range params.Notifications {
		if n == nil || n.Id == 0 {
			return nil, rpc.MakeError(rpc.InvalidParams, "Notification id is required", nil)
		}
		if len(n.Clients) == 0 || strings.TrimSpace(n.Metric) == "" {
			return nil, rpc.MakeError(rpc.InvalidParams, "clients and metric are required", nil)
		}
		for _, c := range n.Clients {
			if strings.TrimSpace(c) == "" {
				return nil, rpc.MakeError(rpc.InvalidParams, "Client UUID cannot be empty", nil)
			}
		}
		if n.Interval < 1 || n.Interval > 4*60 {
			return nil, rpc.MakeError(rpc.InvalidParams, "Interval must be between 1 and 240 minutes", nil)
		}
		if math.IsNaN(float64(n.Ratio)) || math.IsInf(float64(n.Ratio), 0) || n.Ratio <= 0 || n.Ratio > 1 {
			return nil, rpc.MakeError(rpc.InvalidParams, "Ratio must be between 0 and 1", nil)
		}
		if math.IsNaN(float64(n.Threshold)) || math.IsInf(float64(n.Threshold), 0) || n.Threshold < 0 {
			return nil, rpc.MakeError(rpc.InvalidParams, "Threshold must be a finite non-negative number", nil)
		}
		n.Metric = strings.TrimSpace(n.Metric)
	}
	if err := notification.EditLoadNotification(params.Notifications); err != nil {
		return nil, mapTrafficReportNotificationError("Failed to edit load notifications", err)
	}
	return nil, nil
}

func adminGetAllLoadNotifications(_ context.Context, _ *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	list, err := notification.GetAllLoadNotifications()
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, err.Error(), nil)
	}
	return list, nil
}

func adminListOfflineNotifications(_ context.Context, _ *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var notifications []models.OfflineNotification
	if err := dbcore.GetDBInstance().Model(&models.OfflineNotification{}).Find(&notifications).Error; err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "Failed to list offline notifications: "+err.Error(), nil)
	}
	return notifications, nil
}

const maxOfflineGracePeriodSeconds = 604800

func adminEditOfflineNotification(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var notifications []models.OfflineNotification
	if err := req.BindParams(&notifications); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, "Invalid request body: "+err.Error(), nil)
	}
	if len(notifications) == 0 {
		return nil, rpc.MakeError(rpc.InvalidParams, "At least one notification is required", nil)
	}
	uuids := make([]string, len(notifications))
	for i := range notifications {
		notifications[i].Client = strings.TrimSpace(notifications[i].Client)
		if notifications[i].Client == "" {
			return nil, rpc.MakeError(rpc.InvalidParams, "Client UUID cannot be empty", nil)
		}
		if notifications[i].GracePeriod <= 0 || notifications[i].GracePeriod > maxOfflineGracePeriodSeconds {
			return nil, rpc.MakeError(rpc.InvalidParams, fmt.Sprintf("GracePeriod must be between 1 and %d seconds", maxOfflineGracePeriodSeconds), nil)
		}
		uuids[i] = notifications[i].Client
	}
	db := dbcore.GetDBInstance()
	if err := notification.EnsureClientsExist(db, uuids); err != nil {
		if errors.Is(err, notification.ErrInvalidNotificationParams) {
			return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
		}
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, rpc.MakeError(rpc.NotFound, err.Error(), nil)
		}
		return nil, rpc.MakeError(rpc.InternalError, "Failed to edit offline notifications: "+err.Error(), nil)
	}
	err := db.Model(&models.OfflineNotification{}).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "client"}},
			DoUpdates: clause.AssignmentColumns([]string{"enable", "grace_period"}),
		}).
		Select("*").Create(notifications).Error
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "Failed to edit offline notifications: "+err.Error(), nil)
	}
	return nil, nil
}

// setOfflineNotificationEnable 是 enable/disable 的共享实现。
func setOfflineNotificationEnable(req *rpc.JsonRpcRequest, enable bool) *rpc.JsonRpcError {
	var uuids []string
	if err := req.BindParams(&uuids); err != nil {
		return rpc.MakeError(rpc.InvalidParams, "Invalid request body: "+err.Error(), nil)
	}
	if len(uuids) == 0 {
		return rpc.MakeError(rpc.InvalidParams, "At least one client UUID is required", nil)
	}
	unique := make([]string, 0, len(uuids))
	seen := make(map[string]struct{}, len(uuids))
	for _, raw := range uuids {
		uuid := strings.TrimSpace(raw)
		if uuid == "" {
			return rpc.MakeError(rpc.InvalidParams, "Client UUID cannot be empty", nil)
		}
		if _, ok := seen[uuid]; ok {
			continue
		}
		seen[uuid] = struct{}{}
		unique = append(unique, uuid)
	}
	db := dbcore.GetDBInstance()
	if err := notification.EnsureClientsExist(db, unique); err != nil {
		if errors.Is(err, notification.ErrInvalidNotificationParams) {
			return rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
		}
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return rpc.MakeError(rpc.NotFound, err.Error(), nil)
		}
		return rpc.MakeError(rpc.InternalError, "Failed to update offline notifications: "+err.Error(), nil)
	}
	notifications := make([]models.OfflineNotification, 0, len(unique))
	for _, uuid := range unique {
		notifications = append(notifications, models.OfflineNotification{Client: uuid, Enable: enable})
	}
	err := db.Model(&models.OfflineNotification{}).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "client"}},
			DoUpdates: clause.AssignmentColumns([]string{"enable"}),
		}).
		Select("client", "enable").Create(notifications).Error
	if err != nil {
		return rpc.MakeError(rpc.InternalError, "Failed to update offline notifications: "+err.Error(), nil)
	}
	return nil
}

func adminEnableOfflineNotification(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	if e := setOfflineNotificationEnable(req, true); e != nil {
		return nil, e
	}
	return nil, nil
}

func adminDisableOfflineNotification(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	if e := setOfflineNotificationEnable(req, false); e != nil {
		return nil, e
	}
	return nil, nil
}

func adminListTrafficReport(_ context.Context, _ *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	list, err := notification.ListTrafficReportNotifications()
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "Failed to list traffic report notifications: "+err.Error(), nil)
	}
	return list, nil
}

func mapTrafficReportNotificationError(action string, err error) *rpc.JsonRpcError {
	if errors.Is(err, notification.ErrInvalidNotificationParams) {
		return rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return rpc.MakeError(rpc.NotFound, err.Error(), nil)
	}
	return rpc.MakeError(rpc.InternalError, action+": "+err.Error(), nil)
}

func adminEditTrafficReport(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var notifications []models.TrafficReportNotification
	if err := req.BindParams(&notifications); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, "Invalid request body: "+err.Error(), nil)
	}
	if len(notifications) == 0 {
		return nil, rpc.MakeError(rpc.InvalidParams, "At least one notification is required", nil)
	}
	if err := notification.ValidateTrafficReportNotifications(notifications); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	if err := notification.EditTrafficReportNotifications(notifications); err != nil {
		return nil, mapTrafficReportNotificationError("Failed to edit traffic report notifications", err)
	}
	return nil, nil
}

func adminEnableTrafficReport(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var uuids []string
	if err := req.BindParams(&uuids); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, "Invalid request body: "+err.Error(), nil)
	}
	if err := notification.EnableTrafficReportNotifications(uuids); err != nil {
		return nil, mapTrafficReportNotificationError("Failed to enable traffic report notifications", err)
	}
	return nil, nil
}

func adminDisableTrafficReport(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var uuids []string
	if err := req.BindParams(&uuids); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, "Invalid request body: "+err.Error(), nil)
	}
	if err := notification.DisableTrafficReportNotifications(uuids); err != nil {
		return nil, mapTrafficReportNotificationError("Failed to disable traffic report notifications", err)
	}
	return nil, nil
}

func adminSendDailyTrafficReport(_ context.Context, _ *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	result, err := notifier.SendDailyTrafficReportNow()
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "Failed to send daily traffic report: "+err.Error(), nil)
	}
	return result, nil
}

func adminListPingLossNotifications(_ context.Context, _ *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	list, err := notification.ListPingLossNotifications()
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "Failed to list ping loss notifications: "+err.Error(), nil)
	}
	result := make([]pingLossNotificationParams, 0, len(list))
	for _, rule := range list {
		result = append(result, pingLossNotificationParams{
			PingLossNotification: rule,
			TaskIDDecimal:        strconv.FormatUint(uint64(rule.TaskId), 10),
		})
	}
	return result, nil
}

type pingLossNotificationParams struct {
	models.PingLossNotification
	TaskIDDecimal string `json:"task_id_decimal,omitempty"`
}

func (p *pingLossNotificationParams) notification() (*models.PingLossNotification, error) {
	if p == nil {
		return nil, errors.New("notification is required")
	}
	taskID, err := resolvePingNotificationTaskID(p.TaskId, p.TaskIDDecimal)
	if err != nil {
		return nil, err
	}
	p.TaskId = taskID
	return &p.PingLossNotification, nil
}

func resolvePingNotificationTaskID(taskID uint, decimal string) (uint, error) {
	if decimal == "" {
		return taskID, nil
	}
	id, err := strconv.ParseUint(decimal, 10, strconv.IntSize)
	if err != nil || id == 0 || (taskID != 0 && uint64(taskID) != id) {
		return 0, errors.New("invalid or conflicting decimal ping task ID")
	}
	return uint(id), nil
}

func bindPingLossNotifications(req *rpc.JsonRpcRequest) ([]*models.PingLossNotification, error) {
	var params struct {
		Notifications []*pingLossNotificationParams `json:"notifications"`
	}
	if err := req.BindParams(&params); err != nil {
		return nil, err
	}
	rules := make([]*models.PingLossNotification, 0, len(params.Notifications))
	for _, entry := range params.Notifications {
		rule, err := entry.notification()
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

func adminAddPingLossNotification(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var params pingLossNotificationParams
	if err := req.BindParams(&params); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, "Invalid request body: "+err.Error(), nil)
	}
	rule, err := params.notification()
	if err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	id, err := notification.AddPingLossNotification(*rule)
	if err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	return map[string]any{"id": id}, nil
}

func adminEditPingLossNotifications(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	rules, err := bindPingLossNotifications(req)
	if err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, "Invalid request body: "+err.Error(), nil)
	}
	if err := notification.EditPingLossNotifications(rules); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	return nil, nil
}

func adminUpsertPingLossNotifications(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	rules, err := bindPingLossNotifications(req)
	if err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, "Invalid request body: "+err.Error(), nil)
	}
	if err := notification.UpsertPingLossNotifications(rules); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	return nil, nil
}

func adminDeletePingLossNotifications(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var params struct {
		ID []uint `json:"id"`
	}
	if err := req.BindParams(&params); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, "Invalid request body: "+err.Error(), nil)
	}
	if len(params.ID) == 0 {
		return nil, rpc.MakeError(rpc.InvalidParams, "id is required", nil)
	}
	for _, id := range params.ID {
		if id == 0 {
			return nil, rpc.MakeError(rpc.InvalidParams, "notification id must be positive", nil)
		}
	}
	if err := notification.DeletePingLossNotifications(params.ID); err != nil {
		return nil, mapTrafficReportNotificationError("Failed to delete ping loss notifications", err)
	}
	return nil, nil
}
