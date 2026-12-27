package jsonrpc

import (
	"context"
	"fmt"
	"strconv"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/notification"
	"github.com/komari-monitor/komari/pkg/rpc"
)

func adminListPingLatencyNotifications(_ context.Context, _ *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	rules, err := notification.ListPingLatencyNotifications()
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, err.Error(), nil)
	}
	type entry struct {
		models.PingLatencyNotification
		TaskIDDecimal string `json:"task_id_decimal"`
	}
	result := make([]entry, 0, len(rules))
	for _, rule := range rules {
		result = append(result, entry{rule, strconv.FormatUint(uint64(rule.TaskID), 10)})
	}
	return result, nil
}

func bindPingLatencyNotifications(req *rpc.JsonRpcRequest) ([]notification.PingLatencyRule, error) {
	var params struct {
		Notifications []*struct {
			notification.PingLatencyRule
			TaskIDDecimal string `json:"task_id_decimal"`
		} `json:"notifications"`
	}
	if err := req.BindParams(&params); err != nil {
		return nil, err
	}
	rules := make([]notification.PingLatencyRule, 0, len(params.Notifications))
	for _, entry := range params.Notifications {
		if entry == nil {
			return nil, fmt.Errorf("notification is required")
		}
		taskID, err := resolvePingNotificationTaskID(entry.TaskID, entry.TaskIDDecimal)
		if err != nil {
			return nil, err
		}
		entry.TaskID = taskID
		rules = append(rules, entry.PingLatencyRule)
	}
	return rules, nil
}

func adminUpsertPingLatencyNotifications(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	rules, err := bindPingLatencyNotifications(req)
	if err == nil {
		err = notification.UpsertPingLatencyNotifications(rules)
	}
	if err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	return nil, nil
}

func adminDeletePingLatencyNotifications(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var params struct {
		IDs []uint `json:"id"`
	}
	if err := req.BindParams(&params); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	if len(params.IDs) == 0 {
		return nil, rpc.MakeError(rpc.InvalidParams, "id is required", nil)
	}
	for _, id := range params.IDs {
		if id == 0 {
			return nil, rpc.MakeError(rpc.InvalidParams, "notification id must be positive", nil)
		}
	}
	if err := notification.DeletePingLatencyNotifications(params.IDs); err != nil {
		return nil, mapTrafficReportNotificationError("Failed to delete ping latency notifications", err)
	}
	return nil, nil
}
