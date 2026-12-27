package jsonrpc

import (
	"context"
	"errors"
	"strings"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/tasks"
	"github.com/komari-monitor/komari/pkg/rpc"
	"gorm.io/gorm"
)

// admin.ping.go
// 延迟监测任务（ping task）的 RPC2 方法（admin 命名空间）。

func init() {
	RegisterWithGroupAndMeta("addPingTask", rpc.RoleAdmin, adminAddPingTask, &rpc.MethodMeta{
		Name:    "admin:addPingTask",
		Summary: "Create a ping task",
		Returns: "{ task_id: uint }",
	})
	RegisterWithGroupAndMeta("deletePingTask", rpc.RoleAdmin, adminDeletePingTask, &rpc.MethodMeta{
		Name:    "admin:deletePingTask",
		Summary: "Delete ping tasks by ids",
		Returns: "null",
	})
	RegisterWithGroupAndMeta("editPingTask", rpc.RoleAdmin, adminEditPingTask, &rpc.MethodMeta{
		Name:    "admin:editPingTask",
		Summary: "Edit ping tasks",
		Returns: "null",
	})
	RegisterWithGroupAndMeta("getAllPingTasks", rpc.RoleAdmin, adminGetAllPingTasks, &rpc.MethodMeta{
		Name:    "admin:getAllPingTasks",
		Summary: "List all ping tasks",
		Returns: "PingTask[]",
	})
	RegisterWithGroupAndMeta("orderPingTask", rpc.RoleAdmin, adminOrderPingTask, &rpc.MethodMeta{
		Name:    "admin:orderPingTask",
		Summary: "Reorder ping tasks (map of id->weight)",
		Returns: "null",
	})
}

func adminAddPingTask(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var params struct {
		Clients   []string `json:"clients"`
		DefaultOn bool     `json:"default_on"`
		Name      string   `json:"name"`
		Target    string   `json:"target"`
		TaskType  string   `json:"type"`
		Interval  int      `json:"interval"`
	}
	req.BindParams(&params)
	name := strings.TrimSpace(params.Name)
	target := strings.TrimSpace(params.Target)
	if name == "" || target == "" || params.Interval <= 0 {
		return nil, rpc.MakeError(rpc.InvalidParams, "name, target, type and a positive interval are required", nil)
	}
	taskType, err := tasks.NormalizePingTaskType(params.TaskType)
	if err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	if !params.DefaultOn && len(params.Clients) == 0 {
		return nil, rpc.MakeError(rpc.InvalidParams, "clients is required when default_on is false", nil)
	}
	for _, client := range params.Clients {
		if strings.TrimSpace(client) == "" {
			return nil, rpc.MakeError(rpc.InvalidParams, "client UUID cannot be empty", nil)
		}
	}
	taskID, err := tasks.AddPingTask(params.Clients, params.DefaultOn, name, target, taskType, params.Interval)
	if err != nil {
		if errors.Is(err, tasks.ErrInvalidPingTaskParams) {
			return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
		}
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, rpc.MakeError(rpc.NotFound, err.Error(), nil)
		}
		return nil, rpc.MakeError(rpc.InternalError, err.Error(), nil)
	}
	return map[string]any{"task_id": taskID}, nil
}

func adminDeletePingTask(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var params struct {
		ID []uint `json:"id"`
	}
	req.BindParams(&params)
	if len(params.ID) == 0 {
		return nil, rpc.MakeError(rpc.InvalidParams, "id is required", nil)
	}
	for _, id := range params.ID {
		if id == 0 {
			return nil, rpc.MakeError(rpc.InvalidParams, "ping task id must be positive", nil)
		}
	}
	if err := tasks.DeletePingTask(params.ID); err != nil {
		if errors.Is(err, tasks.ErrInvalidPingTaskParams) {
			return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
		}
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, rpc.MakeError(rpc.NotFound, err.Error(), nil)
		}
		return nil, rpc.MakeError(rpc.InternalError, err.Error(), nil)
	}
	return nil, nil
}

func adminEditPingTask(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var params struct {
		Tasks []*models.PingTask `json:"tasks"`
	}
	req.BindParams(&params)
	if len(params.Tasks) == 0 {
		return nil, rpc.MakeError(rpc.InvalidParams, "Invalid request data", nil)
	}
	for _, task := range params.Tasks {
		if task == nil || task.Id == 0 {
			return nil, rpc.MakeError(rpc.InvalidParams, "Invalid request data", nil)
		}
		name := strings.TrimSpace(task.Name)
		target := strings.TrimSpace(task.Target)
		if name == "" || target == "" || task.Interval <= 0 {
			return nil, rpc.MakeError(rpc.InvalidParams, "name, target, type and a positive interval are required", nil)
		}
		taskType, err := tasks.NormalizePingTaskType(task.Type)
		if err != nil {
			return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
		}
		if !task.DefaultOn && len(task.Clients) == 0 {
			return nil, rpc.MakeError(rpc.InvalidParams, "clients is required when default_on is false", nil)
		}
		for _, client := range task.Clients {
			if strings.TrimSpace(client) == "" {
				return nil, rpc.MakeError(rpc.InvalidParams, "client UUID cannot be empty", nil)
			}
		}
		task.Name = name
		task.Target = target
		task.Type = taskType
	}
	if err := tasks.EditPingTask(params.Tasks); err != nil {
		if errors.Is(err, tasks.ErrInvalidPingTaskParams) {
			return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
		}
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, rpc.MakeError(rpc.NotFound, err.Error(), nil)
		}
		return nil, rpc.MakeError(rpc.InternalError, err.Error(), nil)
	}
	return nil, nil
}

func adminGetAllPingTasks(_ context.Context, _ *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	list, err := tasks.GetAllPingTasks()
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, err.Error(), nil)
	}
	return list, nil
}

func adminOrderPingTask(_ context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	// 参数为 { idStr: weight } 映射。
	order := map[uint]int{}
	var raw map[string]int
	if err := req.BindParams(&raw); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, "Invalid or missing request body: "+err.Error(), nil)
	}
	if len(raw) == 0 {
		return nil, rpc.MakeError(rpc.InvalidParams, "weights cannot be empty", nil)
	}
	for idStr, weight := range raw {
		id, err := parseUintKey(idStr)
		if err != nil || id == 0 {
			return nil, rpc.MakeError(rpc.InvalidParams, "Invalid task id: "+idStr, nil)
		}
		order[id] = weight
	}
	if err := tasks.UpdatePingTaskOrder(order); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, rpc.MakeError(rpc.NotFound, err.Error(), nil)
		}
		return nil, rpc.MakeError(rpc.InternalError, err.Error(), nil)
	}
	return nil, nil
}
