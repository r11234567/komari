package tasks

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/utils"
	"gorm.io/gorm"
)

var ErrInvalidPingTaskParams = errors.New("invalid ping task parameters")

// NormalizePingTaskType trims, lowercases, and validates a ping task probe protocol.
func NormalizePingTaskType(raw string) (string, error) {
	normalized := strings.ToLower(strings.TrimSpace(raw))
	switch normalized {
	case "icmp", "tcp", "http":
		return normalized, nil
	default:
		return "", fmt.Errorf("%w: unsupported ping task type %q", ErrInvalidPingTaskParams, raw)
	}
}

func normalizePositiveUintIDs(ids []uint, label string) ([]uint, error) {
	if len(ids) == 0 {
		return nil, fmt.Errorf("%w: %s is required", ErrInvalidPingTaskParams, label)
	}
	unique := make([]uint, 0, len(ids))
	seen := make(map[uint]struct{}, len(ids))
	for _, id := range ids {
		if id == 0 {
			return nil, fmt.Errorf("%w: %s must be positive", ErrInvalidPingTaskParams, label)
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	return unique, nil
}

func normalizeAndValidatePingClients(db *gorm.DB, clients []string, defaultOn bool) (models.StringArray, error) {
	unique := make([]string, 0, len(clients))
	seen := make(map[string]struct{}, len(clients))
	for _, raw := range clients {
		uuid := strings.TrimSpace(raw)
		if uuid == "" {
			return nil, fmt.Errorf("%w: client UUID cannot be empty", ErrInvalidPingTaskParams)
		}
		if _, ok := seen[uuid]; ok {
			continue
		}
		seen[uuid] = struct{}{}
		unique = append(unique, uuid)
	}
	if !defaultOn && len(unique) == 0 {
		return nil, fmt.Errorf("%w: clients is required when default_on is false", ErrInvalidPingTaskParams)
	}
	if len(unique) > 0 {
		var found []string
		if err := db.Model(&models.Client{}).Where("uuid IN ?", unique).Pluck("uuid", &found).Error; err != nil {
			return nil, err
		}
		if len(found) != len(unique) {
			return nil, fmt.Errorf("client not found: %w", gorm.ErrRecordNotFound)
		}
	}
	return models.StringArray(unique), nil
}

// AddPingTask 创建延迟监测任务。defaultOn 表示新加入的服务器是否自动开启此监测。
func AddPingTask(clients []string, defaultOn bool, name string, target, task_type string, interval int) (uint, error) {
	name = strings.TrimSpace(name)
	target = strings.TrimSpace(target)
	if name == "" || target == "" || interval <= 0 {
		return 0, fmt.Errorf("%w: name, target, type and a positive interval are required", ErrInvalidPingTaskParams)
	}
	taskType, err := NormalizePingTaskType(task_type)
	if err != nil {
		return 0, err
	}
	db := dbcore.GetDBInstance()
	var task models.PingTask
	err = db.Transaction(func(tx *gorm.DB) error {
		normalizedClients, err := normalizeAndValidatePingClients(tx, clients, defaultOn)
		if err != nil {
			return err
		}
		task = models.PingTask{
			Clients:   normalizedClients,
			DefaultOn: defaultOn,
			Name:      name,
			Type:      taskType,
			Target:    target,
			Interval:  interval,
		}
		if err := tx.Create(&task).Error; err != nil {
			return err
		}

		// Append by id to avoid races between concurrent create requests.
		result := tx.Model(&models.PingTask{}).Where("id = ?", task.Id).Update("weight", int(task.Id))
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			return gorm.ErrRecordNotFound
		}

		return nil
	})
	if err != nil {
		return 0, err
	}
	ReloadPingSchedule()
	return task.Id, nil
}

func DeletePingTask(id []uint) error {
	unique, err := normalizePositiveUintIDs(id, "ping task id")
	if err != nil {
		return err
	}
	db := dbcore.GetDBInstance()
	var existingCount int64
	if err := db.Model(&models.PingTask{}).Where("id IN ?", unique).Count(&existingCount).Error; err != nil {
		return err
	}
	if existingCount != int64(len(unique)) {
		return gorm.ErrRecordNotFound
	}
	metricstore.BlockPingTaskWrites(unique)
	deleted := false
	defer func() {
		if !deleted {
			metricstore.UnblockPingTaskWrites(unique)
		}
	}()
	// The metric store is independent from the main database, so clean it first
	// to avoid leaving history that can no longer be addressed through the task.
	if err := DeletePingRecords(unique); err != nil {
		return err
	}

	if err := deletePingTaskRows(db, unique); err != nil {
		return err
	}
	deleted = true
	return ReloadPingSchedule()
}

func deletePingTaskRows(db *gorm.DB, ids []uint) error {
	unique, err := normalizePositiveUintIDs(ids, "ping task id")
	if err != nil {
		return err
	}
	return db.Transaction(func(tx *gorm.DB) error {
		var existingCount int64
		if err := tx.Model(&models.PingTask{}).Where("id IN ?", unique).Count(&existingCount).Error; err != nil {
			return err
		}
		if existingCount != int64(len(unique)) {
			return gorm.ErrRecordNotFound
		}
		if tx.Migrator().HasTable("ping_records") {
			if err := tx.Exec("DELETE FROM ping_records WHERE task_id IN ?", unique).Error; err != nil {
				return fmt.Errorf("delete legacy ping records: %w", err)
			}
		}
		if err := tx.Where("task_id IN ?", unique).Delete(&models.PingLossNotification{}).Error; err != nil {
			return err
		}
		if tx.Migrator().HasTable(&models.PingLatencyNotification{}) {
			if err := tx.Where("task_id IN ?", unique).Delete(&models.PingLatencyNotification{}).Error; err != nil {
				return err
			}
		}

		result := tx.Where("id IN ?", unique).Delete(&models.PingTask{})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != int64(len(unique)) {
			return gorm.ErrRecordNotFound
		}
		return nil
	})
}

// EditPingTask 批量更新延迟监测任务配置。
func EditPingTask(tasks []*models.PingTask) error {
	if err := editPingTasks(dbcore.GetDBInstance(), tasks, time.Now().UTC()); err != nil {
		return err
	}
	return ReloadPingSchedule()
}

func editPingTasks(db *gorm.DB, tasks []*models.PingTask, now time.Time) error {
	if len(tasks) == 0 {
		return fmt.Errorf("%w: at least one ping task is required", ErrInvalidPingTaskParams)
	}
	return db.Transaction(func(tx *gorm.DB) error {
		for _, task := range tasks {
			if task == nil || task.Id == 0 {
				return fmt.Errorf("%w: ping task id is required", ErrInvalidPingTaskParams)
			}
			name := strings.TrimSpace(task.Name)
			target := strings.TrimSpace(task.Target)
			if name == "" || target == "" || task.Interval <= 0 {
				return fmt.Errorf("%w: name, target, type and a positive interval are required", ErrInvalidPingTaskParams)
			}
			taskType, err := NormalizePingTaskType(task.Type)
			if err != nil {
				return err
			}
			normalizedClients, err := normalizeAndValidatePingClients(tx, task.Clients, task.DefaultOn)
			if err != nil {
				return err
			}
			var previous models.PingTask
			if err := tx.Take(&previous, task.Id).Error; err != nil {
				return err
			}
			probeChanged := previous.Type != taskType || previous.Target != target
			task.Name = name
			task.Target = target
			task.Type = taskType
			task.Clients = normalizedClients
			// 使用 map 显式更新，避免 GORM struct Updates 跳过 false/0/空切片等零值。
			updates := map[string]interface{}{
				"name":        name,
				"clients":     normalizedClients,
				"all_clients": task.DefaultOn,
				"type":        taskType,
				"target":      target,
				"interval":    task.Interval,
			}
			if err := tx.Model(&previous).Updates(updates).Error; err != nil {
				return err
			}
			rules := tx.Model(&models.PingLatencyNotification{}).Where("task_id = ?", task.Id)
			removed := rules.Session(&gorm.Session{})
			if len(normalizedClients) > 0 {
				removed = removed.Where("client NOT IN ?", []string(normalizedClients))
			}
			if err := removed.Delete(&models.PingLatencyNotification{}).Error; err != nil {
				return err
			}
			removedLoss := tx.Model(&models.PingLossNotification{}).Where("task_id = ?", task.Id)
			if len(normalizedClients) > 0 {
				removedLoss = removedLoss.Where("client NOT IN ?", []string(normalizedClients))
			}
			if err := removedLoss.Delete(&models.PingLossNotification{}).Error; err != nil {
				return err
			}
			if probeChanged {
				reset := models.NewPingLatencyState().UpdateValues()
				reset["revision"] = gorm.Expr("revision + 1")
				reset["probe_since"] = now
				reset["learn_since"] = now
				if err := rules.Updates(reset).Error; err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// normalizePingClients 保持 clients 字段序列化为 JSON 数组，避免空值变成 null。
func normalizePingClients(clients models.StringArray) models.StringArray {
	if clients == nil {
		return models.StringArray{}
	}
	return clients
}

func GetAllPingTasks() ([]models.PingTask, error) {
	return GetAllPingTasksContext(context.Background())
}

func GetAllPingTasksContext(ctx context.Context) ([]models.PingTask, error) {
	db := dbcore.GetDBInstance()
	var tasks []models.PingTask
	if err := db.WithContext(ctx).Order("weight ASC").Order("id ASC").Find(&tasks).Error; err != nil {
		return nil, err
	}
	return tasks, nil
}

// GetPingTasksByClient 获取指定服务器需要执行的延迟监测任务。
func GetPingTasksByClient(uuid string) []models.PingTask {
	tasks, err := getPingTasksByClient(dbcore.GetDBInstance(), uuid)
	if err != nil {
		return nil
	}
	return tasks
}

func getPingTasksByClient(db *gorm.DB, uuid string) ([]models.PingTask, error) {
	var tasks []models.PingTask
	if err := db.Where("clients LIKE ?", `%"`+uuid+`"%`).Order("weight ASC").Order("id ASC").Find(&tasks).Error; err != nil {
		return nil, err
	}
	return tasks, nil
}

func UpdatePingTaskOrder(order map[uint]int) error {
	if len(order) == 0 {
		return nil
	}
	if err := updatePingTaskOrder(dbcore.GetDBInstance(), order); err != nil {
		return err
	}
	return ReloadPingSchedule()
}

func updatePingTaskOrder(db *gorm.DB, order map[uint]int) error {
	if len(order) == 0 {
		return nil
	}
	ids := make([]uint, 0, len(order))
	for id := range order {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	return db.Transaction(func(tx *gorm.DB) error {
		var count int64
		if err := tx.Model(&models.PingTask{}).Where("id IN ?", ids).Count(&count).Error; err != nil {
			return err
		}
		if count != int64(len(ids)) {
			return gorm.ErrRecordNotFound
		}
		for _, id := range ids {
			weight := order[id]
			result := tx.Model(&models.PingTask{}).Where("id = ?", id).Update("weight", weight)
			if result.Error != nil {
				return result.Error
			}
		}
		return nil
	})
}

// ping 记录已完全迁移到 metric store（指标 ping.latency_ms），运行期读写全部走
// metric store，旧 ping_records 表不再参与。

func SavePingRecord(record models.PingRecord) error {
	return SavePingRecordContext(context.Background(), record)
}

// SavePingRecordContext preserves request cancellation for typed transports.
func SavePingRecordContext(ctx context.Context, record models.PingRecord) error {
	return SaveAssignedPingRecord(ctx, record, "")
}

func SaveAssignedPingRecord(ctx context.Context, record models.PingRecord, assignmentID string) error {
	if err := validatePingAssignment(record); err != nil {
		return err
	}
	return metricstore.WriteAssignedPingRecord(ctx, record, assignmentID, validatePingAssignment)
}

func validatePingAssignment(record models.PingRecord) error {
	if !utils.IsPingTaskAssigned(record.TaskId, record.Client) {
		return fmt.Errorf("ping task %d is not assigned to client %s", record.TaskId, record.Client)
	}
	return nil
}

func DeletePingRecords(id []uint) error {
	return metricstore.DeletePingRecordsByTask(context.Background(), id)
}

func DeleteAllPingRecords() error {
	return metricstore.DeleteAllPingRecords(context.Background())
}

func ReloadPingSchedule() error {
	db := dbcore.GetDBInstance()
	var pingTasks []models.PingTask
	if err := db.Find(&pingTasks).Error; err != nil {
		return err
	}
	metricstore.SetActivePingTaskCount(len(pingTasks))
	return utils.ReloadPingSchedule(pingTasks)
}

// AddDefaultOnClientUUID 在新客户端注册后，把该 UUID 追加到所有 default_on=true 的任务的 clients 中（去重）。
func AddDefaultOnClientUUID(uuid string) error {
	if uuid == "" {
		return nil
	}
	db := dbcore.GetDBInstance()
	var tasks []models.PingTask
	if err := db.Where("all_clients = ?", true).Find(&tasks).Error; err != nil {
		return err
	}
	if len(tasks) == 0 {
		return nil
	}
	changed := false
	for _, task := range tasks {
		exists := false
		for _, c := range task.Clients {
			if c == uuid {
				exists = true
				break
			}
		}
		if exists {
			continue
		}
		next := append(models.StringArray{}, task.Clients...)
		next = append(next, uuid)
		if err := db.Model(&models.PingTask{}).Where("id = ?", task.Id).Update("clients", next).Error; err != nil {
			return err
		}
		changed = true
	}
	if changed {
		return ReloadPingSchedule()
	}
	return nil
}

func GetPingRecords(uuid string, taskId int, start, end time.Time) ([]models.PingRecord, error) {
	return GetPingRecordsContext(context.Background(), uuid, taskId, start, end)
}

func GetPingRecordsContext(ctx context.Context, uuid string, taskId int, start, end time.Time) ([]models.PingRecord, error) {
	return metricstore.GetPingRecords(ctx, uuid, taskId, start, end)
}

func GetPingRecordsMaxPointsContext(ctx context.Context, uuid string, taskId int, start, end time.Time, maxPoints int) ([]models.PingRecord, error) {
	if taskId < 0 {
		var count int64
		if err := dbcore.GetDBInstance().WithContext(ctx).Model(&models.PingTask{}).Count(&count).Error; err == nil {
			metricstore.SetActivePingTaskCount(int(count))
		}
	}
	return metricstore.GetPingRecordsMaxPoints(ctx, uuid, taskId, start, end, maxPoints)
}
