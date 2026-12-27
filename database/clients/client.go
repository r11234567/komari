package clients

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	logger "github.com/komari-monitor/komari/utils/log"
	"math"
	"strings"
	"time"

	"github.com/komari-monitor/komari/database/agentcredentials"
	"github.com/komari-monitor/komari/database/billing"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/tasks"
	"github.com/komari-monitor/komari/database/trafficevidence"
	"github.com/komari-monitor/komari/database/trafficledger"
	"github.com/komari-monitor/komari/pkg/expiry"
	"github.com/komari-monitor/komari/pkg/trafficreset"
	"github.com/komari-monitor/komari/utils"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

func ClientExists(clientUUID string) (bool, error) {
	if clientUUID == "" {
		return false, nil
	}
	var count int64
	if err := dbcore.GetDBInstance().Model(&models.Client{}).Where("uuid = ?", clientUUID).Count(&count).Error; err != nil {
		return false, err
	}
	return count > 0, nil
}

func DeleteClient(clientUuid string) error {
	db := dbcore.GetDBInstance()
	var count int64
	if err := db.Model(&models.Client{}).Where("uuid = ?", clientUuid).Count(&count).Error; err != nil {
		return fmt.Errorf("find client: %w", err)
	}
	if count == 0 {
		return gorm.ErrRecordNotFound
	}
	metricstore.BlockEntityWrites(clientUuid)
	deleted := false
	defer func() {
		if !deleted {
			metricstore.UnblockEntityWrites(clientUuid)
		}
	}()

	if err := metricstore.DeleteEntity(context.Background(), clientUuid); err != nil {
		return err
	}
	pingTasksChanged, err := deleteClient(db, clientUuid)
	if err != nil {
		return err
	}
	deleted = true
	if store := trafficevidence.Current(); store != nil {
		if err := store.DeleteAgent(context.Background(), clientUuid); err != nil {
			return fmt.Errorf("purge traffic evidence: %w", err)
		}
	}
	trafficledger.InvalidateCalibratedCycleCache()
	if pingTasksChanged {
		if err := tasks.ReloadPingSchedule(); err != nil {
			return err
		}
	}
	return tasks.ReloadReturnRouteSchedule()
}

func deleteClient(db *gorm.DB, clientUuid string) (bool, error) {
	pingTasksChanged := false
	err := db.Transaction(func(tx *gorm.DB) error {
		var clientCount int64
		if err := tx.Model(&models.Client{}).Where("uuid = ?", clientUuid).Count(&clientCount).Error; err != nil {
			return fmt.Errorf("find client: %w", err)
		}
		if clientCount == 0 {
			return gorm.ErrRecordNotFound
		}
		if tx.Migrator().HasTable("return_route_tasks") {
			var routeTaskIDs []uint
			if err := tx.Model(&models.ReturnRouteTask{}).Where("client = ?", clientUuid).Pluck("id", &routeTaskIDs).Error; err != nil {
				return fmt.Errorf("find client return route tasks: %w", err)
			}
			if len(routeTaskIDs) > 0 {
				if err := tx.Where("task_id IN ?", routeTaskIDs).Delete(&models.ReturnRouteEvent{}).Error; err != nil {
					return fmt.Errorf("delete client return route events: %w", err)
				}
				if err := tx.Where("task_id IN ?", routeTaskIDs).Delete(&models.ReturnRouteStatus{}).Error; err != nil {
					return fmt.Errorf("delete client return route states: %w", err)
				}
				if err := tx.Where("id IN ?", routeTaskIDs).Delete(&models.ReturnRouteTask{}).Error; err != nil {
					return fmt.Errorf("delete client return route tasks: %w", err)
				}
			}
		}

		if tx.Migrator().HasTable(&models.RescueSession{}) {
			var rescueSessionIDs []string
			if err := tx.Model(&models.RescueSession{}).Where("client = ?", clientUuid).Pluck("id", &rescueSessionIDs).Error; err != nil {
				return fmt.Errorf("find client rescue sessions: %w", err)
			}
			if len(rescueSessionIDs) > 0 && tx.Migrator().HasTable(&models.RescueEvent{}) {
				if err := tx.Where("session IN ?", rescueSessionIDs).Delete(&models.RescueEvent{}).Error; err != nil {
					return fmt.Errorf("delete client rescue events: %w", err)
				}
			}
			if err := tx.Where("client = ?", clientUuid).Delete(&models.RescueSession{}).Error; err != nil {
				return fmt.Errorf("delete client rescue sessions: %w", err)
			}
		}

		for label, model := range map[string]any{
			"offline notifications":           &models.OfflineNotification{},
			"traffic report notifications":    &models.TrafficReportNotification{},
			"traffic daily ledger":            &models.TrafficDailyLedger{},
			"traffic calibration adjustments": &models.TrafficCalibrationAdjustment{},
			"traffic cycle first day":         &models.TrafficCycleFirstDay{},
			"telemetry traffic state":         &models.TelemetryTrafficState{},
			"telemetry traffic hours":         &models.TelemetryTrafficSlice{},
			"telemetry traffic cycles":        &models.TelemetryTrafficCycle{},
			"telemetry traffic minutes":       &models.TelemetryTrafficMinute{},
			"telemetry traffic tails":         &models.TelemetryTrafficTail{},
			"telemetry traffic gaps":          &models.TelemetryTrafficGap{},
			"traffic policy versions":         &models.TrafficPolicyVersion{},
			"traffic calibration cutoffs":     &models.TrafficCalibrationCutoff{},
			"ping loss notifications":         &models.PingLossNotification{},
			"ping latency notifications":      &models.PingLatencyNotification{},
			"task results":                    &models.TaskResult{},
			"installation baseline":           &models.ClientConfigBaseline{},
			"deployment profile":              &models.ClientDeploymentProfile{},
			"rescue helper state":             &models.ClientRescueHelper{},
			"privileged revisions":            &models.ClientPrivilegedRevision{},
			"privileged state":                &models.ClientPrivilegedState{},
			"host operations":                 &models.ClientHostOperation{},
			"privileged receipts":             &models.ClientPrivilegedReceipt{},
			"agent refresh uses":              &models.AgentRefreshUse{},
		} {
			if !tx.Migrator().HasTable(model) {
				continue
			}
			if err := tx.Where("client = ?", clientUuid).Delete(model).Error; err != nil {
				return fmt.Errorf("delete client %s: %w", label, err)
			}
		}

		if tx.Migrator().HasTable(&models.QGAOperation{}) {
			if err := tx.Where("node = ?", clientUuid).Delete(&models.QGAOperation{}).Error; err != nil {
				return err
			}
		}
		if err := deleteLegacyClientRows(tx, clientUuid); err != nil {
			return err
		}
		if err := billing.CloseOpenPriceVersions(tx, clientUuid, time.Now()); err != nil {
			return fmt.Errorf("close client billing versions: %w", err)
		}

		var pingTasks []models.PingTask
		if err := tx.Select("id", "clients").Find(&pingTasks).Error; err != nil {
			return fmt.Errorf("find client ping tasks: %w", err)
		}
		for _, task := range pingTasks {
			clients := make(models.StringArray, 0, len(task.Clients))
			changed := false
			for _, assignedClient := range task.Clients {
				if assignedClient == clientUuid {
					changed = true
					continue
				}
				clients = append(clients, assignedClient)
			}
			if !changed {
				continue
			}
			if err := tx.Model(&models.PingTask{}).Where("id = ?", task.Id).Update("clients", clients).Error; err != nil {
				return fmt.Errorf("remove client from ping task %d: %w", task.Id, err)
			}
			pingTasksChanged = true
		}

		var loadNotifications []models.LoadNotification
		if err := tx.Select("id", "clients").Find(&loadNotifications).Error; err != nil {
			return fmt.Errorf("find client load notifications: %w", err)
		}
		for _, notification := range loadNotifications {
			remaining, changed := removeClientUUID(notification.Clients, clientUuid)
			if !changed {
				continue
			}
			if len(remaining) == 0 {
				if err := tx.Delete(&models.LoadNotification{}, notification.Id).Error; err != nil {
					return fmt.Errorf("delete empty load notification %d: %w", notification.Id, err)
				}
				continue
			}
			if err := tx.Model(&models.LoadNotification{}).Where("id = ?", notification.Id).Update("clients", remaining).Error; err != nil {
				return fmt.Errorf("remove client from load notification %d: %w", notification.Id, err)
			}
		}

		var commandTasks []models.Task
		if err := tx.Select("task_id", "clients").Find(&commandTasks).Error; err != nil {
			return fmt.Errorf("find client command tasks: %w", err)
		}
		for _, task := range commandTasks {
			remaining, changed := removeClientUUID(task.Clients, clientUuid)
			if !changed {
				continue
			}
			if len(remaining) == 0 {
				if err := tx.Where("task_id = ?", task.TaskId).Delete(&models.TaskResult{}).Error; err != nil {
					return fmt.Errorf("delete command task %s results: %w", task.TaskId, err)
				}
				if err := tx.Where("task_id = ?", task.TaskId).Delete(&models.Task{}).Error; err != nil {
					return fmt.Errorf("delete empty command task %s: %w", task.TaskId, err)
				}
				continue
			}
			if err := tx.Model(&models.Task{}).Where("task_id = ?", task.TaskId).Update("clients", remaining).Error; err != nil {
				return fmt.Errorf("remove client from command task %s: %w", task.TaskId, err)
			}
		}

		if tx.Migrator().HasTable(&models.AgentCredential{}) {
			if err := agentcredentials.Revoke(tx, clientUuid, "node deleted"); err != nil {
				return fmt.Errorf("revoke client credentials: %w", err)
			}
		}
		if tx.Migrator().HasTable(&models.AgentEnrollment{}) {
			if err := tx.Where("client = ?", clientUuid).Delete(&models.AgentEnrollment{}).Error; err != nil {
				return fmt.Errorf("delete client enrollment approvals: %w", err)
			}
		}
		if err := tx.Delete(&models.Client{}, "uuid = ?", clientUuid).Error; err != nil {
			return fmt.Errorf("delete client: %w", err)
		}
		return nil
	})
	if err == nil {
		agentcredentials.CancelStreams(clientUuid)
		billing.InvalidateAccrualCache()
	}
	return pingTasksChanged, err
}

func removeClientUUID(clients models.StringArray, clientUUID string) (models.StringArray, bool) {
	remaining := make(models.StringArray, 0, len(clients))
	changed := false
	for _, assignedClient := range clients {
		if assignedClient == clientUUID {
			changed = true
			continue
		}
		remaining = append(remaining, assignedClient)
	}
	return remaining, changed
}

func deleteLegacyClientRows(tx *gorm.DB, clientUUID string) error {
	for _, table := range []string{"records", "records_long_term", "gpu_records", "ping_records"} {
		if !tx.Migrator().HasTable(table) {
			continue
		}
		if err := tx.Exec("DELETE FROM "+table+" WHERE client = ?", clientUUID).Error; err != nil {
			return fmt.Errorf("delete client rows from legacy table %s: %w", table, err)
		}
	}
	return nil
}

var allowedClientReportFields = map[string]struct{}{
	"cpu_name":           {},
	"cpu_cores":          {},
	"cpu_physical_cores": {},
	"arch":               {},
	"os":                 {},
	"kernel_version":     {},
	"virtualization":     {},
	"gpu_name":           {},
	"mem_total":          {},
	"swap_total":         {},
	"disk_total":         {},
	"ipv4":               {},
	"ipv6":               {},
	"version":            {},
	"region":             {},
}

func SaveClientInfo(update map[string]interface{}) error {
	return saveClientInfoWithDB(dbcore.GetDBInstance(), update)
}

func saveClientInfoWithDB(db *gorm.DB, update map[string]interface{}) error {
	clientUUID, ok := update["uuid"].(string)
	if !ok || clientUUID == "" {
		return fmt.Errorf("invalid client UUID")
	}

	sanitized := make(map[string]interface{}, len(allowedClientReportFields)+1)
	for key, value := range update {
		if _, allowed := allowedClientReportFields[key]; allowed {
			sanitized[key] = value
		}
	}

	// 确保更新的字段不为空
	if len(sanitized) == 0 {
		return fmt.Errorf("no fields to update")
	}

	sanitized["updated_at"] = time.Now().UTC()

	toFloat64 := func(value interface{}) (float64, bool) {
		switch typed := value.(type) {
		case float64:
			return typed, true
		case float32:
			return float64(typed), true
		case int:
			return float64(typed), true
		case int8:
			return float64(typed), true
		case int16:
			return float64(typed), true
		case int32:
			return float64(typed), true
		case int64:
			return float64(typed), true
		case uint:
			return float64(typed), true
		case uint8:
			return float64(typed), true
		case uint16:
			return float64(typed), true
		case uint32:
			return float64(typed), true
		case uint64:
			return float64(typed), true
		case json.Number:
			parsed, err := typed.Float64()
			if err != nil {
				return 0, false
			}
			return parsed, true
		default:
			return 0, false
		}
	}

	checkOptionalInt := func(name, key string, maxValue float64) error {
		value, exists := sanitized[key]
		if !exists || value == nil {
			return nil
		}

		numericValue, ok := toFloat64(value)
		if !ok {
			return fmt.Errorf("%s must be a valid number", name)
		}
		if numericValue < 0 || numericValue > maxValue {
			return fmt.Errorf("%s must be a valid non-negative number: %v", name, value)
		}
		return nil
	}

	verify := func() error {
		if err := checkOptionalInt("Cpu.Cores", "cpu_cores", math.MaxInt-1); err != nil {
			return err
		}
		if err := checkOptionalInt("Cpu.PhysicalCores", "cpu_physical_cores", math.MaxInt-1); err != nil {
			return err
		}
		if err := checkOptionalInt("Ram.Total", "mem_total", math.MaxInt64-1); err != nil {
			return err
		}
		if err := checkOptionalInt("Swap.Total", "swap_total", math.MaxInt64-1); err != nil {
			return err
		}
		if err := checkOptionalInt("Disk.Total", "disk_total", math.MaxInt64-1); err != nil {
			return err
		}
		return nil
	}

	if err := verify(); err != nil {
		return err
	}

	err := db.Model(&models.Client{}).Where("uuid = ?", clientUUID).Updates(sanitized).Error
	if err != nil {
		return err
	}
	return nil
}

// CreateClient 创建新客户端
func CreateClient() (clientUUID, token string, err error) {
	db := dbcore.GetDBInstance()
	token = utils.GenerateToken()
	clientUUID = uuid.New().String()

	client := newClient(clientUUID, token, "client_"+clientUUID[0:8], time.Now().UTC())

	err = createClientRecord(db, &client)
	if err != nil {
		return "", "", err
	}
	if err := tasks.AddDefaultOnClientUUID(clientUUID); err != nil {
		logger.ErrorArgs("clients", "Failed to apply default-on ping tasks to new client:", err)
	}
	return clientUUID, token, nil
}

func CreateClientWithName(name string) (clientUUID, token string, err error) {
	if name == "" {
		return CreateClient()
	}
	db := dbcore.GetDBInstance()
	token = utils.GenerateToken()
	clientUUID = uuid.New().String()
	client := newClient(clientUUID, token, name, time.Now().UTC())

	err = createClientRecord(db, &client)
	if err != nil {
		return "", "", err
	}
	if err := tasks.AddDefaultOnClientUUID(clientUUID); err != nil {
		logger.ErrorArgs("clients", "Failed to apply default-on ping tasks to new client:", err)
	}
	return clientUUID, token, nil
}

// createClientRecord keeps the initial profile unversioned until the installed
// daemon supplies its baseline. Creating r1 here blocks InitializeNodeConfig.
func createClientRecord(db *gorm.DB, client *models.Client) error {
	profile, err := json.Marshal(DefaultDeploymentProfile(*client))
	if err != nil {
		return err
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(client).Error; err != nil {
			return err
		}
		return tx.Create(&models.ClientDeploymentProfile{Client: client.UUID, Config: string(profile)}).Error
	})
}

func newClient(clientUUID, token, name string, now time.Time) models.Client {
	return models.Client{
		ConfigBaselineEligible: true,
		UUID:                   clientUUID,
		Token:                  token,
		Name:                   name,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
}

/*
// GetAllClients 获取所有客户端配置

	func getAllClients() (clients []models.Client, err error) {
		db := dbcore.GetDBInstance()
		err = db.Find(&clients).Error
		if err != nil {
			return nil, err
		}
		return clients, nil
	}
*/
func GetClientByUUID(uuid string) (client models.Client, err error) {
	db := dbcore.GetDBInstance()
	err = db.Where("uuid = ?", uuid).First(&client).Error
	if err != nil {
		return models.Client{}, err
	}
	items := []models.Client{client}
	if err := applyClientDisplayFieldsAndPersist(db, items, time.Now().UTC()); err != nil {
		return models.Client{}, err
	}
	return items[0], nil
}

func GetClientTokenByUUID(uuid string) (token string, err error) {
	db := dbcore.GetDBInstance()
	var client models.Client
	err = db.Where("uuid = ?", uuid).First(&client).Error
	if err != nil {
		return "", err
	}
	return client.Token, nil
}

func RotateClientToken(uuid string, gracePeriod time.Duration) (token string, previousExpiresAt time.Time, err error) {
	return rotateClientToken(dbcore.GetDBInstance(), uuid, gracePeriod)
}

func rotateClientToken(db *gorm.DB, uuid string, gracePeriod time.Duration) (token string, previousExpiresAt time.Time, err error) {
	if gracePeriod <= 0 {
		return "", time.Time{}, fmt.Errorf("token grace period must be positive")
	}
	err = db.Transaction(func(tx *gorm.DB) error {
		var client models.Client
		if err := tx.Where("uuid = ?", uuid).First(&client).Error; err != nil {
			return err
		}
		now := time.Now().UTC()
		if client.PreviousToken != "" && client.PreviousTokenExpiresAt != nil && client.PreviousTokenExpiresAt.After(now) {
			return fmt.Errorf("Token 重置仍在过渡期内，请先使用新 Token 重新部署 Agent；新 Token 首次成功连接后才能再次重置")
		}
		token = utils.GenerateToken()
		previousExpiresAt = now.Add(gracePeriod)
		return tx.Model(&models.Client{}).Where("uuid = ?", uuid).Updates(map[string]interface{}{
			"token":                     token,
			"previous_token":            client.Token,
			"previous_token_expires_at": previousExpiresAt,
			"updated_at":                now,
		}).Error
	})
	return token, previousExpiresAt, err
}

func GetAllClientBasicInfo() (clients []models.Client, err error) {
	return getClientBasicInfo(dbcore.GetDBInstance(), nil)
}

func GetClientBasicInfoByUUIDs(uuids []string) (clients []models.Client, err error) {
	if len(uuids) == 0 {
		return []models.Client{}, nil
	}
	return getClientBasicInfo(dbcore.GetDBInstance(), uuids)
}

func getClientBasicInfo(db *gorm.DB, uuids []string) (clients []models.Client, err error) {
	query := db.Order("weight ASC").Order("created_at ASC").Order("uuid ASC")
	if len(uuids) != 0 {
		query = query.Where("uuid IN ?", uuids)
	}
	if err := query.Find(&clients).Error; err != nil {
		return nil, err
	}
	// The display and deployment lookups start separate queries on other tables.
	if err := applyClientDisplayFieldsAndPersist(db, clients, time.Now().UTC()); err != nil {
		return nil, err
	}
	if err := applyClientDeploymentStatuses(db, clients); err != nil {
		return nil, err
	}
	return clients, nil
}

func applyClientDeploymentStatuses(db *gorm.DB, clientList []models.Client) error {
	if len(clientList) == 0 {
		return nil
	}
	clientUUIDs := make([]string, 0, len(clientList))
	for i := range clientList {
		clientUUIDs = append(clientUUIDs, clientList[i].UUID)
	}
	var rows []struct {
		Client         string
		DeliveryStatus string
	}
	if err := db.Model(&models.ClientDeploymentProfile{}).
		Select("client", "delivery_status").
		Where("client IN ?", clientUUIDs).
		Find(&rows).Error; err != nil {
		return err
	}
	statusByClient := make(map[string]string, len(rows))
	for _, row := range rows {
		status := row.DeliveryStatus
		if status == "" {
			status = DeploymentDeliverySaved
		}
		switch status {
		case DeploymentDeliverySaved, DeploymentDeliverySent, DeploymentDeliveryApplied, DeploymentDeliveryFailed:
			statusByClient[row.Client] = status
		}
	}
	for i := range clientList {
		clientList[i].DeploymentStatus = statusByClient[clientList[i].UUID]
	}
	return nil
}

var (
	ErrExpiryAlreadyChanged = errors.New("expiry has already changed")
	ErrInvalidClientUpdate  = errors.New("invalid client update")
)

var allowedClientEditFields = map[string]struct{}{
	"name":                    {},
	"region":                  {},
	"region_override":         {},
	"remark":                  {},
	"public_remark":           {},
	"weight":                  {},
	"price":                   {},
	"billing_cycle":           {},
	"auto_renewal":            {},
	"currency":                {},
	"expiry_timezone":         {},
	"expired_at":              {},
	"expiry_local_datetime":   {},
	"group":                   {},
	"tags":                    {},
	"hidden":                  {},
	"traffic_limit":           {},
	"traffic_limit_type":      {},
	"traffic_reset_day":       {},
	"traffic_reset_time":      {},
	"traffic_reset_timezone":  {},
	"traffic_reset_allowance": {},
}

func SaveClient(updates map[string]interface{}) error {
	return SaveClientWithSource(updates, billing.PriceSourceClientEdit)
}

func saveClient(db *gorm.DB, updates map[string]interface{}) error {
	return saveClientWithSource(db, updates, billing.PriceSourceClientEdit)
}

func SaveClientWithSource(updates map[string]interface{}, source string) error {
	return saveClientWithSource(dbcore.GetDBInstance(), updates, source)
}

func saveClientWithSource(db *gorm.DB, updates map[string]interface{}, source string) error {
	if source == "" {
		source = billing.PriceSourceClientEdit
	}
	cloned := make(map[string]interface{}, len(updates))
	for key, value := range updates {
		cloned[key] = value
	}
	err := db.Transaction(func(tx *gorm.DB) error {
		return saveClientTransaction(tx, cloned, source)
	})
	if err != nil {
		return err
	}
	billing.InvalidateAccrualCache()
	trafficledger.InvalidateCalibratedCycleCache()
	return nil
}

func saveClientTransaction(db *gorm.DB, rawUpdates map[string]interface{}, source string) error {
	clientUUID, ok := rawUpdates["uuid"].(string)
	if !ok || clientUUID == "" {
		return fmt.Errorf("%w: invalid client UUID", ErrInvalidClientUpdate)
	}

	var match interface{}
	hasMatch := false
	if source == billing.PriceSourceRenewal {
		if rawMatch, exists := rawUpdates["_match_expired_at"]; exists {
			stamp, err := parseExpiryInstant(rawMatch)
			if err != nil {
				return fmt.Errorf("%w: %v", ErrInvalidClientUpdate, err)
			}
			match = stamp
			hasMatch = true
		}
	}

	updates := make(map[string]interface{}, len(rawUpdates))
	for key, value := range rawUpdates {
		if _, allowed := allowedClientEditFields[key]; allowed {
			updates[key] = value
		}
	}

	// 确保更新的可编辑字段不为空
	if len(updates) == 0 {
		return fmt.Errorf("%w: no editable fields to update", ErrInvalidClientUpdate)
	}

	var existing models.Client
	if err := db.Select("uuid", "name", "region", "group", "price", "billing_cycle", "currency", "expired_at", "expiry_timezone", "region_override", "traffic_limit", "traffic_limit_type", "traffic_reset_day", "traffic_reset_time", "traffic_reset_timezone", "traffic_reset_allowance", "traffic_reset_cycle", "traffic_policy_managed").
		Where("uuid = ?", clientUUID).First(&existing).Error; err != nil {
		return err
	}
	if existing.TrafficPolicyManaged {
		for _, field := range []string{"traffic_reset_day", "traffic_reset_time", "traffic_reset_timezone"} {
			if _, exists := updates[field]; exists {
				return fmt.Errorf("%w: use the traffic policy endpoint to change a versioned billing cycle", ErrInvalidClientUpdate)
			}
		}
	}

	if value, exists := updates["price"]; exists {
		price, err := parseClientPrice(value)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidClientUpdate, err)
		}
		updates["price"] = price
	}
	if value, exists := updates["billing_cycle"]; exists {
		cycle, err := parseClientBillingCycle(value)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidClientUpdate, err)
		}
		updates["billing_cycle"] = cycle
	}

	if v, exists := updates["traffic_limit"]; exists {
		numeric, ok := toInt64(v)
		if !ok || numeric < 0 {
			return fmt.Errorf("%w: traffic_limit must be a non-negative int64 number", ErrInvalidClientUpdate)
		}
		updates["traffic_limit"] = numeric
	}
	if value, exists := updates["traffic_limit_type"]; exists {
		typeName, ok := value.(string)
		if !ok {
			return fmt.Errorf("%w: traffic_limit_type must be a string", ErrInvalidClientUpdate)
		}
		normalized, err := normalizeTrafficType(typeName)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidClientUpdate, err)
		}
		updates["traffic_limit_type"] = normalized
	} else if limit, ok := updates["traffic_limit"].(int64); ok && limit > 0 && existing.TrafficLimit <= 0 {
		// A legacy node without a quota may still carry the old default rule.
		updates["traffic_limit_type"] = ""
	}
	if value, exists := updates["region_override"]; exists {
		override, ok := value.(string)
		if !ok {
			return fmt.Errorf("%w: region_override must be a string", ErrInvalidClientUpdate)
		}
		normalized, err := normalizeRegionOverride(override)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidClientUpdate, err)
		}
		updates["region_override"] = normalized
	}
	resetDay := existing.TrafficResetDay
	if value, exists := updates["traffic_reset_day"]; exists {
		normalized, err := normalizeTrafficResetDay(value)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidClientUpdate, err)
		}
		updates["traffic_reset_day"] = normalized
		resetDay = normalized
	}
	resetTime := existing.TrafficResetTime
	resetTimezone := existing.TrafficResetTimezone
	for _, field := range []string{"traffic_reset_time", "traffic_reset_timezone"} {
		value, exists := updates[field]
		if !exists {
			continue
		}
		raw, ok := value.(string)
		if !ok {
			return fmt.Errorf("%w: %s must be a string", ErrInvalidClientUpdate, field)
		}
		var normalized string
		var err error
		if field == "traffic_reset_time" {
			normalized, err = trafficreset.NormalizeClock(raw)
		} else {
			normalized, err = trafficreset.NormalizeTimezone(raw)
		}
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidClientUpdate, err)
		}
		updates[field] = normalized
		if field == "traffic_reset_time" {
			resetTime = normalized
		} else {
			resetTimezone = normalized
		}
	}
	resetAllowance := existing.TrafficResetAllowance
	if value, exists := updates["traffic_reset_allowance"]; exists {
		numeric, ok := toInt64(value)
		if !ok || numeric < 0 {
			return fmt.Errorf("%w: traffic_reset_allowance must be a valid non-negative integer", ErrInvalidClientUpdate)
		}
		resetAllowance = numeric
		updates["traffic_reset_allowance"] = numeric
	}
	if _, allowanceChanged := updates["traffic_reset_allowance"]; allowanceChanged {
		if resetAllowance > 0 {
			now := time.Now().UTC()
			cycle := currentTrafficCycleAt(resetDay, resetTime, resetTimezone, now)
			if existing.TrafficPolicyManaged {
				schedule, err := trafficledger.TrafficScheduleAt(context.Background(), db, existing, now)
				if err != nil {
					return err
				}
				cycle = schedule.CycleKey(now)
			}
			if cycle == "" {
				return fmt.Errorf("%w: set a traffic reset day from 1 to 31 before adding reset traffic", ErrInvalidClientUpdate)
			}
			limit := existing.TrafficLimit
			if value, ok := updates["traffic_limit"]; ok {
				limit, _ = toInt64(value)
			}
			if limit > math.MaxInt64-resetAllowance {
				return fmt.Errorf("%w: traffic limit plus reset traffic is too large", ErrInvalidClientUpdate)
			}
			updates["traffic_reset_cycle"] = cycle
		} else {
			updates["traffic_reset_cycle"] = ""
		}
	} else if _, dayChanged := updates["traffic_reset_day"]; dayChanged || updates["traffic_reset_time"] != nil || updates["traffic_reset_timezone"] != nil {
		cycle := currentTrafficCycleAt(resetDay, resetTime, resetTimezone, time.Now().UTC())
		if resetAllowance <= 0 || cycle == "" {
			updates["traffic_reset_allowance"] = 0
			updates["traffic_reset_cycle"] = ""
		} else {
			updates["traffic_reset_cycle"] = cycle
		}
	}
	if value, exists := updates["currency"]; exists {
		currency, ok := value.(string)
		if !ok {
			return fmt.Errorf("%w: currency must be a string", ErrInvalidClientUpdate)
		}
		currency = strings.TrimSpace(currency)
		if strings.EqualFold(currency, "CAD") || strings.EqualFold(currency, "CA$") || strings.EqualFold(currency, "C$") {
			currency = "CAD"
		}
		updates["currency"] = currency
	}
	_, hasExpiredAt := updates["expired_at"]
	localRaw, hasLocal := updates["expiry_local_datetime"]
	if hasExpiredAt && hasLocal {
		return fmt.Errorf("%w: expired_at and expiry_local_datetime cannot be set together", ErrInvalidClientUpdate)
	}
	timezone := existing.ExpiryTimezone
	if raw, exists := updates["expiry_timezone"]; exists {
		name, ok := raw.(string)
		if !ok {
			return fmt.Errorf("%w: expiry_timezone must be a string", ErrInvalidClientUpdate)
		}
		normalized, err := expiry.NormalizeTimezone(name)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidClientUpdate, err)
		}
		timezone = normalized
		updates["expiry_timezone"] = normalized
	}
	if hasLocal {
		delete(updates, "expiry_local_datetime")
		local, ok := localRaw.(string)
		if !ok {
			return fmt.Errorf("%w: expiry local datetime must be YYYY-MM-DDTHH:mm:ss", ErrInvalidClientUpdate)
		}
		stamp, err := expiry.ParseLocalDateTime(local, timezone)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidClientUpdate, err)
		}
		updates["expired_at"] = stamp
	} else if raw, exists := updates["expired_at"]; exists {
		if stamp, ok := raw.(*time.Time); raw == nil || (ok && stamp == nil) {
			updates["expired_at"] = nil
		} else {
			stamp, err := parseExpiryInstant(raw)
			if err != nil {
				return fmt.Errorf("%w: %v", ErrInvalidClientUpdate, err)
			}
			updates["expired_at"] = stamp
		}
	}

	updates["updated_at"] = time.Now().UTC()

	if db.Migrator().HasTable(&models.BillingPriceVersion{}) {
		if err := billing.CapturePriceVersion(db, existing, updates, source, time.Now().UTC()); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidClientUpdate, err)
		}
	}

	query := db.Model(&models.Client{}).Where("uuid = ?", clientUUID)
	if hasMatch {
		query = query.Where("expired_at = ?", match)
	}
	result := query.Updates(updates)
	if result.Error != nil {
		return result.Error
	}
	if hasMatch && result.RowsAffected == 0 {
		return ErrExpiryAlreadyChanged
	}
	if _, changesResetDay := updates["traffic_reset_day"]; changesResetDay && db.Migrator().HasTable(&models.ClientDeploymentProfile{}) {
		var stored models.ClientDeploymentProfile
		err := db.Clauses(clause.Locking{Strength: "UPDATE"}).First(&stored, "client = ?", clientUUID).Error
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		if err == nil {
			if _, err := reconcileDeploymentResetDay(db, &stored, resetDay); err != nil {
				return err
			}
		}
	}
	return nil
}

func parseClientPrice(value interface{}) (float64, error) {
	var price float64
	switch typed := value.(type) {
	case float64:
		price = typed
	case float32:
		price = float64(typed)
	case int:
		price = float64(typed)
	case int32:
		price = float64(typed)
	case int64:
		price = float64(typed)
	case uint:
		price = float64(typed)
	case uint32:
		price = float64(typed)
	case uint64:
		price = float64(typed)
	case json.Number:
		parsed, err := typed.Float64()
		if err != nil {
			return 0, fmt.Errorf("price must be a finite number")
		}
		price = parsed
	default:
		return 0, fmt.Errorf("price must be a finite number")
	}
	if math.IsNaN(price) || math.IsInf(price, 0) {
		return 0, fmt.Errorf("price must be a finite number")
	}
	if price < 0 && price != -1 {
		return 0, fmt.Errorf("price must be non-negative or -1")
	}
	if _, err := billing.MicrosFromFloat(price); err != nil {
		return 0, fmt.Errorf("price: %w", err)
	}
	return price, nil
}

func parseClientBillingCycle(value interface{}) (int, error) {
	parsed, ok := toInt64(value)
	if !ok || parsed < math.MinInt || parsed > math.MaxInt {
		return 0, fmt.Errorf("billing_cycle must be an integer")
	}
	cycle := int(parsed)
	if cycle < 0 && cycle != -1 {
		return 0, fmt.Errorf("billing_cycle must be non-negative or -1")
	}
	if cycle > billing.MaxBillingCycleDays {
		return 0, fmt.Errorf("billing_cycle must not exceed %d days", billing.MaxBillingCycleDays)
	}
	return cycle, nil
}

func toInt64(value interface{}) (int64, bool) {
	switch typed := value.(type) {
	case int:
		return int64(typed), true
	case int32:
		return int64(typed), true
	case int64:
		return typed, true
	case uint:
		if uint64(typed) > math.MaxInt64 {
			return 0, false
		}
		return int64(typed), true
	case uint64:
		if typed > math.MaxInt64 {
			return 0, false
		}
		return int64(typed), true
	case float64:
		if math.IsNaN(typed) || math.IsInf(typed, 0) || math.Trunc(typed) != typed || typed < math.MinInt64 || typed >= math.Exp2(63) {
			return 0, false
		}
		return int64(typed), true
	case json.Number:
		parsed, err := typed.Int64()
		return parsed, err == nil
	default:
		return 0, false
	}
}

func normalizeRegionOverride(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if len(value) == 2 {
		upper := strings.ToUpper(value)
		if upper[0] >= 'A' && upper[0] <= 'Z' && upper[1] >= 'A' && upper[1] <= 'Z' {
			return string(rune(0x1F1E6+int(upper[0]-'A'))) + string(rune(0x1F1E6+int(upper[1]-'A'))), nil
		}
	}
	runes := []rune(value)
	if len(runes) == 2 && runes[0] >= 0x1F1E6 && runes[0] <= 0x1F1FF && runes[1] >= 0x1F1E6 && runes[1] <= 0x1F1FF {
		return value, nil
	}
	return "", fmt.Errorf("region_override must be a two-letter country code or country flag")
}

func normalizeTrafficResetDay(value interface{}) (*int, error) {
	if value == nil {
		return nil, nil
	}
	numericValue, ok := value.(float64)
	if !ok {
		switch typed := value.(type) {
		case int:
			numericValue = float64(typed)
		case int32:
			numericValue = float64(typed)
		case int64:
			numericValue = float64(typed)
		case json.Number:
			parsed, err := typed.Float64()
			if err != nil {
				return nil, fmt.Errorf("traffic_reset_day must be an integer from 0 to 31")
			}
			numericValue = parsed
		default:
			return nil, fmt.Errorf("traffic_reset_day must be an integer from 0 to 31")
		}
	}
	if math.Trunc(numericValue) != numericValue || numericValue < 0 || numericValue > 31 {
		return nil, fmt.Errorf("traffic_reset_day must be an integer from 0 to 31")
	}
	day := int(numericValue)
	return &day, nil
}

// AdoptTrafficResetDay records an Agent's existing setting only while the node
// has not yet been explicitly managed by Komari.
func AdoptTrafficResetDay(clientUUID string, value interface{}) error {
	day, err := normalizeTrafficResetDay(value)
	if err != nil {
		return err
	}
	if day == nil {
		return nil
	}
	db := dbcore.GetDBInstance()
	return db.Model(&models.Client{}).
		Where("uuid = ? AND traffic_reset_day IS NULL AND traffic_policy_managed = ?", clientUUID, false).
		Update("traffic_reset_day", *day).Error
}

func parseExpiryInstant(raw interface{}) (time.Time, error) {
	switch value := raw.(type) {
	case time.Time:
		return value.UTC(), nil
	case *time.Time:
		if value != nil {
			return value.UTC(), nil
		}
	case string:
		if stamp, err := time.Parse(time.RFC3339Nano, value); err == nil {
			return stamp.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("expiry must be an RFC3339 timestamp with a timezone")
}
