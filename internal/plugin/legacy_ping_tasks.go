package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/tasks"
	"github.com/komari-monitor/komari/internal/datadir"
	"github.com/komari-monitor/komari/internal/outboundpolicy"
	"github.com/komari-monitor/komari/pkg/rpc"
)

const (
	legacyPingOwnersFile        = "_ping-task-owners.json"
	maxLegacyPingTasksPerPlugin = 32
	minLegacyPingIntervalSecs   = 10
	maxLegacyPingIntervalSecs   = 86400
)

var legacyPingOwnersMu sync.Mutex

func legacyPingOwnersPath() string {
	return filepath.Join(datadir.Resolve(StorageDir), legacyPingOwnersFile)
}

func readLegacyPingOwnersLocked() (map[uint]string, error) {
	raw, err := os.ReadFile(legacyPingOwnersPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[uint]string{}, nil
		}
		return nil, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return map[uint]string{}, nil
	}
	var encoded map[string]string
	if err := json.Unmarshal(raw, &encoded); err != nil {
		return nil, err
	}
	out := make(map[uint]string, len(encoded))
	for k, owner := range encoded {
		id, err := strconv.ParseUint(k, 10, 32)
		if err != nil || id == 0 || id > math.MaxUint32 || !validShort(owner) {
			continue
		}
		out[uint(id)] = owner
	}
	return out, nil
}

func writeLegacyPingOwnersLocked(owners map[uint]string) error {
	path := legacyPingOwnersPath()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	encoded := make(map[string]string, len(owners))
	for id, owner := range owners {
		if id > 0 && validShort(owner) {
			encoded[strconv.FormatUint(uint64(id), 10)] = owner
		}
	}
	data, err := json.Marshal(encoded)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "ping-owners-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func validateLegacyPingTarget(taskType, rawTarget string) error {
	target := strings.TrimSpace(rawTarget)
	if target == "" || len(target) > 253 || strings.IndexFunc(target, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}) != -1 {
		return errors.New("invalid ping target")
	}
	var host string
	switch taskType {
	case "http":
		parsed, err := url.Parse(target)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
			parsed.Host == "" || parsed.User != nil {
			return errors.New("HTTP ping target must be an http or https URL")
		}
		host = parsed.Hostname()
	case "tcp", "icmp":
		if h, portStr, splitErr := net.SplitHostPort(target); splitErr == nil {
			port, err := strconv.Atoi(portStr)
			if err != nil || port < 1 || port > 65535 {
				return errors.New("ping target port is out of range")
			}
			host = h
		} else if strings.HasPrefix(target, "[") && strings.HasSuffix(target, "]") {
			host = target[1 : len(target)-1]
		} else {
			host = target
		}
	default:
		return errors.New("unsupported ping task type")
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return errors.New("ping target host is required")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return errors.New("ping target host is restricted")
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if outboundpolicy.BlockedAddress(net.IP(addr.AsSlice())) {
			return errors.New("ping target IP is not a permitted public address")
		}
	}
	return nil
}

func validateLegacyPingParams(name, taskType, target string, interval int) error {
	trimmedName := strings.TrimSpace(name)
	if trimmedName == "" || len(trimmedName) > 160 || strings.ContainsAny(trimmedName, "\r\n\x00") {
		return errors.New("invalid ping task name")
	}
	normalizedType := strings.ToLower(strings.TrimSpace(taskType))
	if normalizedType != "tcp" && normalizedType != "icmp" && normalizedType != "http" {
		return errors.New("unsupported ping task type")
	}
	if interval < minLegacyPingIntervalSecs || interval > maxLegacyPingIntervalSecs {
		return errors.New("ping task interval is out of range")
	}
	return validateLegacyPingTarget(normalizedType, target)
}

func legacyGetAllPingTasks(_ context.Context, inst *Instance, _ *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	if !inst.legacyMonitoringAllowed() {
		return nil, rpc.MakeError(rpc.PermissionDenied, "node monitoring is private", nil)
	}
	all, err := tasks.GetAllPingTasks()
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, err.Error(), nil)
	}
	legacyPingOwnersMu.Lock()
	defer legacyPingOwnersMu.Unlock()
	owners, err := readLegacyPingOwnersLocked()
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "could not read plugin ping task ownership", nil)
	}
	live := make(map[uint]bool, len(all))
	owned := make([]models.PingTask, 0)
	for _, task := range all {
		live[task.Id] = true
		if owners[task.Id] == inst.info.Short {
			owned = append(owned, task)
		}
	}
	dirty := false
	for id := range owners {
		if !live[id] {
			delete(owners, id)
			dirty = true
		}
	}
	if dirty {
		_ = writeLegacyPingOwnersLocked(owners)
	}
	return owned, nil
}

func legacyAddPingTask(_ context.Context, inst *Instance, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	if !inst.legacyMonitoringAllowed() {
		return nil, rpc.MakeError(rpc.PermissionDenied, "node monitoring is private", nil)
	}
	var params struct {
		Clients   []string `json:"clients"`
		DefaultOn bool     `json:"default_on"`
		Name      string   `json:"name"`
		Target    string   `json:"target"`
		TaskType  string   `json:"type"`
		Interval  int      `json:"interval"`
	}
	if err := req.BindParams(&params); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, "invalid ping task parameters", nil)
	}
	if err := validateLegacyPingParams(params.Name, params.TaskType, params.Target, params.Interval); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	if !params.DefaultOn && len(params.Clients) == 0 {
		return nil, rpc.MakeError(rpc.InvalidParams, "clients is required when default_on is false", nil)
	}

	legacyPingOwnersMu.Lock()
	defer legacyPingOwnersMu.Unlock()
	owners, err := readLegacyPingOwnersLocked()
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "could not read plugin ping task ownership", nil)
	}
	all, err := tasks.GetAllPingTasks()
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, err.Error(), nil)
	}
	live := make(map[uint]bool, len(all))
	for _, task := range all {
		live[task.Id] = true
	}
	ownedCount := 0
	for id, owner := range owners {
		if !live[id] {
			delete(owners, id)
			continue
		}
		if owner == inst.info.Short {
			ownedCount++
		}
	}
	if ownedCount >= maxLegacyPingTasksPerPlugin {
		return nil, rpc.MakeError(rpc.PermissionDenied, "plugin ping task quota exceeded", nil)
	}

	taskID, err := tasks.AddPingTask(params.Clients, params.DefaultOn, strings.TrimSpace(params.Name), strings.TrimSpace(params.Target), strings.ToLower(strings.TrimSpace(params.TaskType)), params.Interval)
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, err.Error(), nil)
	}
	owners[taskID] = inst.info.Short
	if err := writeLegacyPingOwnersLocked(owners); err != nil {
		_ = tasks.DeletePingTask([]uint{taskID})
		return nil, rpc.MakeError(rpc.InternalError, "could not record plugin ping task ownership", nil)
	}
	return map[string]any{"task_id": taskID}, nil
}

func legacyEditPingTask(_ context.Context, inst *Instance, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	if !inst.legacyMonitoringAllowed() {
		return nil, rpc.MakeError(rpc.PermissionDenied, "node monitoring is private", nil)
	}
	var params struct {
		Tasks []*models.PingTask `json:"tasks"`
	}
	if err := req.BindParams(&params); err != nil || len(params.Tasks) == 0 {
		return nil, rpc.MakeError(rpc.InvalidParams, "invalid ping task update parameters", nil)
	}
	legacyPingOwnersMu.Lock()
	defer legacyPingOwnersMu.Unlock()
	owners, err := readLegacyPingOwnersLocked()
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "could not read plugin ping task ownership", nil)
	}
	for _, task := range params.Tasks {
		if task == nil || task.Id == 0 {
			return nil, rpc.MakeError(rpc.InvalidParams, "invalid ping task identifier", nil)
		}
		if owners[task.Id] != inst.info.Short {
			return nil, rpc.MakeError(rpc.PermissionDenied, "plugin may modify only ping tasks it created", nil)
		}
		if err := validateLegacyPingParams(task.Name, task.Type, task.Target, task.Interval); err != nil {
			return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
		}
	}
	if err := tasks.EditPingTask(params.Tasks); err != nil {
		return nil, rpc.MakeError(rpc.InternalError, err.Error(), nil)
	}
	return nil, nil
}

func legacyDeletePingTask(_ context.Context, inst *Instance, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var params struct {
		ID []uint `json:"id"`
	}
	if err := req.BindParams(&params); err != nil || len(params.ID) == 0 {
		return nil, rpc.MakeError(rpc.InvalidParams, "invalid ping task delete parameters", nil)
	}
	legacyPingOwnersMu.Lock()
	defer legacyPingOwnersMu.Unlock()
	owners, err := readLegacyPingOwnersLocked()
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "could not read plugin ping task ownership", nil)
	}
	for _, id := range params.ID {
		if id == 0 || owners[id] != inst.info.Short {
			return nil, rpc.MakeError(rpc.PermissionDenied, "plugin may delete only ping tasks it created", nil)
		}
	}
	if err := tasks.DeletePingTask(params.ID); err != nil {
		return nil, rpc.MakeError(rpc.InternalError, err.Error(), nil)
	}
	for _, id := range params.ID {
		delete(owners, id)
	}
	_ = writeLegacyPingOwnersLocked(owners)
	return nil, nil
}
