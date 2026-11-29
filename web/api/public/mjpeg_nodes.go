package public

import (
	"context"
	"fmt"
	"github.com/komari-monitor/komari/database/models"
	jsonRpc "github.com/komari-monitor/komari/web/rpc/jsonrpc"
	"reflect"
	"strings"
	"time"
)

// fetchNodeData 获取节点数据
func fetchNodeData(ctx context.Context) ([]NodeInfo, map[string]NodeStatus, error) {
	nodes := make([]NodeInfo, 0)
	statuses := make(map[string]NodeStatus)

	// 调用 common:getNodes (通过 api_rpc 进行权限控制)
	nodesResp := jsonRpc.OnInternalRequest(ctx, "guest", "common:getNodes", nil)
	if nodesResp != nil && nodesResp.Error != nil {
		// RPC 错误（包括私有站点拒绝访问）
		return nodes, statuses, fmt.Errorf("%v", nodesResp.Error.Message)
	}
	if nodesResp != nil && nodesResp.Result != nil {
		if nodesList, ok := nodesResp.Result.([]models.Client); ok {
			for _, client := range nodesList {
				nodes = append(nodes, nodeInfoFromClient(client))
			}
		} else if nodesList, ok := nodesResp.Result.([]interface{}); ok {
			for _, v := range nodesList {
				if nodeData, ok := v.(map[string]interface{}); ok {
					nodes = append(nodes, parseNodeInfo(nodeData))
				}
			}
		} else if nodesMap, ok := nodesResp.Result.(map[string]interface{}); ok {
			for _, v := range nodesMap {
				if nodeData, ok := v.(map[string]interface{}); ok {
					node := parseNodeInfo(nodeData)
					nodes = append(nodes, node)
				}
			}
		} else if nodesMap, ok := nodesResp.Result.(map[string]models.Client); ok {
			for _, client := range nodesMap {
				nodes = append(nodes, nodeInfoFromClient(client))
			}
		}
	}

	// 调用 common:getNodesLatestStatus (通过 api_rpc 进行权限控制)
	statusResp := jsonRpc.OnInternalRequest(ctx, "guest", "common:getNodesLatestStatus", nil)
	if statusResp != nil && statusResp.Error != nil {
		// RPC 错误，返回错误以便在图片中显示
		return nodes, statuses, fmt.Errorf("%v", statusResp.Error.Message)
	}
	if statusResp != nil && statusResp.Result != nil {
		// 使用反射处理任意 map 类型，添加 panic recovery
		defer func() {
			if r := recover(); r != nil {
				fmt.Printf("[MJPEG] Panic in status parsing: %v\n", r)
			}
		}()

		statusMap := statusResp.Result
		if m, ok := statusMap.(map[string]interface{}); ok {
			for uuid, v := range m {
				if statusData, ok := v.(map[string]interface{}); ok {
					statuses[uuid] = parseNodeStatus(statusData)
				}
			}
		} else {
			// 用反射处理其他 map 类型
			resultVal := reflect.ValueOf(statusMap)
			if resultVal.Kind() == reflect.Map {
				for _, key := range resultVal.MapKeys() {
					uuid := fmt.Sprint(key.Interface())
					value := resultVal.MapIndex(key)

					// 将值转换为 map[string]interface{}
					statusData := make(map[string]interface{})
					if value.Kind() == reflect.Struct {
						// 如果是结构体，使用反射获取字段
						valueType := value.Type()
						for i := 0; i < value.NumField(); i++ {
							field := valueType.Field(i)
							fieldVal := value.Field(i)
							jsonTag := field.Tag.Get("json")
							if jsonTag == "" {
								jsonTag = strings.ToLower(field.Name)
							}
							// 移除 json tag 中的选项（如 ,omitempty）
							jsonTag = strings.Split(jsonTag, ",")[0]

							// 处理类型转换
							switch v := fieldVal.Interface().(type) {
							case float32:
								statusData[jsonTag] = float64(v)
							case float64:
								statusData[jsonTag] = v
							default:
								statusData[jsonTag] = v
							}
						}
						statuses[uuid] = parseNodeStatus(statusData)
					} else if valueMap, ok := value.Interface().(map[string]interface{}); ok {
						statuses[uuid] = parseNodeStatus(valueMap)
					}
				}
			}
		}
	}
	return nodes, statuses, nil
}

func nodeInfoFromClient(client models.Client) NodeInfo {
	var expiredAt time.Time
	if client.ExpiredAt != nil {
		expiredAt = client.ExpiredAt.UTC()
	}
	return NodeInfo{
		UUID:           client.UUID,
		Name:           client.Name,
		IPv4:           client.IPv4,
		IPv6:           client.IPv6,
		Region:         client.Region,
		Virtualization: client.Virtualization,
		Price:          client.Price,
		BillingCycle:   client.BillingCycle,
		Currency:       client.Currency,
		ExpiredAt:      expiredAt,
		AutoRenewal:    client.AutoRenewal,
		Hidden:         client.Hidden,
		Weight:         client.Weight,
		MemTotal:       client.MemTotal,
		DiskTotal:      client.DiskTotal,
	}
}

func parseNodeInfo(data map[string]interface{}) NodeInfo {
	node := NodeInfo{}
	if v, ok := data["uuid"].(string); ok {
		node.UUID = v
	}
	if v, ok := data["name"].(string); ok {
		node.Name = v
	}
	if v, ok := data["ipv4"].(string); ok {
		node.IPv4 = v
	}
	if v, ok := data["ipv6"].(string); ok {
		node.IPv6 = v
	}
	if v, ok := data["region"].(string); ok {
		node.Region = v
	}
	if v, ok := data["virtualization"].(string); ok {
		node.Virtualization = v
	}
	if v, ok := data["price"].(float64); ok {
		node.Price = v
	}
	if v, ok := data["billing_cycle"].(float64); ok {
		node.BillingCycle = int(v)
	}
	if v, ok := data["currency"].(string); ok {
		node.Currency = v
	}
	if v, ok := data["auto_renewal"].(bool); ok {
		node.AutoRenewal = v
	}
	if v, ok := data["hidden"].(bool); ok {
		node.Hidden = v
	}
	if v, ok := data["weight"].(float64); ok {
		node.Weight = int(v)
	}
	if v, ok := data["mem_total"].(float64); ok {
		node.MemTotal = int64(v)
	}
	if v, ok := data["disk_total"].(float64); ok {
		node.DiskTotal = int64(v)
	}
	if v, ok := data["expired_at"].(string); ok {
		if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
			node.ExpiredAt = t
		}
	} else if v, ok := data["expired_at"].(time.Time); ok {
		node.ExpiredAt = v.UTC()
	}
	return node
}

func parseNodeStatus(data map[string]interface{}) NodeStatus {
	status := NodeStatus{}
	if v, ok := data["online"].(bool); ok {
		status.Online = v
	}
	if v, ok := data["uptime"].(int64); ok {
		status.Uptime = int64(v)
	}
	if v, ok := data["load"].(float64); ok {
		status.Load = float32(v)
	}
	if v, ok := data["cpu"].(float64); ok {
		status.CPU = float32(v)
	}
	if v, ok := data["ram"].(int64); ok {
		status.Ram = int64(v)
	}
	if v, ok := data["ram_total"].(int64); ok {
		status.RamTotal = int64(v)
	}
	if v, ok := data["disk"].(int64); ok {
		status.Disk = int64(v)
	}
	if v, ok := data["disk_total"].(int64); ok {
		status.DiskTotal = int64(v)
	}
	if v, ok := data["net_total_up"].(int64); ok {
		status.NetTotalUp = int64(v)
	}
	if v, ok := data["net_total_down"].(int64); ok {
		status.NetTotalDown = int64(v)
	}
	if v, ok := data["net_in"].(int64); ok {
		status.NetIn = int64(v)
	}
	if v, ok := data["net_out"].(int64); ok {
		status.NetOut = int64(v)
	}
	return status
}
