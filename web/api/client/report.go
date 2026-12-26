package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	logger "github.com/komari-monitor/komari/utils/log"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/komari-monitor/komari/database/clients"
	v1 "github.com/komari-monitor/komari/protocol/v1"
	"github.com/komari-monitor/komari/utils/notifier"
	agent_runtime "github.com/komari-monitor/komari/web/agent"
	"github.com/komari-monitor/komari/web/api"
	"github.com/komari-monitor/komari/web/connection"
)

const (
	// 如果超过这个时间没有收到任何消息，则认为连接已死
	// 未配置节点上报间隔时使用默认下限 35s。
	readWait           = 11 * time.Second
	postPresenceTTL    = 35 * time.Second
	maxPostPresenceTTL = 20 * time.Minute
	maxLegacyReport    = 1 << 20
)

// postPresenceEntry 保存单个客户端的 POST 上报会话状态
type postPresenceEntry struct {
	connID     int64
	timer      *time.Timer
	generation uint64 // 每次 Reset 递增，用于回调中判断是否为过期的旧回调
}

type observedIntervalState struct {
	lastReportAt time.Time
	gaps         [3]time.Duration
	gapCount     int
	gapIndex     int
	interval     time.Duration
}

const (
	minMeaningfulReportGap    = 1 * time.Second
	minObservedReportInterval = 10 * time.Second
	maxObservedReportInterval = 10 * time.Minute
)

var (
	postPresenceMu         sync.Mutex
	postPresenceStates     = make(map[string]*postPresenceEntry)
	agentObservedIntervals = make(map[string]observedIntervalState)
	agentReportIntervals   sync.Map // map[string]time.Duration
)

// SetAgentReportInterval records an Agent's effective report interval so
// HTTP/Connect presence expiration tracks long configured intervals instead of
// falsely marking healthy nodes offline at 35s.
func SetAgentReportInterval(uuid string, interval time.Duration) {
	if uuid == "" || interval <= 0 {
		return
	}
	agentReportIntervals.Store(uuid, interval)
	postPresenceMu.Lock()
	delete(agentObservedIntervals, uuid)
	postPresenceMu.Unlock()
}

// ForgetAgentPresence clears cached timers, configured intervals, and observed
// report cadence for a deleted client so state never leaks across UUID lifetimes.
func ForgetAgentPresence(uuid string) {
	if uuid == "" {
		return
	}
	postPresenceMu.Lock()
	if entry, ok := postPresenceStates[uuid]; ok {
		entry.generation++
		entry.timer.Stop()
		delete(postPresenceStates, uuid)
	}
	delete(agentObservedIntervals, uuid)
	postPresenceMu.Unlock()
	agentReportIntervals.Delete(uuid)
}

func medianObservedGap(gaps []time.Duration) time.Duration {
	switch len(gaps) {
	case 0:
		return 0
	case 1:
		return gaps[0]
	case 2:
		return (gaps[0] + gaps[1]) / 2
	default:
		a, b, c := gaps[0], gaps[1], gaps[2]
		if a > b {
			a, b = b, a
		}
		if b > c {
			b, c = c, b
		}
		if a > b {
			a, b = b, a
		}
		return b
	}
}

func recordObservedReportGapLocked(uuid string, now time.Time) {
	obs := agentObservedIntervals[uuid]
	if !obs.lastReportAt.IsZero() {
		gap := now.Sub(obs.lastReportAt)
		if gap >= minMeaningfulReportGap && gap <= maxObservedReportInterval {
			obs.gaps[obs.gapIndex] = gap
			obs.gapIndex = (obs.gapIndex + 1) % len(obs.gaps)
			if obs.gapCount < len(obs.gaps) {
				obs.gapCount++
			}
			if med := medianObservedGap(obs.gaps[:obs.gapCount]); med > minObservedReportInterval {
				obs.interval = med
			} else {
				obs.interval = 0
			}
		}
	}
	if obs.lastReportAt.IsZero() || !now.Before(obs.lastReportAt) {
		obs.lastReportAt = now
	}
	agentObservedIntervals[uuid] = obs
}

func presenceTTLForLocked(uuid string) time.Duration {
	var effective time.Duration
	if v, ok := agentReportIntervals.Load(uuid); ok {
		if interval, ok := v.(time.Duration); ok && interval > effective {
			effective = interval
		}
	}
	if obs, ok := agentObservedIntervals[uuid]; ok && obs.interval > effective {
		effective = obs.interval
	}
	if effective <= 0 {
		return postPresenceTTL
	}
	ttl := effective*3 + 15*time.Second
	if ttl < postPresenceTTL {
		return postPresenceTTL
	}
	if ttl > maxPostPresenceTTL {
		return maxPostPresenceTTL
	}
	return ttl
}

func presenceTTLFor(uuid string) time.Duration {
	postPresenceMu.Lock()
	defer postPresenceMu.Unlock()
	return presenceTTLForLocked(uuid)
}

// refreshPostPresence 管理 HTTP POST 上报者的在线/离线状态。
// 每次 POST 刷新 TTL 定时器；定时器到期后触发离线通知。
func refreshPostPresence(uuid string) {
	postPresenceMu.Lock()
	defer postPresenceMu.Unlock()
	recordObservedReportGapLocked(uuid, time.Now())
	ttl := presenceTTLForLocked(uuid)

	if entry, exists := postPresenceStates[uuid]; exists {
		// 已在线：递增 generation 使可能正在执行的旧回调失效
		entry.generation++
		entry.timer.Stop()
		// 重新创建 AfterFunc 以在闭包中捕获新的 generation
		gen := entry.generation
		entry.timer = time.AfterFunc(ttl, func() {
			postPresenceExpired(uuid, entry.connID, gen)
		})
		agent_runtime.KeepAlivePresence(uuid, entry.connID, ttl)
		return
	}

	// 新 POST 会话：生成 connID，标记在线，启动超时定时器
	connID := time.Now().UnixNano()
	agent_runtime.KeepAlivePresence(uuid, connID, ttl)
	go notifier.OnlineNotification(uuid, connID)

	defaultGeneration := uint64(0)

	entry := &postPresenceEntry{
		connID:     connID,
		generation: defaultGeneration,
	}

	entry.timer = time.AfterFunc(ttl, func() {
		postPresenceExpired(uuid, connID, defaultGeneration)
	})

	postPresenceStates[uuid] = entry
}

// postPresenceExpired 是定时器到期的回调。
// 只有当 connID 和 generation 都与当前 entry 匹配时才执行离线清理，
// 避免 timer.Reset 竞态导致过期回调错误地清除仍活跃的会话。
func postPresenceExpired(uuid string, connID int64, gen uint64) {
	postPresenceMu.Lock()
	e, ok := postPresenceStates[uuid]
	if !ok || e.connID != connID || e.generation != gen {
		postPresenceMu.Unlock()
		return
	}
	delete(postPresenceStates, uuid)
	postPresenceMu.Unlock()

	agent_runtime.SetPresence(uuid, connID, false)
	notifier.OfflineNotification(uuid, connID)
}

func UploadReport(c *gin.Context) {
	bodyBytes, err := io.ReadAll(http.MaxBytesReader(c.Writer, c.Request.Body, maxLegacyReport))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			c.JSON(http.StatusRequestEntityTooLarge, gin.H{"error": "Report too large"})
			return
		}
		logger.ErrorArgs("client-api", "Failed to read request body:", err)
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}

	var data map[string]interface{}
	err = json.Unmarshal(bodyBytes, &data)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	// Save report to database
	var report v1.Report
	err = json.Unmarshal(bodyBytes, &report)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid request body"})
		return
	}
	// 节点身份只能来自已认证的 Token，不能信任上报正文中的 UUID。
	uuid, ok := clientUUIDFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid token"})
		return
	}

	// POST 上报：落库、更新运行时状态并刷新在线状态
	if err := ingestReport(uuid, report, 1, true); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("%v", err)})
		return
	}

	c.Request.Body = io.NopCloser(bytes.NewBuffer(bodyBytes)) // Restore the body for further use
	c.JSON(200, gin.H{"status": "success"})
}

func WebSocketReport(c *gin.Context) {
	// 升级ws
	if !api.IsWebSocketUpgrade(c) {
		c.JSON(http.StatusBadRequest, gin.H{"status": "error", "error": "Require WebSocket upgrade"})
		return
	}
	// Upgrade the HTTP connection to a WebSocket connection
	conn, err := api.UpgradeSafeConn(c, api.AllowAgentWebSocket)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"status": "error", "error": "Failed to upgrade to WebSocket." + err.Error()})
		return
	}
	defer conn.Close()
	conn.SetReadLimit(maxLegacyReport)
	if err := conn.SetReadDeadline(time.Now().Add(readWait)); err != nil {
		return
	}

	_, message, err := conn.ReadMessage()
	if err != nil {
		logger.ErrorArgs("client-api", "Error reading message:", err)
		return
	}

	uuid, ok := clientUUIDFromContext(c)
	if !ok {
		conn.WriteJSON(gin.H{"status": "error", "error": "Invalid token"})
		return
	}

	// 接受新连接，并处理旧连接
	if oldConn, exists := agent_runtime.GetConnectedClients()[uuid]; exists {
		logger.Infof("client-api", "Client %s is reconnecting. Closing the old connection.", uuid)

		// 强制关闭旧连接。这将导致旧连接的 ReadMessage() 循环出错退出。
		go oldConn.Close()
	}
	agent_runtime.SetConnectedClients(uuid, conn)
	logger.Infof("client-api", "Client %s is reconnect success, connID: %d", uuid, conn.ID)
	go notifier.OnlineNotification(uuid, conn.ID)
	defer func() {
		agent_runtime.DeleteClientConditionally(uuid, conn)
		notifier.OfflineNotification(uuid, conn.ID)
	}()

	// 首先处理第一次ws conn收到的消息
	processMessage(conn, message, uuid)

	for {
		conn.SetReadDeadline(time.Now().Add(readWait))

		_, message, err := conn.ReadMessage()
		if err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
				logger.Errorf("client-api", "Client %s connection error: %v", uuid, err)
			}
			break // 任何读错误（包括超时）都意味着连接已断开，退出循环
		}
		processMessage(conn, message, uuid)
	}
}

// 将消息处理逻辑提取到一个函数中，方便复用
func processMessage(conn *connection.SafeConn, message []byte, uuid string) {
	type MessageType struct {
		Type string `json:"type"`
	}
	var msgType MessageType
	err := json.Unmarshal(message, &msgType)
	if err != nil {
		conn.WriteJSON(gin.H{"status": "error", "error": "Invalid JSON"})
		return
	}

	switch msgType.Type {
	case "", "report":
		report := v1.Report{}
		err = json.Unmarshal(message, &report)
		if err != nil {
			conn.WriteJSON(gin.H{"status": "error", "error": "Invalid report format"})
			return
		}
		// WS 连接自行管理在线状态，无需刷新 POST presence
		if err := ingestReport(uuid, report, 1, false); err != nil {
			conn.WriteJSON(gin.H{"status": "error", "error": fmt.Sprintf("%v", err)})
			return
		}
	case "ping_result":
		var reqBody struct {
			PingTaskID uint   `json:"task_id"`
			PingResult int    `json:"value"`
			PingType   string `json:"ping_type"`
		}
		err = json.Unmarshal(message, &reqBody)
		if err != nil {
			conn.WriteJSON(gin.H{"status": "error", "error": "Invalid ping result format"})
			return
		}
		if err := ingestPingResult(uuid, reqBody.PingTaskID, reqBody.PingResult); err != nil {
			conn.WriteJSON(gin.H{"status": "error", "error": "Failed to save ping result"})
		}
	default:
		logger.Warnf("client-api", "Unknown message type: %s", msgType.Type)
		conn.WriteJSON(gin.H{"status": "error", "error": "Unknown message type"})
	}
}

func clientUUIDFromContext(c *gin.Context) (string, bool) {
	if v, ok := c.Get("client_uuid"); ok {
		if uuid, ok := v.(string); ok && uuid != "" {
			return uuid, true
		}
	}
	token := c.Query("token")
	if token == "" {
		return "", false
	}
	uuid, err := clients.GetClientUUIDByToken(token)
	return uuid, err == nil && uuid != ""
}
