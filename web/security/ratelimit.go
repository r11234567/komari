package security

import (
	"math"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/requestmeta"
)

const (
	// rateLimitMaxEntries bounds the bucket table. Reaching it evicts, rather
	// than merely attempting a sweep: an earlier revision only deleted entries
	// idle for rateLimitCleanupAge, so a flood of distinct keys - which a
	// spoofable client identity makes trivial to produce - grew the table
	// without bound and turned every subsequent request into a full O(n) scan
	// under the shared mutex.
	rateLimitMaxEntries = 4096
	// rateLimitCleanupAge is how long an idle bucket is kept. A bucket at full
	// tokens carries no state worth preserving, so dropping it is equivalent to
	// never having seen the key.
	rateLimitCleanupAge = 10 * time.Minute
	// rateLimitSweepInterval throttles opportunistic sweeps so a table that
	// sits near capacity does not pay a scan on every single request.
	rateLimitSweepInterval = 30 * time.Second

	// A dashboard opens many charts and Ping summaries together. Admission must
	// accommodate that fan-out before cached or coalesced reads reach storage.
	historyReadRate        = 32
	historyReadBurst       = 96
	historyReadPerIdentity = 32
)

type rateLimitBucket struct {
	tokens float64
	seen   time.Time
}

// RateLimitController applies conservative per-principal request budgets. It
// is deliberately disabled by default and can be changed without rebuilding
// the router through the site settings page.
type RateLimitController struct {
	mu            sync.Mutex
	enabled       bool
	buckets       map[string]rateLimitBucket
	lastSweep     time.Time
	historyActive map[string]int
	historyTotal  int
	ceremonies    *RateLimitController
}

func NewRateLimitController(enabled bool) *RateLimitController {
	return &RateLimitController{
		enabled:    enabled,
		buckets:    make(map[string]rateLimitBucket),
		ceremonies: &RateLimitController{enabled: true, buckets: make(map[string]rateLimitBucket)},
	}
}

func (ctrl *RateLimitController) Update(event config.ConfigEvent) bool {
	changed, enabled := config.IsChangedT[bool](event, config.RateLimitEnabledKey)
	if !changed {
		return false
	}
	ctrl.mu.Lock()
	ctrl.enabled = enabled
	if !enabled {
		ctrl.buckets = make(map[string]rateLimitBucket)
	}
	ctrl.mu.Unlock()
	return true
}

// allow consumes one token from key's bucket and reports whether the request
// may proceed. When it returns false, the second value is how long the caller
// should wait before the next token is available.
func (ctrl *RateLimitController) allow(key string, rate, burst float64, now time.Time) (bool, time.Duration) {
	ctrl.mu.Lock()
	defer ctrl.mu.Unlock()
	if !ctrl.enabled {
		return true, 0
	}
	ctrl.evictLocked(key, now)
	bucket := ctrl.buckets[key]
	if bucket.seen.IsZero() {
		bucket.tokens = burst
	} else {
		bucket.tokens += now.Sub(bucket.seen).Seconds() * rate
		if bucket.tokens > burst {
			bucket.tokens = burst
		}
	}
	bucket.seen = now
	if bucket.tokens < 1 {
		ctrl.buckets[key] = bucket
		return false, retryAfterFor(bucket.tokens, rate)
	}
	bucket.tokens--
	ctrl.buckets[key] = bucket
	return true, 0
}

// retryAfterFor reports how long until the bucket holds a whole token. Serving
// a blanket one second would tell a caller throttled by the login budget - one
// token every five seconds - to come back four times too early, so a
// well-behaved client would generate four extra rejections per real attempt and
// inflate the 4xx rate that any log-driven banning layer counts.
func retryAfterFor(tokens, rate float64) time.Duration {
	if rate <= 0 {
		return time.Second
	}
	missing := 1 - tokens
	if missing <= 0 {
		return time.Second
	}
	seconds := math.Ceil(missing / rate)
	if seconds < 1 {
		seconds = 1
	}
	return time.Duration(seconds) * time.Second
}

// evictLocked keeps the bucket table bounded. It first sweeps idle entries, at
// most every rateLimitSweepInterval, and if the table is still full it drops an
// arbitrary entry so admission never depends on the table having room.
//
// Dropping a bucket only ever forgives a caller; it cannot manufacture a
// rejection for anyone. incoming is spared so a request cannot evict the very
// bucket it is about to charge.
func (ctrl *RateLimitController) evictLocked(incoming string, now time.Time) {
	if len(ctrl.buckets) < rateLimitMaxEntries {
		return
	}
	if now.Sub(ctrl.lastSweep) >= rateLimitSweepInterval {
		ctrl.lastSweep = now
		for key, bucket := range ctrl.buckets {
			if now.Sub(bucket.seen) > rateLimitCleanupAge {
				delete(ctrl.buckets, key)
			}
		}
	}
	// Every bucket is fresh: shed regardless, so the table cannot grow past its
	// bound and drag an O(n) scan onto each request under the shared mutex.
	for len(ctrl.buckets) >= rateLimitMaxEntries {
		evicted := false
		for key := range ctrl.buckets {
			if key == incoming {
				continue
			}
			delete(ctrl.buckets, key)
			evicted = true
			break
		}
		if !evicted {
			// The table holds only the incoming key. Nothing left to shed.
			return
		}
	}
}

func (ctrl *RateLimitController) AllowAgentKeyDiscovery(w http.ResponseWriter, r *http.Request) bool {
	now := time.Now()
	ok, wait := ctrl.allow(requestmeta.ClientIP(r), 4, 16, now)
	if ok {
		ok, wait = ctrl.ceremonies.allow("agent-key-discovery", 64, 128, now)
	}
	if !ok {
		w.Header().Set("Retry-After", strconv.FormatInt(int64(wait/time.Second), 10))
		http.Error(w, "Agent key discovery is rate limited", http.StatusTooManyRequests)
	}
	return ok
}

func (ctrl *RateLimitController) snapshotEnabled() bool {
	ctrl.mu.Lock()
	defer ctrl.mu.Unlock()
	return ctrl.enabled
}

func (ctrl *RateLimitController) Middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Set("komari_request_limiter", ctrl)
		_, _, ceremony := ceremonyBudget(c.Request.URL.Path)
		if (!ctrl.snapshotEnabled() && !ceremony) || !isAPIRequestPath(c.Request.URL.Path) ||
			c.Request.Method == http.MethodOptions {
			c.Next()
			return
		}
		key, rate, burst := ctrl.keyAndBudget(c)
		budget := ctrl
		if ceremony && ctrl.ceremonies != nil {
			budget = ctrl.ceremonies
		}
		allowed, retryAfter := budget.allow(key, rate, burst, time.Now())
		if allowed && isHistoricalReadPath(c.Request.URL.Path) {
			allowed = ctrl.acquireHistory(key)
			if allowed {
				defer ctrl.releaseHistory(key)
			} else {
				retryAfter = 2 * time.Second
			}
		}
		if allowed {
			c.Next()
			return
		}
		c.Header("Retry-After", strconv.Itoa(int(math.Ceil(retryAfter.Seconds()))))
		if strings.HasPrefix(c.Request.URL.Path, "/komari.") {
			AbortRequest(c, http.StatusTooManyRequests, "request rate limit exceeded")
			return
		}
		c.Header("Cache-Control", "no-store")
		c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{
			"code": "resource_exhausted", "message": "request rate limit exceeded", "error": "request rate limit exceeded",
		})
	}
}

// AcquireCompatibilityHistoryRead charges individual legacy RPC messages, so a
// batch or WebSocket cannot turn one HTTP opening into unlimited history work.
// REST adapters already charged by Middleware must not spend the budget twice.
func AcquireCompatibilityHistoryRead(c *gin.Context) (func(), time.Duration) {
	noop := func() {}
	if c == nil || isHistoricalReadPath(c.Request.URL.Path) {
		return noop, 0
	}
	value, exists := c.Get("komari_request_limiter")
	ctrl, ok := value.(*RateLimitController)
	if !exists || !ok || !ctrl.snapshotEnabled() {
		return noop, 0
	}
	key, _, _ := ctrl.keyAndBudget(c)
	_, identity, _ := strings.Cut(key, ":")
	key = "history:" + identity
	if allowed, wait := ctrl.allow(key, historyReadRate, historyReadBurst, time.Now()); !allowed {
		return nil, wait
	}
	if !ctrl.acquireHistory(key) {
		return nil, 2 * time.Second
	}
	return func() { ctrl.releaseHistory(key) }, 0
}

func (ctrl *RateLimitController) keyAndBudget(c *gin.Context) (string, float64, float64) {
	if lane, budget, ok := ceremonyBudget(c.Request.URL.Path); ok {
		return lane + ":" + AuthSourceIP(c), budget[0], budget[1]
	}
	role := c.GetString("role")
	identity := AuthSourceIP(c)
	authenticated := true
	if client := c.GetString("client_uuid"); client != "" {
		identity = "client:" + client
	} else if tokenID := c.GetString("api_token_id"); tokenID != "" {
		identity = "token:" + tokenID
	} else if uuid := c.GetString("uuid"); uuid != "" && uuid != "00000000-0000-0000-0000-000000000000" {
		identity = "user:" + uuid
	} else {
		authenticated = false
	}
	path := c.Request.URL.Path
	// Classify history before Agent ingestion so expensive reads cannot spend
	// or inherit the higher-priority reporting budget.
	if isHistoricalReadPath(path) {
		return "history:" + identity, historyReadRate, historyReadBurst
	}
	if isLongLivedRequest(path) {
		// Charge the HTTP opening once, never individual stream frames. A
		// reconnect storm remains bounded without timing out an active stream.
		if role == "client" {
			return "stream:" + identity, 20, 80
		}
		return "stream:" + identity, 5, 20
	}
	if role == "client" && strings.HasPrefix(path, "/komari.network.v1.NetworkProbeService/") {
		return "probe:" + identity, 100, 400
	}
	if role == "client" && (strings.HasPrefix(path, "/komari.report.") || strings.HasPrefix(path, "/komari.metrics.") || strings.HasPrefix(path, "/api/clients/report") || path == "/api/clients/uploadBasicInfo") {
		return "ingest:" + identity, 20, 40
	}
	if role == "client" {
		return "control:" + identity, 30, 100
	}
	if !authenticated {
		return "read:" + identity, 10, 60
	}
	return "read:" + identity, 40, 160
}

// Exact anonymous procedures have independent, always-on admission lanes.
// A visitor dashboard never pays for enrollment, login or refresh attempts.
func ceremonyBudget(path string) (string, [2]float64, bool) {
	switch path {
	case "/api/login", "/komari.credential.v1.PasswordLoginService/BeginPasswordLogin":
		return "login", [2]float64{0.2, 5}, true
	case "/komari.credential.v1.PasskeyLoginService/BeginPasskeyLogin":
		return "passkey-begin", [2]float64{0.2, 5}, true
	case "/komari.credential.v1.PasskeyLoginService/CompletePasskeyLogin":
		return "passkey-complete", [2]float64{0.2, 5}, true
	case "/komari.credential.v1.PasswordLoginService/BeginLoginVerification", "/komari.credential.v1.PasswordLoginService/CompletePasswordLogin", "/komari.credential.v1.PasswordLoginService/CancelPasswordLogin":
		return "login-ceremony", [2]float64{2, 10}, true
	case "/komari.enrollment.v1.EnrollmentService/BeginEnrollment":
		return "enrollment-begin", [2]float64{2, 20}, true
	case "/komari.enrollment.v1.EnrollmentService/PollEnrollment":
		return "enrollment-poll", [2]float64{20, 80}, true
	case "/komari.enrollment.v1.EnrollmentService/GetTrustBundle":
		return "enrollment-trust", [2]float64{10, 40}, true
	case "/komari.enrollment.v1.EnrollmentService/RefreshCredentials":
		return "enrollment-refresh", [2]float64{20, 80}, true
	default:
		return "", [2]float64{}, false
	}
}

func (ctrl *RateLimitController) acquireHistory(key string) bool {
	ctrl.mu.Lock()
	defer ctrl.mu.Unlock()
	// Bound HTTP work independently of any particular metrics storage engine.
	capacity := max(64, min(256, runtime.GOMAXPROCS(0)*32))
	if ctrl.historyTotal >= capacity || ctrl.historyActive[key] >= historyReadPerIdentity {
		return false
	}
	if ctrl.historyActive == nil {
		ctrl.historyActive = make(map[string]int)
	}
	ctrl.historyActive[key]++
	ctrl.historyTotal++
	return true
}

func (ctrl *RateLimitController) releaseHistory(key string) {
	ctrl.mu.Lock()
	defer ctrl.mu.Unlock()
	ctrl.historyTotal--
	ctrl.historyActive[key]--
	if ctrl.historyActive[key] == 0 {
		delete(ctrl.historyActive, key)
	}
}

func isHistoricalReadPath(path string) bool {
	if path == "/api/records/load" || path == "/api/records/ping" || strings.HasPrefix(path, "/api/recent/") {
		return true
	}
	for _, suffix := range []string{
		"/QueryMetrics", "/GetPingStats", "/GetDashboardCharts",
		"/GetDashboardSummary", "/GetTrafficTrend",
	} {
		if strings.HasSuffix(path, suffix) {
			return true
		}
	}
	return false
}

func isLongLivedRequest(path string) bool {
	for _, suffix := range []string{"/WatchAgentStatus", "/WatchDesiredConfig", "/WatchPrivilegedDelivery", "/WatchMetrics", "/UploadMetrics", "/StreamMetrics", "/WatchExecution", "/WatchSession", "/SubscribeEvents", "/WatchRescueSession", "/AttachSession", "/LeaseSessions", "/LeaseExecution", "/LeaseFileOperations", "/AttachFileOperations", "/LeaseRescueSessions"} {
		if strings.HasSuffix(path, suffix) {
			return true
		}
	}
	return false
}
