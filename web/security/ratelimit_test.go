package security

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestRateLimitControllerCanBeToggled(t *testing.T) {
	gin.SetMode(gin.TestMode)
	controller := NewRateLimitController(false)
	router := gin.New()
	router.Use(controller.Middleware())
	router.GET("/api/test", func(c *gin.Context) { c.Status(http.StatusNoContent) })

	for i := 0; i < 30; i++ {
		request := httptest.NewRequest(http.MethodGet, "/api/test", nil)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusNoContent {
			t.Fatalf("disabled limiter rejected request %d with %d", i, response.Code)
		}
	}
}

func TestRateLimitControllerAllowsPacedDashboardReads(t *testing.T) {
	controller := NewRateLimitController(true)
	now := time.Now()
	for i := 0; i < 30; i++ {
		if allowed, _ := controller.allow("history:user", historyReadRate, historyReadBurst, now.Add(time.Duration(i)*time.Second/historyReadRate)); !allowed {
			t.Fatalf("normal dashboard burst was limited at request %d", i+1)
		}
	}
}

func TestRateLimitControllerRejectsSustainedHistoryStorm(t *testing.T) {
	controller := NewRateLimitController(true)
	now := time.Now()
	for i := 0; i < historyReadBurst; i++ {
		if allowed, _ := controller.allow("history:user", historyReadRate, historyReadBurst, now); !allowed {
			t.Fatalf("history burst was limited too early at request %d", i+1)
		}
	}
	if allowed, _ := controller.allow("history:user", historyReadRate, historyReadBurst, now); allowed {
		t.Fatal("sustained history storm was not limited")
	}
}

func TestRateLimitBucketTableStaysBounded(t *testing.T) {
	controller := NewRateLimitController(true)
	now := time.Now()
	// Distinct keys arriving faster than the idle age is the shape a spoofable
	// client address produces. An earlier revision only deleted entries idle
	// for rateLimitCleanupAge, so none of these were evictable and the table
	// grew without bound while every request paid an O(n) scan.
	for i := 0; i < rateLimitMaxEntries*3; i++ {
		controller.allow(fmt.Sprintf("read:%d", i), 40, 160, now)
	}
	controller.mu.Lock()
	size := len(controller.buckets)
	controller.mu.Unlock()
	if size > rateLimitMaxEntries {
		t.Fatalf("bucket table grew to %d entries, above the %d bound", size, rateLimitMaxEntries)
	}
}

func TestRateLimitEvictionKeepsIncomingKeyAccounted(t *testing.T) {
	controller := NewRateLimitController(true)
	now := time.Now()
	for i := 0; i < rateLimitMaxEntries; i++ {
		controller.allow(fmt.Sprintf("read:filler-%d", i), 40, 160, now)
	}
	// Eviction must never drop the bucket the current request is charging, or a
	// caller could stay unlimited by keeping the table full.
	const key = "login:victim"
	for i := 0; i < 5; i++ {
		if allowed, _ := controller.allow(key, 0.2, 5, now); !allowed {
			t.Fatalf("login burst was limited at request %d", i+1)
		}
	}
	if allowed, _ := controller.allow(key, 0.2, 5, now); allowed {
		t.Fatal("login budget was not enforced while the table was full")
	}
}

func TestRateLimitIdleBucketsAreSwept(t *testing.T) {
	controller := NewRateLimitController(true)
	start := time.Now()
	for i := 0; i < rateLimitMaxEntries; i++ {
		controller.allow(fmt.Sprintf("read:%d", i), 40, 160, start)
	}
	// Once the entries age past the idle window, a later request sweeps them
	// rather than merely shedding one at a time.
	controller.allow("read:new", 40, 160, start.Add(rateLimitCleanupAge+time.Minute))
	controller.mu.Lock()
	size := len(controller.buckets)
	controller.mu.Unlock()
	if size > 2 {
		t.Fatalf("idle sweep left %d entries", size)
	}
}

func TestRateLimitDisabledDoesNotAccumulateBuckets(t *testing.T) {
	controller := NewRateLimitController(false)
	now := time.Now()
	for i := 0; i < 100; i++ {
		if allowed, _ := controller.allow(fmt.Sprintf("read:%d", i), 40, 160, now); !allowed {
			t.Fatal("disabled limiter rejected a request")
		}
	}
	controller.mu.Lock()
	size := len(controller.buckets)
	controller.mu.Unlock()
	if size != 0 {
		t.Fatalf("disabled limiter retained %d buckets", size)
	}
}

func TestRateLimitBucketsRefillOverTime(t *testing.T) {
	controller := NewRateLimitController(true)
	now := time.Now()
	for i := 0; i < 5; i++ {
		controller.allow("login:user", 0.2, 5, now)
	}
	if allowed, _ := controller.allow("login:user", 0.2, 5, now); allowed {
		t.Fatal("login budget was not exhausted")
	}
	// 0.2 tokens per second means a whole token after five.
	if allowed, _ := controller.allow("login:user", 0.2, 5, now.Add(6*time.Second)); !allowed {
		t.Fatal("login bucket did not refill")
	}
}

func TestRetryAfterMatchesBucketRefillRate(t *testing.T) {
	controller := NewRateLimitController(true)
	now := time.Now()
	for i := 0; i < 5; i++ {
		controller.allow("login:user", 0.2, 5, now)
	}
	_, retryAfter := controller.allow("login:user", 0.2, 5, now)
	// A blanket one second would send a well-behaved client back four times
	// too early on the login budget, and each premature attempt is another 4xx
	// for a log-driven banning layer to count.
	if retryAfter < 4*time.Second {
		t.Fatalf("Retry-After of %v is shorter than the 5s the login bucket needs", retryAfter)
	}
	if retryAfter > 10*time.Second {
		t.Fatalf("Retry-After of %v overstates the login bucket refill", retryAfter)
	}
}

func TestRetryAfterForHandlesDegenerateRate(t *testing.T) {
	// A zero or negative rate would divide by zero; the helper must still
	// return a usable positive delay.
	if got := retryAfterFor(0, 0); got < time.Second {
		t.Fatalf("retryAfterFor with a zero rate returned %v", got)
	}
	if got := retryAfterFor(0.5, -1); got < time.Second {
		t.Fatalf("retryAfterFor with a negative rate returned %v", got)
	}
}

func TestRateLimitMiddlewareServesHonestRetryAfterHeader(t *testing.T) {
	gin.SetMode(gin.TestMode)
	controller := NewRateLimitController(true)
	router := gin.New()
	router.Use(controller.Middleware())
	// With no identity middleware the login budget keys on the client address,
	// which is the case that matters: an unauthenticated login flood.
	router.POST("/api/login", func(c *gin.Context) { c.Status(http.StatusOK) })

	var lastCode int
	var retryAfter string
	for i := 0; i < 8; i++ {
		request := httptest.NewRequest(http.MethodPost, "/api/login", nil)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		lastCode = response.Code
		retryAfter = response.Header().Get("Retry-After")
	}
	if lastCode != http.StatusTooManyRequests {
		t.Fatalf("login flood ended with status %d, want 429", lastCode)
	}
	seconds, err := strconv.Atoi(retryAfter)
	if err != nil {
		t.Fatalf("Retry-After %q is not an integer count of seconds: %v", retryAfter, err)
	}
	if seconds < 2 {
		t.Fatalf("Retry-After of %ds understates the login bucket refill", seconds)
	}
}

func TestPasskeyBeginDoesNotSpendCompleteOrPasswordBudget(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(NewRateLimitController(false).Middleware())
	const begin = "/komari.credential.v1.PasskeyLoginService/BeginPasskeyLogin"
	const complete = "/komari.credential.v1.PasskeyLoginService/CompletePasskeyLogin"
	const password = "/komari.credential.v1.PasswordLoginService/BeginPasswordLogin"
	for _, path := range []string{begin, complete, password} {
		router.POST(path, func(c *gin.Context) { c.Status(http.StatusNoContent) })
	}
	post := func(path string) int {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		return rec.Code
	}
	for range 5 {
		if status := post(begin); status != http.StatusNoContent {
			t.Fatalf("unexpected begin status %d", status)
		}
	}
	if status := post(begin); status != http.StatusTooManyRequests {
		t.Fatalf("begin should be throttled, got %d", status)
	}
	for _, path := range []string{complete, password} {
		if status := post(path); status != http.StatusNoContent {
			t.Fatalf("%s shared the saturated begin budget, got %d", path, status)
		}
	}
}

func TestRateLimitBoundsStreamOpeningsButSkipsPreflight(t *testing.T) {
	gin.SetMode(gin.TestMode)
	controller := NewRateLimitController(true)
	router := gin.New()
	router.Use(controller.Middleware())
	handler := func(c *gin.Context) { c.Status(http.StatusNoContent) }
	router.GET("/komari.agent.v1.AgentEventService/SubscribeEvents", handler)
	router.OPTIONS("/api/anything", handler)

	// Only new HTTP openings spend tokens. Once opened, stream frames never
	// re-enter middleware, but an unauthenticated reconnect storm is bounded.
	for i := 0; i < 100; i++ {
		request := httptest.NewRequest(http.MethodGet, "/komari.agent.v1.AgentEventService/SubscribeEvents", nil)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if i < 20 && response.Code != http.StatusNoContent {
			t.Fatalf("long-lived request %d was limited with %d", i, response.Code)
		}
		if i == 99 && response.Code != http.StatusTooManyRequests {
			t.Fatal("stream opening storm bypassed the limiter")
		}
	}
	for i := 0; i < 300; i++ {
		request := httptest.NewRequest(http.MethodOptions, "/api/anything", nil)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusNoContent {
			t.Fatalf("preflight %d was limited with %d", i, response.Code)
		}
	}
}

func TestRateLimitIgnoresNonAPIPaths(t *testing.T) {
	gin.SetMode(gin.TestMode)
	controller := NewRateLimitController(true)
	router := gin.New()
	router.Use(controller.Middleware())
	router.GET("/assets/app.js", func(c *gin.Context) { c.Status(http.StatusNoContent) })
	for i := 0; i < 300; i++ {
		request := httptest.NewRequest(http.MethodGet, "/assets/app.js", nil)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusNoContent {
			t.Fatalf("static asset request %d was limited with %d", i, response.Code)
		}
	}
}

func TestAgentIngestBudgetToleratesDefaultReportInterval(t *testing.T) {
	controller := NewRateLimitController(true)
	now := time.Now()
	// The Agent's default report cadence is one submission every three seconds.
	// A whole hour of it must not come near the ingest budget, or enabling the
	// switch would knock healthy Agents offline.
	for i := 0; i < 1200; i++ {
		at := now.Add(time.Duration(i) * 3 * time.Second)
		if allowed, _ := controller.allow("ingest:client:node-a", 20, 40, at); !allowed {
			t.Fatalf("healthy agent reporting was limited at submission %d", i+1)
		}
	}
}

func TestRateLimitKeysSeparatePrincipals(t *testing.T) {
	gin.SetMode(gin.TestMode)
	controller := NewRateLimitController(true)

	newContext := func(path string, setup func(*gin.Context)) *gin.Context {
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = httptest.NewRequest(http.MethodGet, path, nil)
		if setup != nil {
			setup(c)
		}
		return c
	}

	agentKey, agentRate, _ := controller.keyAndBudget(newContext("/komari.report.v1.AgentReportService/SubmitReport", func(c *gin.Context) {
		c.Set("role", "client")
		c.Set("client_uuid", "node-a")
	}))
	if agentKey != "ingest:client:node-a" {
		t.Fatalf("agent key = %q", agentKey)
	}
	if agentRate != 20 {
		t.Fatalf("agent rate = %v", agentRate)
	}

	userKey, _, _ := controller.keyAndBudget(newContext("/komari.metrics.v1.MetricsService/QueryMetrics", func(c *gin.Context) {
		c.Set("uuid", "user-1")
	}))
	if userKey != "history:user:user-1" {
		t.Fatalf("user history key = %q", userKey)
	}

	// The placeholder UUID stands for an API key call and must not collapse
	// every such caller into one shared bucket keyed on a fake identity.
	apiKeyContext := newContext("/api/admin/client/list", func(c *gin.Context) {
		c.Set("uuid", "00000000-0000-0000-0000-000000000000")
	})
	apiKey, _, _ := controller.keyAndBudget(apiKeyContext)
	if apiKey == "read:user:00000000-0000-0000-0000-000000000000" {
		t.Fatal("placeholder UUID was used as a bucket identity")
	}

	loginKey, loginRate, loginBurst := controller.keyAndBudget(newContext("/api/login", nil))
	if loginRate != 0.2 || loginBurst != 5 {
		t.Fatalf("login budget = %v/%v", loginRate, loginBurst)
	}
	if got := "login:"; len(loginKey) < len(got) || loginKey[:len(got)] != got {
		t.Fatalf("login key = %q", loginKey)
	}
}

func TestRateLimitIPv6AggregationAndCeremonyLanes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	controller := NewRateLimitController(false)
	router := gin.New()
	router.Use(controller.Middleware())
	paths := []string{
		"/api/login",
		"/api/bind/ticket",
		"/api/admin/2fa/enable",
		"/share",
		"/api/mjpeg_live",
		"/api/preview/client/1/file/download",
	}
	for _, p := range paths {
		router.POST(p, func(c *gin.Context) { c.Status(http.StatusNoContent) })
		router.GET(p, func(c *gin.Context) { c.Status(http.StatusNoContent) })
	}

	// Rotating addresses within the same IPv6 /64 share one login bucket.
	for i := 1; i <= 5; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/login", nil)
		req.RemoteAddr = fmt.Sprintf("[2001:db8:1:2::%d]:12345", i)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("login attempt %d got %d, want 204", i, rec.Code)
		}
	}
	req6 := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	req6.RemoteAddr = "[2001:db8:1:2::6]:12345"
	rec6 := httptest.NewRecorder()
	router.ServeHTTP(rec6, req6)
	if rec6.Code != http.StatusTooManyRequests {
		t.Fatalf("6th login from same /64 got %d, want 429", rec6.Code)
	}

	// Always-on lanes enforce limits independently even when RateLimitEnabled=false.
	for _, tc := range []struct {
		method string
		path   string
		burst  int
	}{
		{http.MethodPost, "/api/bind/ticket", 5},
		{http.MethodPost, "/api/admin/2fa/enable", 10},
		{http.MethodGet, "/share", 10},
		{http.MethodGet, "/api/mjpeg_live", 5},
		{http.MethodGet, "/api/preview/client/1/file/download", 30},
	} {
		for i := 0; i < tc.burst; i++ {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			req.RemoteAddr = "198.51.100.10:12345"
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("%s %s attempt %d got %d, want 204", tc.method, tc.path, i+1, rec.Code)
			}
		}
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.RemoteAddr = "198.51.100.10:12345"
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("%s %s past burst got %d, want 429", tc.method, tc.path, rec.Code)
		}
	}
}

func TestRateLimitNeverEvictsActivePenalizedBuckets(t *testing.T) {
	controller := NewRateLimitController(true)
	now := time.Now()
	for i := 0; i < rateLimitMaxEntries; i++ {
		if ok, _ := controller.allow(fmt.Sprintf("penalized:%d", i), 0.1, 1, now); !ok {
			t.Fatalf("entry %d should pass first request", i)
		}
	}
	// Every bucket now has 0 tokens (actively penalized). A new key must fail closed
	// without evicting any existing penalized bucket.
	if ok, _ := controller.allow("attacker:new", 0.1, 1, now); ok {
		t.Fatal("new key bypassed full penalized table")
	}
	if ok, _ := controller.allow("penalized:0", 0.1, 1, now); ok {
		t.Fatal("existing penalized bucket was evicted")
	}
}
