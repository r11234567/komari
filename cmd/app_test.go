package cmd

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/internal/testagenttls"
	"github.com/komari-monitor/komari/pkg/config"
	installweb "github.com/komari-monitor/komari/web/install"
	"github.com/r11234567/komari-proto/agenttransport"
	enrollmentconnect "github.com/r11234567/komari-proto/gen/go/komari/enrollment/v1/enrollmentv1connect"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestShutdownPropagatesCleanupErrorsAndGivesEachCleanupItsOwnContext(t *testing.T) {
	app := NewApp()
	checkpointError := errors.New("checkpoint failed")
	var earlier context.Context
	app.addCleanup("database", func(ctx context.Context) error {
		if earlier == nil || earlier.Err() == nil || ctx.Err() != nil {
			t.Fatal("database cleanup did not receive a fresh context")
		}
		return checkpointError
	})
	app.addCleanup("other", func(ctx context.Context) error {
		earlier = ctx
		return nil
	})
	if err := app.Shutdown(); !errors.Is(err, checkpointError) {
		t.Fatalf("shutdown error = %v", err)
	}
}

func TestFirstRunInstallRedirect(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(firstRunInstallRedirect())
	router.Any("/*path", func(c *gin.Context) {
		c.Status(http.StatusNoContent)
	})

	tests := []struct {
		name         string
		method       string
		path         string
		wantStatus   int
		wantLocation string
	}{
		{name: "root", method: http.MethodGet, path: "/", wantStatus: http.StatusTemporaryRedirect, wantLocation: installweb.PagePath},
		{name: "public route", method: http.MethodGet, path: "/instance/example", wantStatus: http.StatusTemporaryRedirect, wantLocation: installweb.PagePath},
		{name: "admin route", method: http.MethodGet, path: "/admin", wantStatus: http.StatusTemporaryRedirect, wantLocation: installweb.PagePath},
		{name: "install page", method: http.MethodGet, path: installweb.PagePath, wantStatus: http.StatusNoContent},
		{name: "install API", method: http.MethodGet, path: installweb.APIPath + "/status", wantStatus: http.StatusNoContent},
		{name: "system asset", method: http.MethodGet, path: "/system-assets/assets/entry.js", wantStatus: http.StatusNoContent},
		{name: "favicon", method: http.MethodGet, path: "/favicon.ico", wantStatus: http.StatusNoContent},
		{name: "non GET request", method: http.MethodPost, path: "/", wantStatus: http.StatusNoContent},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(tt.method, tt.path, nil)
			router.ServeHTTP(recorder, request)
			if recorder.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", recorder.Code, tt.wantStatus)
			}
			if location := recorder.Header().Get("Location"); location != tt.wantLocation {
				t.Fatalf("Location = %q, want %q", location, tt.wantLocation)
			}
		})
	}
}

func TestNormalizeMetricStorageSettingsOverridesLegacyValues(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:normalize-metric-settings?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open config database: %v", err)
	}
	config.SetDb(db)
	if err := config.SetMany(map[string]any{
		config.LowResourceModeKey:                true,
		metricstore.MetricDownsamplingEnabledKey: false,
		"metric_retention_days":                  37,
	}); err != nil {
		t.Fatalf("seed legacy settings: %v", err)
	}
	if err := normalizeMetricStorageSettings(); err != nil {
		t.Fatalf("normalize storage settings: %v", err)
	}
	lowResource, err := config.GetAs[bool](config.LowResourceModeKey)
	if err != nil || lowResource {
		t.Fatalf("low resource mode = %t, err %v; want false", lowResource, err)
	}
	downsampling, err := config.GetAs[bool](metricstore.MetricDownsamplingEnabledKey)
	if err != nil || downsampling {
		t.Fatalf("downsampling = %t, err %v; want preserved false", downsampling, err)
	}
	retention, err := config.GetAs[int]("metric_retention_days")
	if err != nil || retention != 37 {
		t.Fatalf("retention = %d, err %v; want preserved value 37", retention, err)
	}
}

func TestMetricCompactCycleStateConcurrentAddAndReset(t *testing.T) {
	const workers = 64
	wantErr := errors.New("compact step failed")
	var state metricCompactCycleState
	var group sync.WaitGroup
	for i := 0; i < workers; i++ {
		group.Add(1)
		go func(failed bool) {
			defer group.Done()
			var err error
			if failed {
				err = wantErr
			}
			state.add(1, err)
		}(i%2 == 0)
	}
	group.Wait()

	written, err := state.finish()
	if written != workers {
		t.Fatalf("cycle buckets = %d, want %d", written, workers)
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("cycle error = %v, want joined compact error", err)
	}
	if written, err := state.finish(); written != 0 || err != nil {
		t.Fatalf("reset cycle = buckets %d, err %v; want zero state", written, err)
	}
}

func TestSplitListenersStartServeAndShutdownWithoutPortLeak(t *testing.T) {
	testListeners(t, false, false)
}

func TestPostQuantumListenerStartsIsolatedAndShutsDown(t *testing.T) {
	testListeners(t, true, false)
}

func TestSavedDashboardIsolationStartsSeparateListeners(t *testing.T) {
	testListeners(t, false, true)
}

func testListeners(t *testing.T, postQuantum, useSavedConfig bool) {
	if os.Getenv("KOMARI_TEST_SPLIT_LISTENERS") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Dir = t.TempDir()
		cmd.Env = append(os.Environ(), "KOMARI_TEST_SPLIT_LISTENERS=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("split listener subprocess failed: %v\n%s", err, out)
		}
		return
	}

	gin.SetMode(gin.TestMode)

	origListen, origPanel, origPanelOrigin, origPublicOrigin, origDBFile, origDBType := flags.Listen, flags.PanelListen, flags.PanelOrigin, flags.PublicOrigin, flags.DatabaseFile, flags.DatabaseType
	t.Cleanup(func() {
		flags.Listen, flags.PanelListen, flags.PanelOrigin, flags.PublicOrigin, flags.DatabaseFile, flags.DatabaseType = origListen, origPanel, origPanelOrigin, origPublicOrigin, origDBFile, origDBType
	})

	flags.DatabaseType = "sqlite"
	flags.DatabaseFile = "./data/komari.db"
	flags.Listen = "127.0.0.1:0"
	publicOrigin, panelOrigin := "https://status.example.com", "https://panel.example.com"
	if useSavedConfig {
		for _, key := range []string{"KOMARI_PANEL_LISTEN", "KOMARI_PANEL_ORIGIN", "KOMARI_PUBLIC_ORIGIN"} {
			t.Setenv(key, "")
		}
		flags.PublicOrigin, flags.PanelOrigin, flags.PanelListen = "", "", ""
		reservation, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		panelAddr := reservation.Addr().String()
		require.NoError(t, reservation.Close())
		require.NoError(t, os.MkdirAll("data", 0o700))
		db, err := gorm.Open(sqlite.Open(flags.DatabaseFile), &gorm.Config{})
		require.NoError(t, err)
		config.SetDb(db)
		require.NoError(t, config.Set(config.DashboardIsolationKey, flags.DashboardIsolation{
			PanelListen: panelAddr, PanelOrigin: panelOrigin, PublicOrigin: publicOrigin,
		}))
		pool, err := db.DB()
		require.NoError(t, err)
		require.NoError(t, pool.Close())
	} else {
		flags.PanelListen = "127.0.0.1:0"
		flags.PublicOrigin, flags.PanelOrigin = publicOrigin, panelOrigin
	}
	var agentAddr, caFile string
	if postQuantum {
		reservation, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		agentAddr = reservation.Addr().String()
		require.NoError(t, reservation.Close())
		certFile, keyFile, ca := testagenttls.Make(t)
		caFile = ca
		t.Setenv("KOMARI_AGENT_PQ_LISTEN", agentAddr)
		t.Setenv("KOMARI_AGENT_PQ_CERT", certFile)
		t.Setenv("KOMARI_AGENT_PQ_KEY", keyFile)
		t.Setenv("KOMARI_AGENT_PQ_ALLOW_LEGACY", "")
	}

	app := NewApp()
	if err := app.Bootstrap(); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}
	app.settings.CorsOriginCheckEnabled = false
	require.Equal(t, publicOrigin, flags.EffectivePublicOrigin())
	require.Equal(t, panelOrigin, flags.EffectivePanelOrigin())
	app.settings.CorsAllowedOrigins = publicOrigin
	if err := app.BuildRouter(); err != nil {
		_ = app.Shutdown()
		t.Fatalf("BuildRouter: %v", err)
	}
	app.expiryOnce.Do(app.startExpiryWorkers)

	for _, check := range []struct {
		origin string
		status int
	}{
		{publicOrigin, http.StatusForbidden},
		{panelOrigin, http.StatusNoContent},
	} {
		request := httptest.NewRequest(http.MethodOptions, panelOrigin+"/api/login", nil)
		request.Header.Set("Origin", check.origin)
		request.Header.Set("Access-Control-Request-Method", http.MethodPost)
		request.Header.Set("Access-Control-Request-Headers", "Content-Type")
		response := httptest.NewRecorder()
		app.panelEngine.ServeHTTP(response, request)
		if response.Code != check.status {
			_ = app.Shutdown()
			t.Fatalf("Panel preflight from %s = %d, want %d", check.origin, response.Code, check.status)
		}
	}

	runErr := make(chan error, 1)
	go func() {
		runErr <- app.Run()
	}()

	var pubAddr, panAddr string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		pubAddr = app.PublicAddr()
		panAddr = app.PanelAddr()
		if pubAddr != "" && panAddr != "" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if pubAddr == "" || panAddr == "" || pubAddr == panAddr {
		_ = app.Shutdown()
		t.Fatalf("listeners failed to bind distinct addresses: public=%q panel=%q", pubAddr, panAddr)
	}

	client := &http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	if postQuantum {
		agentOrigin := "https://" + agentAddr
		agentClient, err := agenttransport.NewClient(client, agentOrigin, caFile)
		require.NoError(t, err)
		probe := func(client *http.Client, origin string) *http.Response {
			t.Helper()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin+"/ping", nil)
			require.NoError(t, err)
			req.Header.Set("X-Komari-Agent-Nonce-For", "post-quantum-fixture")
			response, err := client.Do(req)
			require.NoError(t, err)
			response.Body.Close()
			return response
		}
		health := probe(agentClient, agentOrigin)
		require.Equal(t, http.StatusOK, health.StatusCode)
		require.NotEmpty(t, health.Header.Get("DPoP-Nonce"))
		require.Equal(t, tls.VersionTLS13, int(health.TLS.Version))
		require.Equal(t, tls.X25519MLKEM768, health.TLS.CurveID)
		require.Equal(t, "h2", health.TLS.NegotiatedProtocol)
		require.Empty(t, probe(client, "http://"+panAddr).Header.Get("DPoP-Nonce"))
		require.Empty(t, probe(client, "http://"+pubAddr).Header.Get("DPoP-Nonce"))
		for _, url := range []string{
			"http://" + pubAddr + enrollmentconnect.EnrollmentServiceBeginEnrollmentProcedure,
			"http://" + panAddr + enrollmentconnect.EnrollmentServiceBeginEnrollmentProcedure,
		} {
			response, err := client.Post(url, "application/json", nil)
			require.NoError(t, err)
			response.Body.Close()
			require.Equal(t, http.StatusNotFound, response.StatusCode)
		}
		agentClient.CloseIdleConnections()
	}

	// Public listener serves /ping (200) and rejects /admin and /api/admin/* (404).
	resp, err := client.Get("http://" + pubAddr + "/ping")
	if err != nil || resp.StatusCode != http.StatusOK {
		_ = app.Shutdown()
		t.Fatalf("public /ping = %v, err=%v", resp, err)
	}
	_ = resp.Body.Close()

	for _, path := range []string{"/admin", "/api/admin/settings/", "/api/admin/diagnostics/storage"} {
		resp, err = client.Get("http://" + pubAddr + path)
		if err != nil || resp.StatusCode != http.StatusNotFound {
			_ = app.Shutdown()
			t.Fatalf("public %s = %v, err=%v; want 404", path, resp, err)
		}
		_ = resp.Body.Close()
	}

	// Panel listener serves /admin (200) and rejects /api/rpc2 and /themes/* (404).
	resp, err = client.Get("http://" + panAddr + "/admin")
	if err != nil || resp.StatusCode != http.StatusOK {
		_ = app.Shutdown()
		t.Fatalf("panel /admin = %v, err=%v; want 200", resp, err)
	}
	_ = resp.Body.Close()

	for _, path := range []string{"/api/rpc2", "/themes/default/komari-theme.json"} {
		resp, err = client.Get("http://" + panAddr + path)
		if err != nil || resp.StatusCode != http.StatusNotFound {
			_ = app.Shutdown()
			t.Fatalf("panel %s = %v, err=%v; want 404", path, resp, err)
		}
		_ = resp.Body.Close()
	}

	// Establish live upgraded WebSocket connections on /api/rpc2 and /api/clients
	// to prove Shutdown actively closes hijacked WebSocket connections too.
	wsHeaders := http.Header{
		"Origin":            []string{publicOrigin},
		"X-Forwarded-Host":  []string{"status.example.com"},
		"X-Forwarded-Proto": []string{"https"},
	}
	rpcWS, _, err := websocket.DefaultDialer.Dial("ws://"+pubAddr+"/api/rpc2", wsHeaders)
	if err != nil {
		_ = app.Shutdown()
		t.Fatalf("dial /api/rpc2 websocket: %v", err)
	}
	defer rpcWS.Close()
	if err := rpcWS.WriteMessage(websocket.TextMessage, []byte(`{"jsonrpc":"2.0","id":1,"method":"rpc.ping"}`)); err != nil {
		_ = app.Shutdown()
		t.Fatalf("write /api/rpc2 websocket: %v", err)
	}
	if _, _, err := rpcWS.ReadMessage(); err != nil {
		_ = app.Shutdown()
		t.Fatalf("read /api/rpc2 websocket: %v", err)
	}

	clientsWS, _, err := websocket.DefaultDialer.Dial("ws://"+pubAddr+"/api/clients", wsHeaders)
	if err != nil {
		_ = app.Shutdown()
		t.Fatalf("dial /api/clients websocket: %v", err)
	}
	defer clientsWS.Close()
	if err := clientsWS.WriteMessage(websocket.TextMessage, []byte("get")); err != nil {
		_ = app.Shutdown()
		t.Fatalf("write /api/clients websocket: %v", err)
	}
	if _, _, err := clientsWS.ReadMessage(); err != nil {
		_ = app.Shutdown()
		t.Fatalf("read /api/clients websocket: %v", err)
	}
	client.CloseIdleConnections()

	// Deliver SIGTERM to trigger Run's signal-driven graceful Shutdown path,
	// and assert active WebSocket connections receive an explicit close/EOF
	// rather than a read deadline timeout.
	if proc, err := os.FindProcess(os.Getpid()); err != nil || proc.Signal(syscall.SIGTERM) != nil {
		app.sigCh <- syscall.SIGTERM
	}
	for name, ws := range map[string]*websocket.Conn{"/api/rpc2": rpcWS, "/api/clients": clientsWS} {
		_ = ws.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, _, err := ws.ReadMessage()
		if err == nil {
			t.Fatalf("upgraded websocket %s remained open after SIGTERM Shutdown", name)
		}
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			t.Fatalf("upgraded websocket %s timed out instead of closing on SIGTERM Shutdown: %v", name, err)
		}
	}
	select {
	case err := <-runErr:
		if err != nil {
			t.Fatalf("Run returned error after SIGTERM Shutdown: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("Run did not exit after SIGTERM Shutdown")
	}

	for _, addr := range []string{pubAddr, panAddr, agentAddr} {
		if addr == "" {
			continue
		}
		rebind, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("socket %s remained bound after Shutdown: %v", addr, err)
		}
		_ = rebind.Close()
	}
}

func TestUpgradeCorsControllerIsolatesSplitPanelMode(t *testing.T) {
	gin.SetMode(gin.TestMode)
	origListen, origPanel, origPanelOrigin, origPublicOrigin := flags.Listen, flags.PanelListen, flags.PanelOrigin, flags.PublicOrigin
	t.Cleanup(func() {
		flags.Listen, flags.PanelListen, flags.PanelOrigin, flags.PublicOrigin = origListen, origPanel, origPanelOrigin, origPublicOrigin
	})

	flags.Listen = "127.0.0.1:0"
	flags.PanelListen = "127.0.0.1:0"
	flags.PublicOrigin = "https://public.example"
	flags.PanelOrigin = "https://panel.example"

	app := NewApp()
	app.settings = &config.Settings{
		CorsOriginCheckEnabled: false,
		CorsAllowedOrigins:     "https://public.example",
	}

	r := gin.New()
	r.Use(app.newUpgradeCorsController().Middleware())
	r.GET("/api/upgrade", func(c *gin.Context) { c.Status(http.StatusOK) })

	for _, tc := range []struct {
		origin string
		want   int
		acao   string
	}{
		{origin: "https://public.example", want: http.StatusForbidden},
		{origin: "https://panel.example", want: http.StatusOK, acao: "https://panel.example"},
	} {
		req := httptest.NewRequest(http.MethodGet, "https://panel.example/api/upgrade", nil)
		req.Host = "panel.example"
		req.Header.Set("Origin", tc.origin)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("split-panel origin %q status = %d, want %d", tc.origin, rec.Code, tc.want)
		}
		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != tc.acao {
			t.Fatalf("split-panel origin %q ACAO = %q, want %q", tc.origin, got, tc.acao)
		}
	}

	// Non-split upgrade mode preserves configured CorsAllowedOrigins when enabled.
	flags.PanelListen = ""
	app.settings.CorsOriginCheckEnabled = true
	rSingle := gin.New()
	rSingle.Use(app.newUpgradeCorsController().Middleware())
	rSingle.GET("/api/upgrade", func(c *gin.Context) { c.Status(http.StatusOK) })
	reqPublic := httptest.NewRequest(http.MethodGet, "https://panel.example/api/upgrade", nil)
	reqPublic.Host = "panel.example"
	reqPublic.Header.Set("Origin", "https://public.example")
	recPublic := httptest.NewRecorder()
	rSingle.ServeHTTP(recPublic, reqPublic)
	if recPublic.Code != http.StatusOK {
		t.Fatalf("single-listener upgrade public origin status = %d, want 200", recPublic.Code)
	}
}

func TestSingleListenerHostWhitelistAndPrivilegedCORS(t *testing.T) {
	if os.Getenv("KOMARI_TEST_SINGLE_LISTENER") != "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Dir = t.TempDir()
		cmd.Env = append(os.Environ(), "KOMARI_TEST_SINGLE_LISTENER=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("single listener subprocess failed: %v\n%s", err, out)
		}
		return
	}

	gin.SetMode(gin.TestMode)
	origListen, origPanel, origPanelOrigin, origPublicOrigin, origDBFile, origDBType := flags.Listen, flags.PanelListen, flags.PanelOrigin, flags.PublicOrigin, flags.DatabaseFile, flags.DatabaseType
	t.Cleanup(func() {
		flags.Listen, flags.PanelListen, flags.PanelOrigin, flags.PublicOrigin, flags.DatabaseFile, flags.DatabaseType = origListen, origPanel, origPanelOrigin, origPublicOrigin, origDBFile, origDBType
	})
	flags.DatabaseType = "sqlite"
	flags.DatabaseFile = "./data/komari.db"
	flags.Listen = "127.0.0.1:0"
	flags.PanelListen = ""
	flags.PublicOrigin = "https://panel.example"
	flags.PanelOrigin = ""

	app := NewApp()
	require.NoError(t, app.Bootstrap())
	t.Cleanup(func() { _ = app.Shutdown() })
	app.settings.CorsOriginCheckEnabled = false
	app.settings.CorsAllowedOrigins = "https://evil.example"
	require.NoError(t, app.BuildRouter())

	// Spoofed Host must be rejected with 404 when origin is configured.
	spoofed := httptest.NewRequest(http.MethodGet, "https://evil.example/api/public/info", nil)
	spoofed.Host = "evil.example"
	spoofedRec := httptest.NewRecorder()
	app.engine.ServeHTTP(spoofedRec, spoofed)
	require.Equal(t, http.StatusNotFound, spoofedRec.Code)

	// /ping bypasses Host whitelist for health checks.
	ping := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/ping", nil)
	ping.Host = "127.0.0.1"
	pingRec := httptest.NewRecorder()
	app.engine.ServeHTTP(pingRec, ping)
	require.NotEqual(t, http.StatusNotFound, pingRec.Code)

	// Privileged routes reject foreign Origin even when DB CORS check is disabled.
	for _, path := range []string{"/api/admin/settings/", "/api/login", "/komari.browser.v1.BrowserService/GetPublicInfo"} {
		req := httptest.NewRequest(http.MethodPost, "https://panel.example"+path, nil)
		req.Host = "panel.example"
		req.Header.Set("Origin", "https://evil.example")
		rec := httptest.NewRecorder()
		app.engine.ServeHTTP(rec, req)
		require.Equal(t, http.StatusForbidden, rec.Code, "path=%s", path)
	}
}
