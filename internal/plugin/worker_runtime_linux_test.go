package plugin

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/stretchr/testify/require"
)

func useWorkerExecutable(t *testing.T) {
	t.Helper()
	if executable := os.Getenv("KOMARI_TEST_PLUGIN_WORKER_BIN"); executable != "" {
		previous := workerExecutable
		workerExecutable = func() (string, error) { return executable, nil }
		t.Cleanup(func() { workerExecutable = previous })
	}
}

func TestManagedWorkerStreamsAndExit(t *testing.T) {
	if os.Getenv("KOMARI_TEST_PLUGIN_SANDBOX") != "1" {
		t.Skip("requires a Linux host with Bubblewrap and user namespaces")
	}
	useWorkerExecutable(t)
	withTempDataDir(t)
	global.worker = true
	engine := gin.New()
	Init(engine)
	zipPath := writePluginZip(t, map[string]string{
		"komari-plugin.json": `{"name":"Worker","short":"worker-demo","version":"1.0.0","permissions":{"allowRoutes":true,"allowHooks":true}}`,
		"script.js": `
			const server = require("server");
			function load() {
				server.registerRPC("plugin:worker-demo:ping", () => "pong");
				server.hook("request", "POST /worker-body", req => {
					req.body = req.body + "hook";
				});
				server.route("POST", "/worker-body", (req, res) => {
					res.statusCode = 201;
					res.setHeader("X-Worker", "ok");
					res.streaming = true;
					res.write(req.body);
					res.end("tail");
				});
				server.route("GET", "/worker-ws", async (req, res) => {
					const ws = await req.upgradeWebSocket();
					ws.onmessage = event => ws.send(event.data);
				});
			}
		`,
	})
	_, err := InstallZip(zipPath)
	require.NoError(t, err)
	require.NoError(t, SetEnabled("worker-demo", true, true), "%s", GetLogs("worker-demo"))
	handler := WrapHandler(engine)
	largerThanControlFrame := strings.Repeat("x", maxWorkerControlFrame+1)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/worker-body", strings.NewReader(largerThanControlFrame)))
	require.Equal(t, http.StatusCreated, recorder.Code)
	require.Equal(t, "ok", recorder.Header().Get("X-Worker"))
	body, err := io.ReadAll(recorder.Result().Body)
	require.NoError(t, err)
	require.True(t, string(body) == largerThanControlFrame+"hooktail")
	server := httptest.NewServer(handler)
	defer server.Close()
	client, _, err := websocket.DefaultDialer.DialContext(t.Context(), "ws"+strings.TrimPrefix(server.URL, "http")+"/worker-ws", nil)
	require.NoError(t, err)
	defer client.Close()
	require.NoError(t, client.SetReadDeadline(time.Now().Add(5*time.Second)))
	require.NoError(t, client.WriteMessage(websocket.BinaryMessage, []byte(largerThanControlFrame)))
	kind, message, err := client.ReadMessage()
	require.NoError(t, err)
	require.Equal(t, websocket.BinaryMessage, kind)
	require.True(t, string(message) == largerThanControlFrame)
	require.NoError(t, client.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "done"), time.Now().Add(time.Second)))
	_, _, err = client.ReadMessage()
	require.True(t, websocket.IsCloseError(err, websocket.CloseNormalClosure), "%v", err)
	runtime := global.instanceFor("worker-demo").runtime.(*managedPluginWorker)
	require.True(t, rpc.HasMethod("plugin:worker-demo:ping"))
	runtime.process.cancel()
	require.Eventually(t, func() bool {
		info := List()[0]
		return !info.Running && !info.Enabled && strings.Contains(info.LastError, "plugin Worker")
	}, 5*time.Second, 10*time.Millisecond)
	require.False(t, rpc.HasMethod("plugin:worker-demo:ping"))
	require.NoDirExists(t, runtime.dir)
	recorder = httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPost, "/worker-body", nil))
	require.Equal(t, http.StatusNotFound, recorder.Code)
}

func TestWorkerControlCancelsRemoteWork(t *testing.T) {
	panelRead, workerWrite := io.Pipe()
	workerRead, panelWrite := io.Pipe()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started, stopped := make(chan struct{}), make(chan struct{})
	_ = startWorkerControl(ctx, workerRead, workerWrite, func(ctx context.Context, _ *workerControl, _ string, _ json.RawMessage) (any, error) {
		close(started)
		<-ctx.Done()
		close(stopped)
		return nil, ctx.Err()
	})
	panel := startWorkerControl(ctx, panelRead, panelWrite, nil)
	callCtx, stop := context.WithCancel(ctx)
	defer stop()
	result := make(chan error, 1)
	go func() { result <- panel.call(callCtx, "worker.wait", nil, nil) }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("remote call did not start")
	}
	stop()
	require.ErrorIs(t, <-result, context.Canceled)
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("remote call did not stop")
	}
}

func TestWorkerControlPropagatesLongDeadlineAndDropsQueuedLogs(t *testing.T) {
	panelRead, workerWrite := io.Pipe()
	workerRead, panelWrite := io.Pipe()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	worker := startWorkerControl(ctx, workerRead, workerWrite, func(ctx context.Context, _ *workerControl, _ string, _ json.RawMessage) (any, error) {
		deadline, _ := ctx.Deadline()
		return deadline, nil
	})
	panel := startWorkerControl(ctx, panelRead, panelWrite, nil)
	callCtx, stop := context.WithTimeout(ctx, 90*time.Second)
	defer stop()
	console := workerConsole{worker}
	for range 512 {
		n, err := console.Write([]byte("plugin output"))
		require.NoError(t, err)
		require.Equal(t, len("plugin output"), n)
	}
	var deadline time.Time
	require.NoError(t, panel.call(callCtx, "deadline", nil, &deadline))
	want, _ := callCtx.Deadline()
	require.True(t, want.Equal(deadline))
	require.NoError(t, panel.ctx.Err())
}
