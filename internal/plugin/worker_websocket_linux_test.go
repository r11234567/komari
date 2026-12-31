//go:build linux

package plugin

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/komari-monitor/komari/web/connection"
	"github.com/stretchr/testify/require"
)

func unixSocketPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	require.NoError(t, err)
	f1 := os.NewFile(uintptr(fds[0]), "host-ws")
	f2 := os.NewFile(uintptr(fds[1]), "worker-ws")
	c1, err := net.FileConn(f1)
	_ = f1.Close()
	require.NoError(t, err)
	c2, err := net.FileConn(f2)
	_ = f2.Close()
	require.NoError(t, err)
	u1, ok := c1.(*net.UnixConn)
	require.True(t, ok)
	u2, ok := c2.(*net.UnixConn)
	require.True(t, ok)
	t.Cleanup(func() {
		_ = u1.Close()
		_ = u2.Close()
	})
	return u1, u2
}

func startRelayFixture(t *testing.T, ctx context.Context, hostConn *net.UnixConn) (*httptest.Server, chan error) {
	t.Helper()
	state := &routeResponse{
		upgrades: make(chan *routeUpgrade, 1),
		done:     make(chan struct{}),
		abortCh:  make(chan struct{}),
	}
	relayErr := make(chan error, 1)
	go func() {
		relayErr <- relayWorkerUpgrade(ctx, hostConn, state)
	}()

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := <-state.upgrades
		raw, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			up.complete(err)
			return
		}
		sc := connection.NewSafeConn(raw)
		if !up.ws.attach(sc) {
			up.complete(context.Canceled)
			return
		}
		up.complete(nil)
	}))
	t.Cleanup(server.Close)
	return server, relayErr
}

func waitWorkerReady(t *testing.T, workerConn *net.UnixConn) {
	t.Helper()
	var ack string
	require.NoError(t, readWorkerFrame(workerConn, &ack, 4096))
	require.Empty(t, ack)
}

func TestRelayWorkerUpgradeKeepaliveAndControlFrames(t *testing.T) {
	prevPing := routeWSPingPeriod
	prevPong := routeWSPongWait
	routeWSPingPeriod = 25 * time.Millisecond
	routeWSPongWait = 90 * time.Millisecond
	t.Cleanup(func() {
		routeWSPingPeriod = prevPing
		routeWSPongWait = prevPong
	})

	t.Run("idle keepalive ping pong and client ping echo", func(t *testing.T) {
		hostConn, workerConn := unixSocketPair(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		server, relayErr := startRelayFixture(t, ctx, hostConn)

		client, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
		require.NoError(t, err)
		defer client.Close()

		var clientPings atomic.Int32
		client.SetPingHandler(func(appData string) error {
			clientPings.Add(1)
			return client.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(time.Second))
		})
		pongCh := make(chan string, 2)
		client.SetPongHandler(func(appData string) error {
			pongCh <- appData
			return nil
		})

		waitWorkerReady(t, workerConn)

		ws := &routeWebSocket{
			state: routeWSClosed,
			wake:  make(chan struct{}, 1),
			done:  make(chan struct{}),
		}
		require.True(t, ws.attachTransport(&workerWSTransport{UnixConn: workerConn}))
		go ws.writePump()
		go ws.readPump()

		readDone := make(chan error, 1)
		go func() {
			for {
				if _, _, rerr := client.ReadMessage(); rerr != nil {
					readDone <- rerr
					return
				}
			}
		}()

		// Remain idle for > 2.5 * routeWSPongWait; worker pings + client pongs must keep the WS alive.
		time.Sleep(240 * time.Millisecond)
		select {
		case <-ws.done:
			t.Fatalf("worker WebSocket closed prematurely during idle keepalive: %+v", ws.result)
		default:
		}
		require.GreaterOrEqual(t, clientPings.Load(), int32(2), "expected at least 2 Ping frames relayed to client")

		// Client Ping must be forwarded to worker and answered with Pong.
		require.NoError(t, client.WriteControl(websocket.PingMessage, []byte("probe-ping"), time.Now().Add(time.Second)))
		select {
		case got := <-pongCh:
			require.Equal(t, "probe-ping", got)
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for Pong reply relayed from worker")
		}

		// Clean Close handshake must terminate without relay error.
		require.NoError(t, client.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, "bye"),
			time.Now().Add(time.Second),
		))
		select {
		case err := <-readDone:
			require.True(t, websocket.IsCloseError(err, websocket.CloseNormalClosure), "unexpected close err: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("client did not finish close handshake")
		}
		select {
		case <-ws.done:
		case <-time.After(2 * time.Second):
			t.Fatal("worker WebSocket did not close after handshake")
		}
		select {
		case err := <-relayErr:
			require.NoError(t, err, "clean close handshake must not return EOF error")
		case <-time.After(2 * time.Second):
			t.Fatal("relayWorkerUpgrade did not exit cleanly after close handshake")
		}
		cancel()
	})

	t.Run("silent client times out on worker pong wait", func(t *testing.T) {
		hostConn, workerConn := unixSocketPair(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		server, _ := startRelayFixture(t, ctx, hostConn)

		client, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
		require.NoError(t, err)
		defer client.Close()
		// Swallow pings without replying with Pong.
		client.SetPingHandler(func(string) error { return nil })

		waitWorkerReady(t, workerConn)

		ws := &routeWebSocket{
			state: routeWSClosed,
			wake:  make(chan struct{}, 1),
			done:  make(chan struct{}),
		}
		require.True(t, ws.attachTransport(&workerWSTransport{UnixConn: workerConn}))
		go ws.writePump()
		go ws.readPump()

		go func() {
			for {
				if _, _, rerr := client.ReadMessage(); rerr != nil {
					return
				}
			}
		}()

		select {
		case <-ws.done:
			require.NotEmpty(t, ws.result.message)
		case <-time.After(2 * time.Second):
			ws.abort()
			t.Fatal("worker WebSocket did not close on silent peer pong timeout")
		}
	})

	t.Run("rejects invalid frame type and oversized control frame", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			kind    int
			data    []byte
			wantErr string
		}{
			{name: "unknown frame type", kind: 99, wantErr: "invalid plugin WebSocket frame type"},
			{name: "oversized ping", kind: websocket.PingMessage, data: make([]byte, 126), wantErr: "plugin stream body exceeds its limit"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				hostConn, workerConn := unixSocketPair(t)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				server, relayErr := startRelayFixture(t, ctx, hostConn)

				client, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http"), nil)
				require.NoError(t, err)
				defer client.Close()
				waitWorkerReady(t, workerConn)

				// The relay can close immediately after reading an oversized length.
				// Queue the whole fixture in one write so its payload cannot race
				// that close, and require the precise protocol rejection below.
				frame := binary.BigEndian.AppendUint32([]byte{byte(tc.kind)}, uint32(len(tc.data)))
				frame = append(frame, tc.data...)
				n, err := workerConn.Write(frame)
				require.NoError(t, err)
				require.Equal(t, len(frame), n)
				select {
				case err := <-relayErr:
					require.EqualError(t, err, tc.wantErr)
				case <-time.After(2 * time.Second):
					t.Fatalf("relayWorkerUpgrade did not reject %s", tc.name)
				}
			})
		}
	})
}

func TestWriteWorkerWSWithTimeoutFailsFastOnStalledPeer(t *testing.T) {
	hostConn, _ := unixSocketPair(t)
	// Fill the Unix socket send buffer with a stalled reader so write blocks and hits timeout.
	payload := make([]byte, 256<<10)
	start := time.Now()
	var writeErr error
	for range 64 {
		if err := writeWorkerWSWithTimeout(hostConn, websocket.BinaryMessage, payload, 80*time.Millisecond); err != nil {
			writeErr = err
			break
		}
	}
	require.Error(t, writeErr, "expected write timeout on stalled Unix socket peer")
	require.Less(t, time.Since(start), 2*time.Second)
}
