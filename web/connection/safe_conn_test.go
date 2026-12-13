package connection

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func wsEchoServer(t *testing.T) *httptest.Server {
	t.Helper()
	var upgrader websocket.Upgrader
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			mt, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if err := conn.WriteMessage(mt, data); err != nil {
				return
			}
		}
	}))
}

func dialEcho(t *testing.T, server *httptest.Server) *SafeConn {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(server.URL, "http")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial %s: %v", wsURL, err)
	}
	sc := NewSafeConn(conn)
	t.Cleanup(func() { _ = sc.Close() })
	return sc
}

type recordingHook struct {
	onCloseCount atomic.Int32
	dropSend     bool
	sendCount    atomic.Int32
}

func (h *recordingHook) OnConnect(*ConnInfo) (bool, string) { return false, "" }
func (h *recordingHook) OnMessage(_ *ConnInfo, ft int, d []byte) (int, []byte, bool) {
	return ft, d, false
}
func (h *recordingHook) OnSend(_ *ConnInfo, ft int, d []byte) (int, []byte, bool) {
	h.sendCount.Add(1)
	if h.dropSend {
		return ft, d, true
	}
	return ft, d, false
}
func (h *recordingHook) OnClose(*ConnInfo) { h.onCloseCount.Add(1) }

func TestSafeConnCloseDoesNotWaitForWriteLock(t *testing.T) {
	server := wsEchoServer(t)
	defer server.Close()
	sc := dialEcho(t, server)

	sc.mu.Lock()
	closed := make(chan error, 1)
	go func() { closed <- sc.Close() }()
	select {
	case <-closed:
	case <-time.After(time.Second):
		sc.mu.Unlock()
		t.Fatal("Close blocked behind the write mutex")
	}
	sc.mu.Unlock()
}

func nonReadingPeerServer(t *testing.T) *httptest.Server {
	t.Helper()
	var upgrader websocket.Upgrader
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		if tcp, ok := conn.UnderlyingConn().(*net.TCPConn); ok {
			_ = tcp.SetReadBuffer(4096)
		}
		defer conn.Close()
		<-done
	}))
}

func TestSafeConnWriteControlDeadlineAndCloseUnderTCPBackpressure(t *testing.T) {
	server := nonReadingPeerServer(t)
	defer server.Close()
	sc := dialEcho(t, server)
	if tcp, ok := sc.GetConn().UnderlyingConn().(*net.TCPConn); ok {
		_ = tcp.SetWriteBuffer(4096)
	}

	writeDone := make(chan error, 1)
	go func() {
		writeDone <- sc.WriteMessage(websocket.BinaryMessage, make([]byte, 16<<20))
	}()

	time.Sleep(30 * time.Millisecond)
	select {
	case err := <-writeDone:
		t.Fatalf("large frame completed unexpectedly before backpressure check (err=%v)", err)
	default:
	}

	controlStarted := time.Now()
	_ = sc.WriteControl(websocket.PingMessage, nil, time.Now().Add(60*time.Millisecond))
	if elapsed := time.Since(controlStarted); elapsed > 250*time.Millisecond {
		t.Fatalf("WriteControl took %s with a 60ms deadline under TCP backpressure", elapsed)
	}

	select {
	case <-sc.closeDone:
		t.Fatal("connection was closed without an explicit Close")
	default:
	}

	closeStarted := time.Now()
	if err := sc.Close(); err != nil {
		t.Fatalf("Close returned error: %v", err)
	}
	if elapsed := time.Since(closeStarted); elapsed > 150*time.Millisecond {
		t.Fatalf("Close took %s behind a half-open write", elapsed)
	}
	select {
	case <-writeDone:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Close did not interrupt the backpressured data writer")
	}
}

func TestSafeConnOnCloseOnce(t *testing.T) {
	server := wsEchoServer(t)
	defer server.Close()
	sc := dialEcho(t, server)
	hook := &recordingHook{}
	sc.SetInterceptor(&ConnInfo{ID: sc.ID, Path: "/test"}, hook)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = sc.Close()
		}()
	}
	wg.Wait()
	if got := hook.onCloseCount.Load(); got != 1 {
		t.Fatalf("OnClose count = %d, want 1", got)
	}
}

func TestSafeConnWriteControlBypassesOnSendHook(t *testing.T) {
	server := wsEchoServer(t)
	defer server.Close()
	sc := dialEcho(t, server)
	hook := &recordingHook{dropSend: true}
	sc.SetInterceptor(&ConnInfo{ID: sc.ID, Path: "/test"}, hook)

	if err := sc.WriteControl(websocket.PingMessage, []byte("p"), time.Now().Add(time.Second)); err != nil {
		t.Fatalf("WriteControl failed unexpectedly: %v", err)
	}
	if got := hook.sendCount.Load(); got != 0 {
		t.Fatalf("OnSend count for control frame = %d, want 0", got)
	}
	if err := sc.WriteMessage(websocket.TextMessage, []byte("hello")); err != nil {
		t.Fatalf("WriteMessage failed unexpectedly: %v", err)
	}
	if got := hook.sendCount.Load(); got != 1 {
		t.Fatalf("OnSend count for text frame = %d, want 1", got)
	}
}

func TestSafeConnWriteAfterCloseFailsFast(t *testing.T) {
	server := wsEchoServer(t)
	defer server.Close()
	sc := dialEcho(t, server)
	hook := &recordingHook{}
	sc.SetInterceptor(&ConnInfo{ID: sc.ID, Path: "/test"}, hook)

	if err := sc.Close(); err != nil {
		t.Fatalf("Close returned error: %v", err)
	}
	if err := sc.WriteMessage(websocket.TextMessage, []byte("after-close")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WriteMessage after Close = %v, want net.ErrClosed", err)
	}
	if err := sc.WriteControl(websocket.PingMessage, nil, time.Now().Add(time.Second)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WriteControl after Close = %v, want net.ErrClosed", err)
	}
	if got := hook.sendCount.Load(); got != 0 {
		t.Fatalf("OnSend invoked after Close (%d times)", got)
	}
}
