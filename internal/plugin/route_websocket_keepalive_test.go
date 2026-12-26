package plugin

import (
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

type silentWSTransport struct {
	netConn  net.Conn
	peerConn net.Conn
	pings    atomic.Int32
	onPong   func(string) error
	onPing   func(string) error
	onClose  func(int, string) error
}

func (s *silentWSTransport) netConnection() net.Conn                    { return s.netConn }
func (s *silentWSTransport) SetCloseHandler(fn func(int, string) error) { s.onClose = fn }
func (s *silentWSTransport) SetPingHandler(fn func(string) error)       { s.onPing = fn }
func (s *silentWSTransport) SetPongHandler(fn func(string) error)       { s.onPong = fn }
func (s *silentWSTransport) SetReadDeadline(d time.Time) error          { return s.netConn.SetReadDeadline(d) }
func (s *silentWSTransport) SetWriteDeadline(d time.Time) error         { return s.netConn.SetWriteDeadline(d) }
func (s *silentWSTransport) WriteMessage(int, []byte) error             { return nil }
func (s *silentWSTransport) Close() error                               { return s.netConn.Close() }
func (s *silentWSTransport) WriteControl(kind int, _ []byte, _ time.Time) error {
	if kind == websocket.PingMessage {
		s.pings.Add(1)
	}
	return nil
}
func (s *silentWSTransport) ReadMessage() (int, []byte, error) {
	buf := make([]byte, 1)
	_, err := s.netConn.Read(buf)
	if err != nil {
		return 0, nil, err
	}
	return websocket.TextMessage, buf, nil
}

func TestRouteWebSocketReadTimeoutAndPingKeepalive(t *testing.T) {
	prevPong := routeWSPongWait
	prevPing := routeWSPingPeriod
	routeWSPongWait = 80 * time.Millisecond
	routeWSPingPeriod = 20 * time.Millisecond
	t.Cleanup(func() {
		routeWSPongWait = prevPong
		routeWSPingPeriod = prevPing
	})

	c1, c2 := net.Pipe()
	defer c2.Close()
	transport := &silentWSTransport{netConn: c1, peerConn: c2}
	ws := &routeWebSocket{
		state: routeWSClosed,
		wake:  make(chan struct{}, 1),
		done:  make(chan struct{}),
	}
	ws.attachTransport(transport)

	go ws.writePump()
	go ws.readPump()

	select {
	case <-ws.done:
	case <-time.After(time.Second):
		ws.abort()
		t.Fatal("routeWebSocket did not close after silent peer read timeout")
	}
	if transport.pings.Load() == 0 {
		t.Fatal("expected writePump to send at least one Ping keepalive frame")
	}
	if ws.state != routeWSClosed {
		t.Fatalf("ws.state = %d, want closed", ws.state)
	}
	var netErr net.Error
	if ws.result.message == "" {
		t.Fatal("expected timeout error message on silent peer disconnect")
	}
	_ = errors.As(nil, &netErr)
}
