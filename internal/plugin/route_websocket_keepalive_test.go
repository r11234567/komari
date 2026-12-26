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

type streamingPongWSTransport struct {
	netConn net.Conn
	pings   atomic.Int32
	writes  atomic.Int32
	onPong  func(string) error
	onPing  func(string) error
	onClose func(int, string) error
}

func (s *streamingPongWSTransport) netConnection() net.Conn                    { return s.netConn }
func (s *streamingPongWSTransport) SetCloseHandler(fn func(int, string) error) { s.onClose = fn }
func (s *streamingPongWSTransport) SetPingHandler(fn func(string) error)       { s.onPing = fn }
func (s *streamingPongWSTransport) SetPongHandler(fn func(string) error)       { s.onPong = fn }
func (s *streamingPongWSTransport) SetReadDeadline(d time.Time) error {
	return s.netConn.SetReadDeadline(d)
}
func (s *streamingPongWSTransport) SetWriteDeadline(d time.Time) error {
	return s.netConn.SetWriteDeadline(d)
}
func (s *streamingPongWSTransport) Close() error { return s.netConn.Close() }
func (s *streamingPongWSTransport) WriteMessage(int, []byte) error {
	s.writes.Add(1)
	time.Sleep(time.Millisecond)
	return nil
}
func (s *streamingPongWSTransport) WriteControl(kind int, _ []byte, _ time.Time) error {
	if kind == websocket.PingMessage {
		s.pings.Add(1)
		if s.onPong != nil {
			_ = s.onPong("")
		}
	}
	return nil
}
func (s *streamingPongWSTransport) ReadMessage() (int, []byte, error) {
	buf := make([]byte, 1)
	_, err := s.netConn.Read(buf)
	if err != nil {
		return 0, nil, err
	}
	return websocket.TextMessage, buf, nil
}

func TestRouteWebSocketSendsPingUnderContinuousStreaming(t *testing.T) {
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
	transport := &streamingPongWSTransport{netConn: c1}
	ws := &routeWebSocket{
		state: routeWSClosed,
		wake:  make(chan struct{}, 1),
		done:  make(chan struct{}),
	}
	ws.attachTransport(transport)

	go ws.writePump()
	go ws.readPump()

	stopProducer := make(chan struct{})
	producerDone := make(chan struct{})
	go func() {
		defer close(producerDone)
		for {
			select {
			case <-stopProducer:
				return
			case <-ws.done:
				return
			default:
			}
			ws.mu.Lock()
			if !ws.finished && len(ws.queue) < 4 {
				ws.queue = append(ws.queue, routeWSFrame{kind: websocket.TextMessage, data: []byte("tick")})
				ws.queuedCount++
				ws.queuedBytes += 4
			}
			ws.mu.Unlock()
			ws.signal()
			time.Sleep(time.Millisecond)
		}
	}()

	time.Sleep(220 * time.Millisecond)
	close(stopProducer)
	<-producerDone

	select {
	case <-ws.done:
		t.Fatalf("connection closed unexpectedly under continuous streaming (pings=%d writes=%d msg=%q)", transport.pings.Load(), transport.writes.Load(), ws.result.message)
	default:
	}
	if transport.pings.Load() < 2 {
		t.Fatalf("expected at least 2 Ping frames during continuous streaming, got %d", transport.pings.Load())
	}
	if transport.writes.Load() == 0 {
		t.Fatal("expected outbound data frames to be written during test")
	}

	ws.abort()
	select {
	case <-ws.done:
	case <-time.After(time.Second):
		t.Fatal("routeWebSocket did not exit after abort")
	}
}
