package plugin

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"
	"github.com/komari-monitor/komari/web/connection"
)

type workerWSTransport struct {
	*net.UnixConn
	onClose func(int, string) error
	onPing  func(string) error
	onPong  func(string) error
	writeMu sync.Mutex
}

func (s *workerWSTransport) netConnection() net.Conn                    { return s.UnixConn }
func (s *workerWSTransport) SetCloseHandler(fn func(int, string) error) { s.onClose = fn }
func (s *workerWSTransport) SetPingHandler(fn func(string) error)       { s.onPing = fn }
func (s *workerWSTransport) SetPongHandler(fn func(string) error)       { s.onPong = fn }

func (s *workerWSTransport) ReadMessage() (int, []byte, error) {
	kind, data, err := readWorkerWSMessage(s.UnixConn)
	if err == nil && kind == websocket.PingMessage && s.onPing != nil {
		_ = s.onPing(string(data))
	}
	if err == nil && kind == websocket.PongMessage && s.onPong != nil {
		_ = s.onPong(string(data))
	}
	if err == nil && kind == websocket.CloseMessage {
		code, reason, closeErr := parseWorkerWSClose(data)
		if closeErr != nil {
			return 0, nil, closeErr
		}
		if s.onClose != nil {
			_ = s.onClose(code, reason)
		}
		return 0, nil, &websocket.CloseError{Code: code, Text: reason}
	}
	return kind, data, err
}

func (s *workerWSTransport) WriteMessage(kind int, data []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return writeWorkerWSMessage(s.UnixConn, kind, data)
}

func (s *workerWSTransport) WriteControl(kind int, data []byte, deadline time.Time) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.SetWriteDeadline(deadline); err != nil {
		return err
	}
	err := writeWorkerWSMessage(s.UnixConn, kind, data)
	return errors.Join(err, s.SetWriteDeadline(time.Time{}))
}

type workerHostUpgrade struct {
	mu       sync.Mutex
	captured net.Conn
	socket   *connection.SafeConn
	aborted  bool
}

func (u *workerHostUpgrade) captureConn(conn net.Conn) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.aborted {
		_ = conn.Close()
		return
	}
	u.captured = conn
}

func (u *workerHostUpgrade) attach(socket *connection.SafeConn) bool {
	u.mu.Lock()
	if u.aborted {
		u.mu.Unlock()
		go func() { _ = socket.Close() }()
		return false
	}
	u.socket = socket
	u.mu.Unlock()
	return true
}

func (u *workerHostUpgrade) abort() {
	u.mu.Lock()
	u.aborted = true
	captured, socket := u.captured, u.socket
	u.captured, u.socket = nil, nil
	u.mu.Unlock()
	if captured != nil {
		_ = captured.Close()
	}
	if socket != nil {
		go func() { _ = socket.Close() }()
	}
}

func relayWorkerUpgrade(ctx context.Context, conn *net.UnixConn, state *routeResponse) error {
	socket := &workerHostUpgrade{}
	defer socket.abort()
	stop := context.AfterFunc(ctx, socket.abort)
	defer stop()
	result := make(chan error, 1)
	upgrade := &routeUpgrade{ws: socket, complete: func(err error) { result <- err }}
	state.mu.Lock()
	if state.sealed || state.ended || state.upgrade != nil {
		state.mu.Unlock()
		return context.Canceled
	}
	state.upgrade = upgrade
	state.mu.Unlock()
	state.upgrades <- upgrade
	select {
	case err := <-result:
		if err != nil {
			return writeWorkerFrame(conn, "WebSocket upgrade failed", 4096)
		}
	case <-ctx.Done():
		return ctx.Err()
	}
	socket.mu.Lock()
	client := socket.socket
	socket.mu.Unlock()
	if client == nil {
		return context.Canceled
	}
	client.SetReadLimit(maxWSFrameBytes)
	client.SetCloseHandler(func(int, string) error { return nil })
	client.SetPongHandler(func(appData string) error {
		if err := writeWorkerWSWithTimeout(conn, websocket.PongMessage, []byte(appData), routeWSWriteTimeout); err != nil {
			_ = conn.Close()
			return err
		}
		return nil
	})
	client.SetPingHandler(func(appData string) error {
		if err := writeWorkerWSWithTimeout(conn, websocket.PingMessage, []byte(appData), routeWSWriteTimeout); err != nil {
			_ = conn.Close()
			return err
		}
		return nil
	})
	if err := writeWorkerFrame(conn, "", 4096); err != nil {
		return err
	}
	go func() {
		for {
			kind, data, err := client.ReadMessage()
			if err != nil {
				var closing *websocket.CloseError
				if !errors.As(err, &closing) || closing.Code == websocket.CloseAbnormalClosure ||
					conn.SetReadDeadline(time.Now().Add(routeWSCloseTimeout)) != nil ||
					conn.SetWriteDeadline(time.Now().Add(routeWSCloseTimeout)) != nil ||
					writeWorkerWSMessage(conn, websocket.CloseMessage, websocket.FormatCloseMessage(closing.Code, closing.Text)) != nil {
					_ = conn.Close()
				}
				return
			}
			if err := writeWorkerWSWithTimeout(conn, kind, data, routeWSWriteTimeout); err != nil {
				_ = conn.Close()
				return
			}
		}
	}()
	wroteClose := false
	for {
		kind, data, err := readWorkerWSMessage(conn)
		if err != nil {
			if wroteClose && errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		deadline := time.Now().Add(routeWSWriteTimeout)
		switch kind {
		case websocket.CloseMessage:
			if _, _, err = parseWorkerWSClose(data); err != nil || wroteClose {
				return errors.New("invalid plugin WebSocket close frame")
			}
			wroteClose = true
			err = client.WriteControl(kind, data, deadline)
			_ = conn.SetReadDeadline(time.Now().Add(routeWSCloseTimeout))
		case websocket.PingMessage, websocket.PongMessage:
			if wroteClose || len(data) > 125 {
				return errors.New("invalid plugin WebSocket control frame")
			}
			err = client.WriteControl(kind, data, deadline)
		case websocket.TextMessage, websocket.BinaryMessage:
			if wroteClose || (kind == websocket.TextMessage && !utf8.Valid(data)) {
				return errors.New("invalid plugin WebSocket data frame")
			}
			if err = client.SetWriteDeadline(deadline); err == nil {
				err = client.WriteMessage(kind, data)
			}
		default:
			return errors.New("invalid plugin WebSocket frame type")
		}
		if err != nil {
			return err
		}
	}
}

func readWorkerWSMessage(conn net.Conn) (int, []byte, error) {
	var kind [1]byte
	if _, err := io.ReadFull(conn, kind[:]); err != nil {
		return 0, nil, err
	}
	limit := maxWSFrameBytes
	if kind[0] == websocket.CloseMessage || kind[0] == websocket.PingMessage || kind[0] == websocket.PongMessage {
		limit = 125
	}
	data, err := readWorkerBytes(conn, limit)
	return int(kind[0]), data, err
}

func writeWorkerWSMessage(conn *net.UnixConn, kind int, data []byte) error {
	if _, err := conn.Write([]byte{byte(kind)}); err != nil {
		return err
	}
	return writeWorkerBytes(conn, data, maxWSFrameBytes)
}

func writeWorkerWSWithTimeout(conn *net.UnixConn, kind int, data []byte, timeout time.Duration) error {
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	err := writeWorkerWSMessage(conn, kind, data)
	return errors.Join(err, conn.SetWriteDeadline(time.Time{}))
}

func parseWorkerWSClose(data []byte) (int, string, error) {
	if len(data) == 0 {
		return websocket.CloseNoStatusReceived, "", nil
	}
	if len(data) < 2 || len(data) > 125 || !utf8.Valid(data[2:]) {
		return 0, "", errors.New("invalid WebSocket close frame")
	}
	code := int(binary.BigEndian.Uint16(data))
	switch {
	case code >= 1000 && code <= 1003, code >= 1007 && code <= 1014, code >= 3000 && code <= 4999:
		return code, string(data[2:]), nil
	default:
		return 0, "", errors.New("invalid WebSocket close code")
	}
}
