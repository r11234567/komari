package plugin

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const workerStreamSocket = "/stream.sock"
const workerStreamMethod = "worker.stream"
const workerStreamChunk = 64 << 10
const workerStreamLimit = 8

type workerStreamRequest struct {
	Token  string
	Handle uint64
	Kind   string
}

// Each invocation has its own socket. Transfer limits and cancellation on
// one HTTP stream do not stall notification, RPC or lifecycle messages.
type workerStreams struct {
	listener *net.UnixListener
	mu       sync.Mutex
	offers   map[string]chan *net.UnixConn
	slots    chan struct{}
	long     chan struct{}
}

func startWorkerStreams(ctx context.Context, dir string) (*workerStreams, error) {
	path := filepath.Join(dir, "stream.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = listener.Close()
		return nil, err
	}
	s := &workerStreams{
		listener: listener, offers: make(map[string]chan *net.UnixConn),
		slots: make(chan struct{}, workerStreamLimit), long: make(chan struct{}, workerStreamLimit),
	}
	context.AfterFunc(ctx, func() { _ = listener.Close() })
	go s.accept(ctx)
	return s, nil
}

func (s *workerStreams) accept(ctx context.Context) {
	handshakes := make(chan struct{}, workerStreamLimit)
	for {
		conn, err := s.listener.AcceptUnix()
		if err != nil {
			return
		}
		select {
		case handshakes <- struct{}{}:
			go func() {
				defer func() { <-handshakes }()
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stop()
				_ = conn.SetReadDeadline(time.Now().Add(time.Second))
				var token string
				if err := readWorkerFrame(conn, &token, 128); err == nil {
					_ = conn.SetReadDeadline(time.Time{})
					s.mu.Lock()
					offer := s.offers[token]
					delete(s.offers, token)
					if offer != nil {
						offer <- conn
						s.mu.Unlock()
						return
					}
					s.mu.Unlock()
				}
				_ = conn.Close()
			}()
		default:
			_ = conn.Close()
		}
	}
}

func (s *workerStreams) open(ctx context.Context, peer *workerControl, kind string, handle uint64) (*workerInvocationConn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case s.slots <- struct{}{}:
	default:
		return nil, errors.New("plugin worker has too many active streams")
	}
	token := rand.Text()
	offer := make(chan *net.UnixConn, 1)
	s.mu.Lock()
	s.offers[token] = offer
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.offers, token)
		s.mu.Unlock()
		select {
		case unused := <-offer:
			_ = unused.Close()
		default:
		}
	}()
	openCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	err := peer.call(openCtx, workerStreamMethod, workerStreamRequest{Token: token, Handle: handle, Kind: kind}, nil)
	if err != nil {
		<-s.slots
		return nil, err
	}
	select {
	case conn := <-offer:
		result := &workerInvocationConn{UnixConn: conn, slots: s.slots}
		result.stop = context.AfterFunc(peer.ctx, func() { _ = result.UnixConn.Close() })
		return result, nil
	case <-openCtx.Done():
		<-s.slots
		return nil, openCtx.Err()
	case <-peer.ctx.Done():
		<-s.slots
		return nil, errPluginCallbackUnavailable
	}
}

type workerInvocationConn struct {
	*net.UnixConn
	once  sync.Once
	slots chan struct{}
	stop  func() bool
}

// Only the route goroutine transfers and releases its reservation. The
// cancellation watcher closes the underlying socket without changing slots.
func (s *workerStreams) reserveLong(conn *workerInvocationConn) error {
	select {
	case s.long <- struct{}{}:
		<-conn.slots
		conn.slots = s.long
		return nil
	default:
		return errors.New("plugin worker has too many active long streams")
	}
}

func (c *workerInvocationConn) Close() error {
	c.once.Do(func() {
		c.stop()
		_ = c.UnixConn.Close()
		<-c.slots
	})
	return nil
}

func (c *workerCallbacks) openStream(ctx context.Context, data json.RawMessage) error {
	var request workerStreamRequest
	if err := json.Unmarshal(data, &request); err != nil {
		return err
	}
	var run func(context.Context, *net.UnixConn) error
	switch callback := c.get(request.Handle).(type) {
	case pluginRouteCallback:
		if request.Kind == "route" {
			run = func(ctx context.Context, conn *net.UnixConn) error { return serveWorkerRoute(ctx, conn, callback) }
		}
	case pluginHookCallback:
		if request.Kind == "hook" {
			run = func(ctx context.Context, conn *net.UnixConn) error { return serveWorkerHook(ctx, conn, callback) }
		}
	}
	if run == nil {
		return errPluginCallbackUnavailable
	}
	select {
	case c.streams <- struct{}{}:
	default:
		return errors.New("plugin worker has too many active streams")
	}
	dialer := net.Dialer{Timeout: time.Second}
	socket, err := dialer.DialContext(ctx, "unix", workerStreamSocket)
	if err != nil {
		<-c.streams
		return err
	}
	conn := socket.(*net.UnixConn)
	if err := writeWorkerFrame(conn, request.Token, 128); err != nil {
		_ = conn.Close()
		<-c.streams
		return err
	}
	go func() {
		defer func() { <-c.streams }()
		defer conn.Close()
		stop := context.AfterFunc(c.ctx, func() { _ = conn.Close() })
		defer stop()
		if err := run(c.ctx, conn); err != nil && c.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
			fmt.Fprintln(os.Stderr, "[plugin worker]", err)
		}
	}()
	return nil
}

// Worker frames go to the private Unix stream socket. Keeping this boundary
// explicit prevents using the framed writer with an HTTP response writer.
func writeWorkerBytes(w *net.UnixConn, body []byte, limit int) error {
	if len(body) > limit {
		return errors.New("plugin stream body exceeds its limit")
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(body)))
	if _, err := w.Write(size[:]); err != nil {
		return err
	}
	if len(body) == 0 {
		return nil
	}
	_, err := w.Write(body)
	return err
}

func readWorkerBytes(r io.Reader, limit int) ([]byte, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if uint64(n) > uint64(limit) {
		return nil, errors.New("plugin stream body exceeds its limit")
	}
	body := make([]byte, n)
	_, err := io.ReadFull(r, body)
	return body, err
}
