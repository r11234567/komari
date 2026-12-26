package connection

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

// ConnInfo describes one WebSocket connection passed to interceptor
// callbacks. ID matches the owning SafeConn.
type ConnInfo struct {
	ID         int64
	Path       string
	RemoteIP   string
	UserAgent  string
	ClientUUID string
}

// FrameInterceptor is the optional hook chain around WebSocket connections
// and frames. The provider is wired once at startup by internal/server (the
// plugin manager); a nil interceptor leaves every connection untouched.
type FrameInterceptor interface {
	// OnConnect runs right after the upgrade. A denied connection is closed
	// by the caller; plugins bear the consequences of rejecting endpoints
	// such as /api/rpc2.
	OnConnect(info *ConnInfo) (deny bool, reason string)
	// OnMessage inspects one inbound frame; OnSend one outbound frame. They
	// return the possibly replaced payload and whether the frame is dropped.
	OnMessage(info *ConnInfo, frameType int, data []byte) (newType int, newData []byte, drop bool)
	OnSend(info *ConnInfo, frameType int, data []byte) (newType int, newData []byte, drop bool)
	// OnClose notifies that the connection ended.
	OnClose(info *ConnInfo)
}

// frameInterceptor is the process-wide WebSocket hook provider.
var frameInterceptor FrameInterceptor

// SetFrameInterceptor wires the plugin hook chain into every WebSocket
// connection. It must be called once at startup, before connections arrive.
func SetFrameInterceptor(i FrameInterceptor) { frameInterceptor = i }

// Interceptor returns the process-wide frame interceptor, or nil when no
// provider is wired.
func Interceptor() FrameInterceptor { return frameInterceptor }

// errTooManyDroppedFrames fails the read loop after a plugin dropped too many
// frames in a row, so a connection on a fully filtered endpoint cannot spin
// forever.
var errTooManyDroppedFrames = errors.New("too many frames dropped by plugin hooks")

// maxConsecutiveDroppedFrames bounds the internal re-read loop.
const maxConsecutiveDroppedFrames = 16

// writeDeadline caps every frame write so a half-open peer (sleeping laptop,
// dead reverse proxy) cannot block a writer goroutine forever on a full TCP
// send buffer.
const writeDeadline = 10 * time.Second

// SafeConn wraps a websocket connection with a mutex so concurrent writes
// cannot interleave frames, and funnels every frame through the optional
// plugin interceptor when one is attached.
type SafeConn struct {
	conn *websocket.Conn
	mu   sync.Mutex
	ID   int64

	// closeOnce / closeDone decouple Close from the write mutex: closing the
	// underlying socket must never wait for a writer blocked on a half-open
	// connection, otherwise a stuck write would deadlock every cleanup path.
	closeOnce sync.Once
	closeDone chan struct{}

	// hookMu only protects the interceptor attachment, never socket I/O.
	hookMu      sync.Mutex
	interceptor FrameInterceptor
	info        *ConnInfo
}

var (
	nextConnID  atomic.Int64
	activeMu    sync.Mutex
	activeConns = make(map[*SafeConn]struct{})
)

func NewSafeConn(conn *websocket.Conn) *SafeConn {
	sc := &SafeConn{
		conn:      conn,
		mu:        sync.Mutex{},
		ID:        time.Now().UnixNano() + nextConnID.Add(1),
		closeDone: make(chan struct{}),
	}
	activeMu.Lock()
	activeConns[sc] = struct{}{}
	activeMu.Unlock()
	return sc
}

// CloseAll actively closes all live upgraded WebSocket connections so server
// shutdown does not leave hijacked connections open indefinitely.
func CloseAll() {
	activeMu.Lock()
	conns := make([]*SafeConn, 0, len(activeConns))
	for sc := range activeConns {
		conns = append(conns, sc)
	}
	activeMu.Unlock()

	deadline := time.Now().Add(500 * time.Millisecond)
	closeMsg := websocket.FormatCloseMessage(websocket.CloseGoingAway, "server shutting down")
	for _, sc := range conns {
		_ = sc.WriteControl(websocket.CloseMessage, closeMsg, deadline)
		_ = sc.Close()
	}
}

// SetInterceptor attaches the hook provider and the connection identity. It
// must be called before any frame is read or written.
func (sc *SafeConn) SetInterceptor(info *ConnInfo, interceptor FrameInterceptor) {
	sc.hookMu.Lock()
	defer sc.hookMu.Unlock()
	sc.info = info
	sc.interceptor = interceptor
}

func (sc *SafeConn) hookState() (FrameInterceptor, *ConnInfo) {
	sc.hookMu.Lock()
	defer sc.hookMu.Unlock()
	return sc.interceptor, sc.info
}

// readFrame reads one frame and runs the wsMessage hook chain. Frames
// dropped by hooks are transparently skipped, so callers only ever see
// processed frames.
func (sc *SafeConn) readFrame() (int, []byte, error) {
	for dropped := 0; ; {
		messageType, data, err := sc.conn.ReadMessage()
		if err != nil {
			return 0, nil, err
		}
		interceptor, info := sc.hookState()
		if interceptor == nil || info == nil {
			return messageType, data, nil
		}
		newType, newData, drop := interceptor.OnMessage(info, messageType, data)
		if !drop {
			return newType, newData, nil
		}
		if dropped++; dropped >= maxConsecutiveDroppedFrames {
			return 0, nil, errTooManyDroppedFrames
		}
	}
}

// writeFrame runs the wsSend hook chain for data frames then writes one
// frame under sc.mu, preserving wire order and avoiding OnSend invocation
// after Close begins. Every write carries writeDeadline so a half-open peer
// fails fast instead of pinning sc.mu behind an unresponsive socket.
func (sc *SafeConn) writeFrame(messageType int, data []byte) error {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	select {
	case <-sc.closeDone:
		return net.ErrClosed
	default:
	}
	newType, newData := messageType, data
	if messageType == websocket.TextMessage || messageType == websocket.BinaryMessage {
		interceptor, info := sc.hookState()
		if interceptor != nil && info != nil {
			var drop bool
			newType, newData, drop = interceptor.OnSend(info, messageType, data)
			if drop {
				return nil
			}
			// Re-check closeDone in case Close raced while OnSend executed.
			select {
			case <-sc.closeDone:
				return net.ErrClosed
			default:
			}
		}
	}
	return sc.writeFrameLocked(newType, newData)
}

func (sc *SafeConn) writeFrameLocked(messageType int, data []byte) error {
	deadline := time.Now().Add(writeDeadline)
	if err := sc.conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	return sc.conn.WriteMessage(messageType, data)
}

func (sc *SafeConn) WriteMessage(messageType int, data []byte) error {
	return sc.writeFrame(messageType, data)
}

const maxPooledJSONBufCap = 64 * 1024

var jsonBufPool = sync.Pool{
	New: func() any {
		return new(bytes.Buffer)
	},
}

// WriteJSON encodes v then sends it as one text frame through the wsSend
// hook chain.
func (sc *SafeConn) WriteJSON(v interface{}) error {
	buf := jsonBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	err := json.NewEncoder(buf).Encode(v)
	if err == nil {
		err = sc.writeFrame(websocket.TextMessage, buf.Bytes())
	}
	if buf.Cap() <= maxPooledJSONBufCap {
		buf.Reset()
		jsonBufPool.Put(buf)
	}
	return err
}

// Close shuts the underlying socket immediately without waiting for the write
// mutex. A data write blocked in the kernel on a half-open peer must never
// deadlock cleanup: closing the socket interrupts that write, after which the
// writer releases sc.mu on its own. OnClose runs exactly once.
func (sc *SafeConn) Close() error {
	activeMu.Lock()
	delete(activeConns, sc)
	activeMu.Unlock()

	var err error
	var interceptor FrameInterceptor
	var info *ConnInfo
	sc.closeOnce.Do(func() {
		close(sc.closeDone)
		sc.hookMu.Lock()
		interceptor, info = sc.interceptor, sc.info
		sc.interceptor = nil // run OnClose exactly once
		sc.hookMu.Unlock()
		err = sc.conn.Close()
	})
	if interceptor != nil && info != nil {
		interceptor.OnClose(info)
	}
	return err
}

func (sc *SafeConn) ReadMessage() (int, []byte, error) {
	return sc.readFrame()
}

func (sc *SafeConn) ReadJSON(v interface{}) error {
	_, data, err := sc.readFrame()
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func (sc *SafeConn) SetReadDeadline(t time.Time) error {
	return sc.conn.SetReadDeadline(t)
}

func (sc *SafeConn) SetWriteDeadline(t time.Time) error {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return sc.conn.SetWriteDeadline(t)
}

func (sc *SafeConn) SetReadLimit(limit int64) {
	sc.conn.SetReadLimit(limit)
}

func (sc *SafeConn) SetPingHandler(handler func(string) error) {
	sc.conn.SetPingHandler(handler)
}

func (sc *SafeConn) SetPongHandler(handler func(string) error) {
	sc.conn.SetPongHandler(handler)
}

// WriteControl sends a control frame (Ping/Pong/Close) directly without
// invoking plugin wsSend hooks, avoiding control-frame payload corruption or
// heartbeat deadline exhaustion. gorilla serializes control-frame writes through
// its own channel lock independently of the data writer state, so this path
// neither takes sc.mu nor spawns a helper goroutine.
func (sc *SafeConn) WriteControl(messageType int, data []byte, deadline time.Time) error {
	select {
	case <-sc.closeDone:
		return net.ErrClosed
	default:
	}
	if deadline.IsZero() {
		deadline = time.Now().Add(writeDeadline)
	}
	return sc.conn.WriteControl(messageType, data, deadline)
}

func (sc *SafeConn) GetConn() *websocket.Conn {
	return sc.conn
}

// SetCloseHandler forwards to the underlying connection (used by the
// terminal sessions to clean up on close).
func (sc *SafeConn) SetCloseHandler(h func(code int, text string) error) {
	sc.conn.SetCloseHandler(h)
}
