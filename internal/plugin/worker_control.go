package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

const maxWorkerControlFrame = 1 << 20
const maxWorkerControlCalls = 32
const defaultWorkerControlTimeout = 5 * time.Minute

type workerControlMessage struct {
	ID       uint64          `json:"id"`
	Method   string          `json:"method,omitempty"`
	Data     json.RawMessage `json:"data,omitempty"`
	Error    string          `json:"error,omitempty"`
	Status   string          `json:"status,omitempty"`
	Cancel   bool            `json:"cancel,omitempty"`
	Deadline time.Time       `json:"deadline,omitzero"`
}

type workerControlHandler func(context.Context, *workerControl, string, json.RawMessage) (any, error)

type workerControl struct {
	ctx    context.Context
	cancel context.CancelFunc
	send   chan workerControlMessage
	logs   chan json.RawMessage
	nextID atomic.Uint64
	mu     sync.Mutex
	calls  map[uint64]chan workerControlMessage
	active map[uint64]context.CancelFunc
}

// Both peers can make a request while handling another one. In particular,
// an initializing worker can register its callbacks before replying to load.
func startWorkerControl(ctx context.Context, in io.ReadCloser, out io.WriteCloser, handler workerControlHandler) *workerControl {
	ctx, cancel := context.WithCancel(ctx)
	peer := &workerControl{
		ctx: ctx, cancel: cancel, send: make(chan workerControlMessage, maxWorkerControlCalls),
		logs:  make(chan json.RawMessage, maxWorkerControlCalls),
		calls: make(map[uint64]chan workerControlMessage), active: make(map[uint64]context.CancelFunc),
	}
	context.AfterFunc(ctx, func() {
		_ = in.Close()
		_ = out.Close()
	})
	go peer.read(in, handler)
	go peer.write(out)
	return peer
}

func (p *workerControl) write(out io.Writer) {
	defer p.cancel()
	for {
		select {
		case <-p.ctx.Done():
			return
		case msg := <-p.send:
			if err := writeWorkerFrame(out, msg, maxWorkerControlFrame); err != nil {
				return
			}
		case data := <-p.logs:
			if err := writeWorkerFrame(out, workerControlMessage{Method: "host.log", Data: data}, maxWorkerControlFrame); err != nil {
				return
			}
		}
	}
}

func (p *workerControl) read(in io.Reader, handler workerControlHandler) {
	defer p.cancel()
	for {
		var msg workerControlMessage
		if err := readWorkerFrame(in, &msg, maxWorkerControlFrame); err != nil {
			return
		}
		if msg.ID == 0 {
			if msg.Method != "host.log" {
				return
			}
			if handler != nil {
				_, _ = handler(p.ctx, p, msg.Method, msg.Data)
			}
			continue
		}
		if msg.Cancel {
			p.mu.Lock()
			cancel := p.active[msg.ID]
			p.mu.Unlock()
			if cancel != nil {
				cancel()
			}
			continue
		}
		if msg.Method == "" {
			p.mu.Lock()
			result := p.calls[msg.ID]
			delete(p.calls, msg.ID)
			p.mu.Unlock()
			if result != nil {
				result <- msg
			}
			continue
		}
		p.mu.Lock()
		if p.active[msg.ID] != nil {
			p.mu.Unlock()
			return
		}
		if len(p.active) >= maxWorkerControlCalls {
			p.mu.Unlock()
			p.trySend(workerControlMessage{ID: msg.ID, Error: "plugin worker has too many active calls"})
			continue
		}
		deadline := msg.Deadline
		if deadline.IsZero() {
			deadline = time.Now().Add(defaultWorkerControlTimeout)
		}
		ctx, cancel := context.WithDeadline(p.ctx, deadline)
		p.active[msg.ID] = cancel
		p.mu.Unlock()
		go func() {
			defer func() {
				cancel()
				p.mu.Lock()
				delete(p.active, msg.ID)
				p.mu.Unlock()
			}()
			p.handle(ctx, handler, msg)
		}()
	}
}

func (p *workerControl) handle(ctx context.Context, handler workerControlHandler, msg workerControlMessage) {
	defer func() {
		if recover() != nil {
			p.cancel()
		}
	}()
	reply := workerControlMessage{ID: msg.ID}
	if handler == nil {
		reply.Error = "plugin worker has no handler"
	} else {
		value, err := handler(ctx, p, msg.Method, msg.Data)
		if err == nil {
			reply.Data, err = json.Marshal(value)
			if len(reply.Data) > maxWorkerControlFrame-256 {
				err = errors.New("plugin worker response exceeds its limit")
			}
		}
		if err != nil {
			reply.Data = nil
			switch {
			case errors.Is(err, context.DeadlineExceeded):
				reply.Status = "deadline"
			case errors.Is(err, context.Canceled):
				reply.Status = "canceled"
			}
			reply.Error = err.Error()
			if len(reply.Error) > 1024 {
				reply.Error = reply.Error[:1024]
			}
		}
	}
	p.enqueue(p.ctx, reply)
}

func (p *workerControl) enqueue(ctx context.Context, msg workerControlMessage) bool {
	select {
	case p.send <- msg:
		return true
	case <-p.ctx.Done():
		return false
	case <-ctx.Done():
		return false
	}
}

func (p *workerControl) trySend(msg workerControlMessage) {
	select {
	case p.send <- msg:
	default:
	}
}

func (p *workerControl) call(ctx context.Context, method string, data, dest any) error {
	if p.ctx.Err() != nil {
		return errPluginCallbackUnavailable
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(defaultWorkerControlTimeout)
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if method == "" || len(method) > 128 {
		return errors.New("invalid plugin worker method")
	}
	payload, err := json.Marshal(data)
	if err != nil {
		return err
	}
	if len(payload) > maxWorkerControlFrame-1024 {
		return errors.New("plugin worker request exceeds its limit")
	}
	id := p.nextID.Add(1)
	result := make(chan workerControlMessage, 1)
	p.mu.Lock()
	if len(p.calls) >= maxWorkerControlCalls {
		p.mu.Unlock()
		return errors.New("plugin worker has too many pending calls")
	}
	p.calls[id] = result
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.calls, id)
		p.mu.Unlock()
	}()
	if !p.enqueue(ctx, workerControlMessage{ID: id, Method: method, Data: payload, Deadline: deadline}) {
		if err := ctx.Err(); err != nil {
			return err
		}
		return errPluginCallbackUnavailable
	}
	select {
	case reply := <-result:
		switch reply.Status {
		case "deadline":
			return context.DeadlineExceeded
		case "canceled":
			return context.Canceled
		}
		if reply.Error != "" {
			return errors.New(reply.Error)
		}
		if dest == nil {
			return nil
		}
		return json.Unmarshal(reply.Data, dest)
	case <-ctx.Done():
		p.trySend(workerControlMessage{ID: id, Cancel: true})
		return ctx.Err()
	case <-p.ctx.Done():
		return errPluginCallbackUnavailable
	}
}
