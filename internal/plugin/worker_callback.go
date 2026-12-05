package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"sync"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/rpc"
)

const workerInvokeMethod = "worker.invoke"

type workerCallbackMessage struct {
	Handle uint64
	Args   []any
	Result bool
	Event  bool
}

type workerCallbackReply struct {
	Value   any
	Failure *rpc.JsonRpcError
}

type workerRemoteCallback struct {
	peer   *workerControl
	handle uint64
	events chan workerCallbackMessage
}

func (c workerRemoteCallback) Invoke(ctx context.Context, args []any, wantResult bool) (any, error) {
	var response workerCallbackReply
	err := c.peer.call(ctx, workerInvokeMethod, workerCallbackMessage{
		Handle: c.handle, Args: args, Result: wantResult,
	}, &response)
	if err != nil {
		return nil, err
	}
	if response.Failure != nil {
		return nil, response.Failure
	}
	return response.Value, nil
}

type workerCallbacks struct {
	ctx     context.Context
	mu      sync.Mutex
	next    uint64
	handles map[uint64]any
	streams chan struct{}
}

func (c workerRemoteCallback) Post(ctx context.Context, args []any) bool {
	if ctx.Err() != nil || c.peer.ctx.Err() != nil {
		return false
	}
	select {
	case c.events <- workerCallbackMessage{Handle: c.handle, Args: args, Event: true}:
		return true
	default:
		return false
	}
}

func (c *workerCallbacks) register(callback any) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.handles) >= 512 {
		return 0, errors.New("plugin worker callback registration limit reached")
	}
	if c.handles == nil {
		c.handles = make(map[uint64]any)
	}
	c.next++
	c.handles[c.next] = callback
	return c.next, nil
}

func (c *workerCallbacks) remove(handle uint64) {
	c.mu.Lock()
	delete(c.handles, handle)
	c.mu.Unlock()
}

func (c *workerCallbacks) get(handle uint64) any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.handles[handle]
}

func (c *workerCallbacks) invoke(ctx context.Context, data json.RawMessage) (any, error) {
	var request workerCallbackMessage
	if err := json.Unmarshal(data, &request); err != nil {
		return nil, err
	}
	registered := c.get(request.Handle)
	if request.Event {
		if callback, ok := registered.(pluginEventCallback); ok {
			// The callback's queued job must outlive this IPC dispatch.
			return callback.Post(c.ctx, request.Args), nil
		}
		return nil, errPluginCallbackUnavailable
	}
	callback, ok := registered.(pluginCallback)
	if !ok {
		return nil, errPluginCallbackUnavailable
	}
	value, err := callback.Invoke(ctx, request.Args, request.Result)
	if err != nil {
		var failure *rpc.JsonRpcError
		if errors.As(err, &failure) {
			return workerCallbackReply{Failure: failure}, nil
		}
		return nil, err
	}
	return workerCallbackReply{Value: value}, nil
}

type workerNotificationRegistration struct {
	ID            string
	Configuration models.Configuration
	Handle        uint64
}

func (c *workerCallbacks) addNotification(peer *workerControl, id string, configuration models.Configuration, callback pluginCallback) error {
	handle, err := c.register(callback)
	if err != nil {
		return err
	}
	err = peer.call(peer.ctx, "host.registerNotification", workerNotificationRegistration{
		ID: id, Configuration: configuration, Handle: handle,
	}, nil)
	if err != nil {
		c.remove(handle)
	}
	return err
}

func bindWorkerNotification(peer *workerControl, data json.RawMessage, register func(string, models.Configuration, pluginCallback) error) error {
	var request workerNotificationRegistration
	if err := json.Unmarshal(data, &request); err != nil {
		return err
	}
	if request.Handle == 0 {
		return errors.New("invalid worker notification callback")
	}
	return register(request.ID, request.Configuration, workerRemoteCallback{peer: peer, handle: request.Handle})
}
