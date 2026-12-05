package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/rpc"
)

type workerRegistration struct {
	Handle uint64
	Method string
	Path   string
	Kind   hookKind
}

type workerHostCall struct {
	Method string
	Params any
}

type workerStatic struct {
	Mount string
	Dir   string
	SPA   bool
}

type workerInjection struct {
	Head string
	Body string
}

type workerHostOperations struct {
	server pluginServerOperations
	active func() bool
	agent  func(string, any) (any, error)
	events chan workerCallbackMessage
	route  func(*workerControl, uint64) pluginRouteCallback
	hook   func(*workerControl, uint64) pluginHookCallback
	logs   io.Writer
}

func (h workerHostOperations) handle(ctx context.Context, peer *workerControl, method string, data json.RawMessage) (any, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// The log buffer stays bound to this connection through unload().
	if method != "host.log" && !h.active() {
		return nil, errNotLoaded
	}
	switch method {
	case "host.log":
		var line string
		if err := json.Unmarshal(data, &line); err != nil {
			return nil, err
		}
		if len(line) > defaultLogBufferSize {
			return nil, errors.New("plugin log record exceeds its limit")
		}
		_, err := io.WriteString(h.logs, line)
		return nil, err
	case "host.route", "host.rpc", "host.cron", "host.presence", "host.hook":
		var request workerRegistration
		if err := json.Unmarshal(data, &request); err != nil {
			return nil, err
		}
		if request.Handle == 0 {
			return nil, errors.New("missing plugin callback handle")
		}
		callback := workerRemoteCallback{peer: peer, handle: request.Handle, events: h.events}
		switch method {
		case "host.rpc":
			return nil, h.server.RPC(request.Method, callback)
		case "host.cron":
			return nil, h.server.Cron(request.Method, callback)
		case "host.presence":
			return h.server.Presence(request.Kind, callback), nil
		case "host.route":
			return nil, h.server.Route(request.Method, request.Path, h.route(peer, request.Handle))
		case "host.hook":
			return nil, h.server.Hook(request.Kind, request.Path, h.hook(peer, request.Handle))
		}
	case "host.static":
		var request workerStatic
		if err := json.Unmarshal(data, &request); err != nil {
			return nil, err
		}
		return nil, h.server.Static(request.Mount, request.Dir, request.SPA)
	case "host.inject":
		var request workerInjection
		if err := json.Unmarshal(data, &request); err != nil {
			return nil, err
		}
		return nil, h.server.Inject(request.Head, request.Body)
	case "host.call", "host.agent":
		var request workerHostCall
		if err := json.Unmarshal(data, &request); err != nil {
			return nil, err
		}
		if method == "host.agent" {
			return h.agent(request.Method, request.Params)
		}
		result, failure := h.server.Call(ctx, request.Method, request.Params)
		return workerCallbackReply{Value: result, Failure: failure}, nil
	case "host.config":
		return h.server.Config()
	case "host.registerNotification":
		return nil, bindWorkerNotification(peer, data, h.server.Notification)
	}
	return nil, errors.New("unknown plugin host operation")
}

func (c *workerCallbacks) serverOperations(peer *workerControl) pluginServerOperations {
	register := func(method string, cb any, request workerRegistration, accepted *bool) error {
		handle, err := c.register(cb)
		if err != nil {
			return err
		}
		request.Handle = handle
		var dest any
		if accepted != nil {
			dest = accepted
		}
		err = peer.call(peer.ctx, method, request, dest)
		if err != nil || (accepted != nil && !*accepted) {
			c.remove(handle)
		}
		return err
	}
	return pluginServerOperations{
		Context: peer.ctx,
		Route: func(method, path string, callback pluginRouteCallback) error {
			return register("host.route", callback, workerRegistration{Method: method, Path: path}, nil)
		},
		Static: func(mount, dir string, spa bool) error {
			return peer.call(peer.ctx, "host.static", workerStatic{Mount: mount, Dir: dir, SPA: spa}, nil)
		},
		Call: func(ctx context.Context, method string, params any) (any, *rpc.JsonRpcError) {
			var reply workerCallbackReply
			if err := peer.call(ctx, "host.call", workerHostCall{Method: method, Params: params}, &reply); err != nil {
				return nil, rpc.MakeError(rpc.Unavailable, err.Error(), nil)
			}
			return reply.Value, reply.Failure
		},
		Hook: func(kind hookKind, path string, callback pluginHookCallback) error {
			return register("host.hook", callback, workerRegistration{Kind: kind, Path: path}, nil)
		},
		Presence: func(kind hookKind, callback pluginEventCallback) bool {
			var accepted bool
			return register("host.presence", callback, workerRegistration{Kind: kind}, &accepted) == nil && accepted
		},
		Inject: func(head, body string) error {
			return peer.call(peer.ctx, "host.inject", workerInjection{Head: head, Body: body}, nil)
		},
		Cron: func(spec string, callback pluginEventCallback) error {
			return register("host.cron", callback, workerRegistration{Method: spec}, nil)
		},
		RPC: func(method string, callback pluginCallback) error {
			return register("host.rpc", callback, workerRegistration{Method: method}, nil)
		},
		Notification: func(id string, config models.Configuration, callback pluginCallback) error {
			return c.addNotification(peer, id, config, callback)
		},
		Config: func() (map[string]any, error) {
			var data map[string]any
			err := peer.call(peer.ctx, "host.config", nil, &data)
			return data, err
		},
	}
}
