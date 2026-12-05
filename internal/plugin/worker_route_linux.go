package plugin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
)

type workerRouteReply struct {
	Status    int
	Headers   http.Header
	Streaming bool
}

const (
	workerRouteWrite byte = iota + 1
	workerRouteEnd
	workerRouteUpgrade
)

func (s *workerStreams) route(peer *workerControl, handle uint64, logs *LogBuffer) pluginRouteCallback {
	return func(request pluginRouteRequest, state *routeResponse) bool {
		go func() {
			ctx, cancel := context.WithCancel(peer.ctx)
			defer cancel()
			go func() {
				select {
				case <-state.abortCh:
					state.mu.Lock()
					claimed := state.upgradeClaimed
					state.mu.Unlock()
					if !claimed {
						cancel()
					}
				case <-ctx.Done():
				}
			}()
			if err := s.runRoute(ctx, peer, handle, request, state); err != nil && ctx.Err() == nil {
				_, _ = fmt.Fprintln(logs, "[plugin] route failed:", err)
				state.finish(http.StatusBadGateway, nil)
			}
		}()
		return true
	}
}

func (s *workerStreams) runRoute(ctx context.Context, peer *workerControl, handle uint64, request pluginRouteRequest, state *routeResponse) error {
	conn, err := s.open(ctx, peer, "route", handle)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	body := takeWorkerBody(request.Values)
	if request.HasBinary {
		body = request.BinaryBody
		request.BinaryBody = nil
	}
	if err := writeWorkerFrame(conn, request, workerStreamMetadataLimit); err != nil {
		return err
	}
	if err := writeWorkerBytes(conn.UnixConn, body, workerStreamBodyLimit); err != nil {
		return err
	}
	var reply workerRouteReply
	var kind [1]byte
	if _, err := io.ReadFull(conn, kind[:]); err != nil {
		return err
	}
	if kind[0] == workerRouteUpgrade {
		if !request.CanUpgrade {
			return errors.New("unexpected plugin route upgrade")
		}
		if err := s.reserveLong(conn); err != nil {
			return err
		}
		return relayWorkerUpgrade(ctx, conn.UnixConn, state)
	}
	if kind[0] != workerRouteWrite {
		return errors.New("invalid plugin route response")
	}
	if err := readWorkerFrame(conn, &reply, workerStreamMetadataLimit); err != nil {
		return err
	}
	if reply.Status < 200 || reply.Status > 599 {
		return errors.New("invalid plugin route status")
	}
	if reply.Streaming {
		if err := s.reserveLong(conn); err != nil {
			return err
		}
	}
	state.mu.Lock()
	state.headers, state.statusCode, state.streaming = reply.Headers, reply.Status, reply.Streaming
	state.mu.Unlock()
	total := 0
	for {
		var op [1]byte
		if _, err := io.ReadFull(conn, op[:]); err != nil {
			return err
		}
		switch op[0] {
		case workerRouteEnd:
			state.finish(reply.Status, nil)
			return nil
		case workerRouteWrite:
			chunk, err := readWorkerBytes(conn, workerStreamChunk)
			if err != nil {
				return err
			}
			if reply.Streaming {
				if !state.pushChunk(chunk) {
					return context.Canceled
				}
				continue
			}
			total += len(chunk)
			if total > workerStreamBodyLimit {
				state.mu.Lock()
				state.body.Reset()
				state.headers = nil
				state.mu.Unlock()
				return errors.New("plugin route response exceeds its limit")
			}
			state.mu.Lock()
			if !state.sealed {
				_, _ = state.body.Write(chunk)
			}
			state.mu.Unlock()
		default:
			return errors.New("invalid plugin route stream operation")
		}
	}
}

func serveWorkerRoute(ctx context.Context, conn *net.UnixConn, callback pluginRouteCallback) error {
	var request pluginRouteRequest
	if err := readWorkerFrame(conn, &request, workerStreamMetadataLimit); err != nil {
		return err
	}
	body, err := readWorkerBytes(conn, workerStreamBodyLimit)
	if err != nil {
		return err
	}
	if request.Values == nil {
		return errors.New("invalid plugin route stream request")
	}
	request.Values["body"] = string(body)
	if request.HasBinary {
		request.BinaryBody = body
	}
	state := newRouteResponse()
	defer state.seal()
	upgradeReply := make(chan error, 1)
	transport := &workerWSTransport{UnixConn: conn}
	go func() {
		var failure string
		err := readWorkerFrame(conn, &failure, 4096)
		if err != nil {
			state.seal()
		} else if failure != "" {
			err = errors.New(failure)
		}
		upgradeReply <- err
	}()
	if !callback(request, state) {
		return errPluginCallbackUnavailable
	}
	started := false
	write := func(chunk []byte) error {
		if !started {
			state.mu.Lock()
			reply := workerRouteReply{Status: state.statusCode, Headers: state.headers.Clone(), Streaming: state.streaming}
			state.mu.Unlock()
			if _, err := conn.Write([]byte{workerRouteWrite}); err != nil {
				return err
			}
			if err := writeWorkerFrame(conn, reply, workerStreamMetadataLimit); err != nil {
				return err
			}
			started = true
		}
		if len(chunk) == 0 {
			return nil
		}
		for len(chunk) != 0 {
			part := chunk[:min(len(chunk), workerStreamChunk)]
			if _, err := conn.Write([]byte{workerRouteWrite}); err != nil {
				return err
			}
			if err := writeWorkerBytes(conn, part, workerStreamChunk); err != nil {
				return err
			}
			chunk = chunk[len(part):]
		}
		return nil
	}
	for {
		select {
		case upgrade := <-state.upgrades:
			socket := upgrade.ws.(*routeWebSocket)
			state.mu.Lock()
			if state.sealed {
				state.mu.Unlock()
				return context.Canceled
			}
			state.sealed, state.upgradeClaimed = true, true
			state.mu.Unlock()
			socket.captureConn(conn)
			if _, err := conn.Write([]byte{workerRouteUpgrade}); err != nil {
				upgrade.ws.abort()
				return err
			}
			err := <-upgradeReply
			if err == nil && !socket.attachTransport(transport) {
				err = errors.New("plugin WebSocket upgrade canceled")
			}
			upgrade.complete(err)
			if err == nil {
				<-socket.done
			}
			return err
		case chunk := <-state.chunks:
			if err := write(chunk); err != nil {
				return err
			}
		case <-state.done:
			for len(state.chunks) > 0 {
				if err := write(<-state.chunks); err != nil {
					return err
				}
			}
			state.seal()
			state.mu.Lock()
			tail := state.body.Bytes()
			state.mu.Unlock()
			if err := write(tail); err != nil {
				return err
			}
			_, err := conn.Write([]byte{workerRouteEnd})
			return err
		case <-state.abortCh:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
