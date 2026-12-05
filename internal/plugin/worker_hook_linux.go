package plugin

import (
	"context"
	"net"
	"time"
)

const workerStreamMetadataLimit = 512 << 10
const workerStreamBodyLimit = 128 << 20

func (s *workerStreams) hook(peer *workerControl, handle uint64, timeout time.Duration) pluginHookCallback {
	return func(ctx context.Context, input hookInvocation) (hookResult, error) {
		deadline := timeout
		if input.Frame != nil {
			deadline = wsFrameHookTimeout
		}
		ctx, cancel := context.WithTimeout(ctx, deadline)
		defer cancel()
		conn, err := s.open(ctx, peer, "hook", handle)
		if err != nil {
			return hookResult{}, err
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		defer stop()
		bodies := [][]byte{takeWorkerBody(input.Request), takeWorkerBody(input.Response), nil}
		if frame := input.Frame; frame != nil {
			bodies[2] = frame.Data
			input.Frame = &hookFrame{Type: frame.Type}
		}
		if err := writeWorkerFrame(conn, input, workerStreamMetadataLimit); err != nil {
			return hookResult{}, err
		}
		for _, body := range bodies {
			if err := writeWorkerBytes(conn.UnixConn, body, workerStreamBodyLimit); err != nil {
				return hookResult{}, err
			}
		}
		var reply workerHookReply
		if err := readWorkerFrame(conn, &reply, workerStreamMetadataLimit); err != nil {
			if ctx.Err() != nil {
				return hookResult{}, ctx.Err()
			}
			return hookResult{}, err
		}
		if reply.HasBody {
			body, err := readWorkerBytes(conn, workerStreamBodyLimit)
			if err != nil {
				return hookResult{}, err
			}
			text := string(body)
			reply.Result.Body = &text
		}
		if reply.HasData {
			body, err := readWorkerBytes(conn, maxWSFrameBytes)
			if err != nil {
				return hookResult{}, err
			}
			reply.Result.Data = body
		}
		return reply.Result, nil
	}
}

type workerHookReply struct {
	Result  hookResult
	HasBody bool
	HasData bool
}

func takeWorkerBody(values map[string]any) []byte {
	body, _ := values["body"].(string)
	delete(values, "body")
	return []byte(body)
}

func serveWorkerHook(ctx context.Context, conn *net.UnixConn, callback pluginHookCallback) error {
	var input hookInvocation
	if err := readWorkerFrame(conn, &input, workerStreamMetadataLimit); err != nil {
		return err
	}
	for _, values := range []map[string]any{input.Request, input.Response} {
		body, err := readWorkerBytes(conn, workerStreamBodyLimit)
		if err != nil {
			return err
		}
		if values != nil {
			values["body"] = string(body)
		}
	}
	frame, err := readWorkerBytes(conn, maxWSFrameBytes)
	if err != nil {
		return err
	}
	if input.Frame != nil {
		input.Frame.Data = frame
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		var next [1]byte
		_, _ = conn.Read(next[:])
		cancel()
	}()
	result, err := callback(ctx, input)
	if err != nil {
		return err
	}
	reply := workerHookReply{Result: result, HasBody: result.Body != nil, HasData: result.Data != nil}
	reply.Result.Body = nil
	reply.Result.Data = nil
	if err := writeWorkerFrame(conn, reply, workerStreamMetadataLimit); err != nil {
		return err
	}
	if reply.HasBody {
		if err := writeWorkerBytes(conn, []byte(*result.Body), workerStreamBodyLimit); err != nil {
			return err
		}
	}
	if reply.HasData {
		return writeWorkerBytes(conn, result.Data, maxWSFrameBytes)
	}
	return nil
}
