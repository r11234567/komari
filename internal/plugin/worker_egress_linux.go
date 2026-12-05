package plugin

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	netmodule "github.com/komari-monitor/komari/pkg/jsruntime/net"
)

const workerEgressSocket = "/egress.sock"
const maxWorkerDialRequest = 512
const workerEgressIdleTimeout = 2 * time.Minute

var errWorkerEgressPolicy = errors.New("blocked by plugin network policy")

type workerDialRequest struct {
	Network string
	Address string
}

// workerEgress retains TCP sockets in the panel and relays bytes over Unix
// sockets. The destination check applies to the IP opened by each dial. TLS
// stays end-to-end between the Worker and the destination.
type workerEgress struct {
	path     string
	listener *net.UnixListener
	cancel   context.CancelFunc
	done     chan struct{}
	allowed  func(string, netip.Addr) (EgressGrant, bool, bool)
	mu       sync.Mutex
	private  map[*net.TCPConn]EgressGrant
}

func startWorkerEgress(ctx context.Context, dir string, allowed func(string, netip.Addr) (EgressGrant, bool, bool)) (*workerEgress, error) {
	path := filepath.Join(dir, "egress.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		_ = listener.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	broker := &workerEgress{path: path, listener: listener, cancel: cancel, done: make(chan struct{}),
		allowed: allowed, private: make(map[*net.TCPConn]EgressGrant)}
	go broker.serve(ctx)
	return broker, nil
}

func rejectWorkerEgressAddress(network, address string, conn syscall.RawConn) error {
	if err := netmodule.RejectPrivateAddress(network, address, conn); err != nil {
		return err
	}
	host, _, _ := net.SplitHostPort(address)
	target, _ := netip.ParseAddr(host)
	if target.Unmap() == cloudPlatformIPv4 {
		return errWorkerEgressPolicy
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return errors.New("cannot verify local interface addresses for plugin egress")
	}
	for _, address := range addresses {
		if local, err := netip.ParsePrefix(address.String()); err == nil && target.Unmap() == local.Addr().Unmap() {
			return errors.New("plugin egress to a local interface is forbidden")
		}
	}
	return nil
}

func (b *workerEgress) serve(ctx context.Context) {
	stop := context.AfterFunc(ctx, func() { _ = b.listener.Close() })
	defer stop()
	var workers sync.WaitGroup
	defer func() {
		workers.Wait()
		close(b.done)
	}()
	slots := make(chan struct{}, 32)
	for {
		conn, err := b.listener.AcceptUnix()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			workers.Go(func() {
				defer func() { <-slots }()
				defer conn.Close()
				stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
				defer stop()
				_ = b.serveDial(ctx, conn)
			})
		default:
			_ = conn.Close()
		}
	}
}

func (b *workerEgress) Close() {
	b.cancel()
	<-b.done
}

type workerDialReply struct {
	Remote net.TCPAddr
	Error  string
}

func (b *workerEgress) checkDestination(network, endpoint, address string, raw syscall.RawConn) (EgressGrant, bool, error) {
	workerEgressPolicyMu.RLock()
	defer workerEgressPolicyMu.RUnlock()
	return b.checkDestinationLocked(network, endpoint, address, raw)
}

func (b *workerEgress) checkDestinationLocked(network, endpoint, address string, raw syscall.RawConn) (EgressGrant, bool, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return EgressGrant{}, false, errWorkerEgressPolicy
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" || localPanelEgress(endpoint, ip.Unmap()) {
		return EgressGrant{}, false, errWorkerEgressPolicy
	}
	ip = ip.Unmap()
	if b.allowed != nil {
		grant, matches, hasPolicy := b.allowed(endpoint, ip)
		if hasPolicy {
			if matches && grantableEgressIP(ip) {
				return grant, true, nil
			}
			return EgressGrant{}, false, errWorkerEgressPolicy
		}
	}
	if rejectWorkerEgressAddress(network, address, raw) != nil {
		return EgressGrant{}, false, errWorkerEgressPolicy
	}
	return EgressGrant{}, false, nil
}

func (b *workerEgress) revoke(grant EgressGrant) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for conn, active := range b.private {
		if active == grant {
			_ = conn.Close()
		}
	}
}

// The relay remains active after DialContext returns. Closing it or exiting
// the Worker cancels the associated upstream I/O.
func (b *workerEgress) serveDial(ctx context.Context, conn *net.UnixConn) error {
	_ = conn.SetDeadline(time.Now().Add(35 * time.Second))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var request workerDialRequest
	if err := readWorkerFrame(conn, &request, maxWorkerDialRequest); err != nil {
		return err
	}
	if request.Network != "tcp" && request.Network != "tcp4" && request.Network != "tcp6" {
		return errors.New("worker egress requires TCP")
	}
	endpoint, err := canonicalEgressEndpoint(request.Address)
	if err != nil {
		return err
	}
	dialer := net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	dialer.Control = func(network, address string, raw syscall.RawConn) error {
		_, _, err := b.checkDestination(network, endpoint, address, raw)
		return err
	}
	// Detect abandonment during DNS resolution or TCP connect. Requests send
	// only the address until the broker acknowledges it.
	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	monitorDone := make(chan bool, 1)
	_ = conn.SetReadDeadline(time.Time{})
	go func() {
		var unexpected [1]byte
		_, err := conn.Read(unexpected[:])
		var timeout net.Error
		abandoned := !errors.As(err, &timeout) || !timeout.Timeout()
		if abandoned {
			cancel()
		}
		monitorDone <- abandoned
	}()
	upstream, err := dialer.DialContext(dialCtx, request.Network, request.Address)
	_ = conn.SetReadDeadline(time.Now())
	abandoned := <-monitorDone
	if err != nil {
		if !abandoned {
			code := "connect"
			var dnsError *net.DNSError
			if errors.Is(err, errWorkerEgressPolicy) {
				code = "policy"
			} else if errors.As(err, &dnsError) {
				code = "dns"
			}
			_ = writeWorkerFrame(conn, workerDialReply{Error: code}, maxWorkerDialRequest)
		}
		return err
	}
	defer upstream.Close()
	if abandoned {
		return context.Canceled
	}
	tcp := upstream.(*net.TCPConn)
	workerEgressPolicyMu.RLock()
	grant, private, err := b.checkDestinationLocked(request.Network, endpoint, tcp.RemoteAddr().String(), nil)
	if private {
		b.mu.Lock()
		b.private[tcp] = grant
		b.mu.Unlock()
	}
	workerEgressPolicyMu.RUnlock()
	if err != nil {
		_ = writeWorkerFrame(conn, workerDialReply{Error: "policy"}, maxWorkerDialRequest)
		return err
	}
	if private {
		defer func() {
			b.mu.Lock()
			delete(b.private, tcp)
			b.mu.Unlock()
		}()
	}
	stop := context.AfterFunc(ctx, func() { _ = tcp.Close() })
	defer stop()
	remote := tcp.RemoteAddr().(*net.TCPAddr)
	if err := writeWorkerFrame(conn, workerDialReply{Remote: *remote}, maxWorkerDialRequest); err != nil {
		return err
	}
	activity := &workerEgressActivity{client: conn, upstream: tcp}
	activity.refresh()
	var pipes sync.WaitGroup
	pipes.Go(func() { copyWorkerEgress(tcp, conn, activity) })
	copyWorkerEgress(conn, tcp, activity)
	pipes.Wait()
	return nil
}

type workerRelayHalf interface {
	net.Conn
	CloseWrite() error
}

type workerEgressActivity struct {
	client   net.Conn
	upstream net.Conn
	mu       sync.Mutex
}

func (a *workerEgressActivity) refresh() {
	a.mu.Lock()
	defer a.mu.Unlock()
	deadline := time.Now().Add(workerEgressIdleTimeout)
	_ = a.client.SetDeadline(deadline)
	_ = a.upstream.SetDeadline(deadline)
}

type workerEgressWriter struct {
	dst      workerRelayHalf
	activity *workerEgressActivity
}

func (w workerEgressWriter) Write(data []byte) (int, error) {
	n, err := w.dst.Write(data)
	if n != 0 {
		w.activity.refresh()
	}
	return n, err
}

func copyWorkerEgress(dst, src workerRelayHalf, activity *workerEgressActivity) {
	if _, err := io.Copy(workerEgressWriter{dst: dst, activity: activity}, src); err != nil {
		_ = dst.Close()
		_ = src.Close()
		return
	}
	_ = dst.CloseWrite()
	// Give the other half time to finish after an EOF, including request
	// protocols that send their reply after the client half-closes.
	_ = dst.SetReadDeadline(time.Now().Add(30 * time.Second))
	_ = src.SetWriteDeadline(time.Now().Add(30 * time.Second))
}

type workerBrokerConn struct {
	*net.UnixConn
	remote net.TCPAddr
}

func (c *workerBrokerConn) RemoteAddr() net.Addr { return &c.remote }
func (c *workerBrokerConn) LocalAddr() net.Addr  { return &net.TCPAddr{} }

func dialWorkerEgress(ctx context.Context, socket, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, errors.New("worker egress requires TCP")
	}
	client, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, err
	}
	conn := client.(*net.UnixConn)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if err := writeWorkerFrame(conn, workerDialRequest{Network: network, Address: address}, maxWorkerDialRequest); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var response workerDialReply
	if err := readWorkerFrame(conn, &response, maxWorkerDialRequest); err != nil {
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("worker egress connection denied or unavailable")
	}
	if !stop() && ctx.Err() != nil {
		_ = conn.Close()
		return nil, ctx.Err()
	}
	if response.Error != "" {
		_ = conn.Close()
		switch response.Error {
		case "policy":
			return nil, errWorkerEgressPolicy
		case "dns":
			return nil, errors.New("plugin network DNS lookup failed")
		default:
			return nil, errors.New("plugin network TCP connection failed")
		}
	}
	return &workerBrokerConn{UnixConn: conn, remote: response.Remote}, nil
}
