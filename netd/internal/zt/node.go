package zt

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/TermoakSSH/server/netd/internal/netd"
	"github.com/TermoakSSH/server/netd/internal/proto"
)

// workerProc is the handle to one isolated termoak-zt-worker child process
// (mockable in tests).
type workerProc interface {
	Socket() string
	Wait() error
	Kill() error
}

type execWorker struct {
	socket string
	cmd    *exec.Cmd
	done   chan error
}

func (w *execWorker) Socket() string { return w.socket }
func (w *execWorker) Wait() error    { return <-w.done }
func (w *execWorker) Kill() error {
	if w.cmd.Process == nil {
		return nil
	}
	_ = w.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-w.done:
		return err
	case <-time.After(2 * time.Second):
		_ = w.cmd.Process.Kill()
		return <-w.done
	}
}

type workerStartOpts struct {
	SocketPath string
	StateDir   string
	NetworkID  string
	RootsPath  string
}

// Backend joins ZeroTier networks by running one isolated termoak-zt-worker
// process per network.
type Backend struct {
	// WorkerPath is the path to the termoak-zt-worker executable.
	WorkerPath string
	// StateDir is netd's state directory (--state-dir): ZeroTier nodes keep
	// their cryptographic identity in <StateDir>/zerotier/<network-id>/ so
	// manual authorization in ZeroTier Central survives idle restarts.
	StateDir string
	// RootsPath is an optional custom planet/roots file passed via --roots
	// (for private root servers or offline QA).
	RootsPath string
	// HTTPClient is optional (for tests).
	HTTPClient *http.Client
	// StartWorker overrides process spawning in tests.
	StartWorker func(opts workerStartOpts, log *slog.Logger) (workerProc, error)

	mu   sync.Mutex
	live map[string]*Node
}

func (b *Backend) stateRoot() string {
	base := b.StateDir
	if base == "" {
		base = filepath.Join(os.TempDir(), fmt.Sprintf("termoak-netd-%d", os.Getuid()))
	}
	return filepath.Join(base, "zerotier")
}

func (b *Backend) nodeDir(id string) string {
	return filepath.Join(b.stateRoot(), id)
}

func (b *Backend) socketPath(id string) string {
	// Keep Unix socket path short (< 108 bytes). Use os.TempDir() if stateDir is long.
	dir := filepath.Join(b.stateRoot(), "sock")
	cand := filepath.Join(dir, id+".sock")
	if len(cand) >= 95 {
		dir = filepath.Join(os.TempDir(), fmt.Sprintf("termoak-zt-%d", os.Getuid()))
		cand = filepath.Join(dir, id+".sock")
	}
	return cand
}

func (b *Backend) waitPrevious(ctx context.Context, id string) {
	b.mu.Lock()
	prev := b.live[id]
	b.mu.Unlock()
	if prev == nil {
		return
	}
	wait, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	select {
	case <-prev.closed:
	case <-wait.Done():
	}
}

func (b *Backend) spawnWorker(opts workerStartOpts, log *slog.Logger) (workerProc, error) {
	if b.StartWorker != nil {
		return b.StartWorker(opts, log)
	}
	if b.WorkerPath == "" {
		return nil, errors.New("termoak-zt-worker binary is not configured")
	}
	args := []string{
		"--socket", opts.SocketPath,
		"--state", opts.StateDir,
		"--network", opts.NetworkID,
	}
	if opts.RootsPath != "" {
		args = append(args, "--roots", opts.RootsPath)
	}
	cmd := exec.Command(b.WorkerPath, args...)
	cmd.Stdout = io.Discard
	var stderr tailBuffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("could not start termoak-zt-worker: %w", err)
	}
	done := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		if err != nil && stderr.Len() > 0 {
			log.Debug("termoak-zt-worker exited", "error", err, "stderr", strings.TrimSpace(stderr.String()))
		}
		done <- err
		close(done)
	}()
	return &execWorker{socket: opts.SocketPath, cmd: cmd, done: done}, nil
}

// Start launches an isolated termoak-zt-worker for spec and begins polling its
// status (and auto-authorizing via Central API if an api_token was provided).
func (b *Backend) Start(ctx context.Context, spec *proto.Spec, log *slog.Logger) (netd.Node, error) {
	p, err := parse(spec)
	if err != nil {
		return nil, err
	}
	b.waitPrevious(ctx, spec.ID)

	nodeDir := b.nodeDir(spec.ID)
	if err := os.MkdirAll(filepath.Join(nodeDir, "networks.d"), 0o700); err != nil {
		return nil, fmt.Errorf("could not create ZeroTier state directory: %w", err)
	}
	sockPath := b.socketPath(spec.ID)
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return nil, fmt.Errorf("could not create ZeroTier socket directory: %w", err)
	}
	_ = os.Remove(sockPath)

	proc, err := b.spawnWorker(workerStartOpts{
		SocketPath: sockPath,
		StateDir:   nodeDir,
		NetworkID:  p.networkID,
		RootsPath:  b.RootsPath,
	}, log)
	if err != nil {
		return nil, err
	}

	// Wait briefly for the worker's Unix socket to appear.
	if err := waitForSocket(ctx, proc.Socket(), 5*time.Second); err != nil {
		_ = proc.Kill()
		_ = os.Remove(proc.Socket())
		return nil, fmt.Errorf("termoak-zt-worker did not open its socket: %w", err)
	}

	nctx, cancel := context.WithCancel(context.Background())
	var central *centralClient
	if p.apiToken != "" {
		central = newCentralClient(p.centralURL, p.apiToken, b.HTTPClient)
	}
	n := &Node{
		backend:  b,
		plan:     p,
		stateDir: nodeDir,
		proc:     proc,
		central:  central,
		log:      log,
		ctx:      nctx,
		cancel:   cancel,
		settled:  make(chan struct{}),
		closed:   make(chan struct{}),
	}

	b.mu.Lock()
	if b.live == nil {
		b.live = map[string]*Node{}
	}
	b.live[spec.ID] = n
	b.mu.Unlock()

	go n.pollLoop()
	return n, nil
}

// Forget removes persistent ZeroTier identity state for a deleted network that
// is not currently running.
func (b *Backend) Forget(_ context.Context, id string, _ *slog.Logger) error {
	if !proto.ValidID(id) {
		return nil
	}
	return os.RemoveAll(b.nodeDir(id))
}

// Node is one running isolated ZeroTier network node.
type Node struct {
	backend  *Backend
	plan     *plan
	stateDir string
	proc     workerProc
	central  *centralClient
	log      *slog.Logger

	ctx    context.Context
	cancel context.CancelFunc

	mu          sync.RWMutex
	lastStatus  workerStatus
	hasStatus   bool
	authAttempt bool
	authErr     string
	workerDied  bool
	peerCount   *int
	cachedPeers []proto.Peer
	peersAt     time.Time

	settleOnce sync.Once
	settled    chan struct{}
	closeOnce  sync.Once
	closed     chan struct{}
}

func (n *Node) markSettled() {
	n.settleOnce.Do(func() { close(n.settled) })
}

// Settled blocks until the node is up, needs manual authorization, or failed.
func (n *Node) Settled(ctx context.Context) {
	select {
	case <-n.settled:
	case <-n.closed:
	case <-ctx.Done():
	}
}

func (n *Node) pollLoop() {
	defer n.markSettled()
	interval := 250 * time.Millisecond
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-t.C:
		}
		ws, err := n.queryWorkerStatus()
		if err != nil {
			n.mu.Lock()
			n.workerDied = true
			n.lastStatus.Fatal = true
			n.lastStatus.Error = fmt.Sprintf("ZeroTier worker unreachable: %v", err)
			n.hasStatus = true
			n.mu.Unlock()
			n.markSettled()
			return
		}

		// Auto-authorize via Central API as soon as we know our node_id and
		// the network needs authorization (or while requesting config with a token).
		var needAutoAuth bool
		var nodeID string
		n.mu.Lock()
		n.lastStatus = ws
		n.hasStatus = true
		nodeID = ws.NodeID
		if n.central != nil && nodeID != "" && !n.authAttempt &&
			(ws.NetStatus == "ACCESS_DENIED" || (ws.NodeOnline && ws.NetStatus == "REQUESTING_CONFIGURATION")) {
			n.authAttempt = true
			needAutoAuth = true
		}
		authErr := n.authErr
		n.mu.Unlock()

		if needAutoAuth {
			authCtx, cancel := context.WithTimeout(n.ctx, centralTimeout)
			aerr := n.central.AuthorizeMember(authCtx, n.plan.networkID, nodeID, n.plan.nodeName)
			cancel()
			n.mu.Lock()
			if aerr != nil {
				n.authErr = aerr.Error()
				authErr = n.authErr
				n.log.Warn("ZeroTier auto-authorization failed", "node_id", nodeID, "error", aerr)
			} else {
				n.authErr = ""
				authErr = ""
				n.log.Info("ZeroTier node authorized via API", "node_id", nodeID)
			}
			n.mu.Unlock()
		}

		m := mapState(ws, n.plan.networkID, n.central != nil, authErr)
		switch m.state {
		case proto.StateUp:
			n.markSettled()
			interval = 5 * time.Second
		case proto.StateError:
			n.markSettled()
			interval = 5 * time.Second
		case proto.StateNeedsAuth:
			// If we have an API token and just authorized, wait a bit before
			// settling so ZeroTier can receive the new config and transition to OK.
			if n.central == nil || authErr != "" {
				n.markSettled()
			}
			interval = 1 * time.Second
		default:
			interval = 250 * time.Millisecond
		}
		t.Reset(interval)
	}
}

func (n *Node) queryWorkerStatus() (workerStatus, error) {
	conn, err := net.DialTimeout("unix", n.proc.Socket(), 2*time.Second)
	if err != nil {
		return workerStatus{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, `{"op":"status"}`+"\n"); err != nil {
		return workerStatus{}, err
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return workerStatus{}, err
	}
	var ws workerStatus
	if err := json.Unmarshal(line, &ws); err != nil {
		return workerStatus{}, err
	}
	return ws, nil
}

// Info reports the node's status for netd.Manager.
func (n *Node) Info() netd.NodeInfo {
	n.mu.RLock()
	ws := n.lastStatus
	has := n.hasStatus
	authErr := n.authErr
	peerCount := n.peerCount
	n.mu.RUnlock()

	if !has {
		return netd.NodeInfo{
			State:      proto.StateStarting,
			Message:    "starting ZeroTier worker",
			ControlURL: n.plan.centralURL,
		}
	}
	m := mapState(ws, n.plan.networkID, n.central != nil, authErr)
	addrs := ws.Addresses
	if addrs == nil {
		addrs = []string{}
	}
	node := &proto.Node{
		Name:      n.plan.nodeName,
		Addresses: addrs,
		NodeID:    ws.NodeID,
	}
	lastErr := authErr
	if lastErr == "" && ws.Error != "" {
		lastErr = ws.Error
	}
	return netd.NodeInfo{
		State:      m.state,
		Message:    m.message,
		Node:       node,
		RxBytes:    ws.RxBytes,
		TxBytes:    ws.TxBytes,
		Auth:       m.auth,
		ControlURL: n.plan.centralURL,
		Tailnet:    ws.NetName,
		PeerCount:  peerCount,
		LastError:  lastErr,
	}
}

// Dial opens host:port inside the isolated ZeroTier network.
func (n *Node) Dial(ctx context.Context, host string, port int) (net.Conn, error) {
	target := strings.TrimSpace(host)
	if net.ParseIP(target) == nil {
		resolved, err := n.resolveMemberName(ctx, target)
		if err != nil {
			return nil, proto.Errorf(proto.CodeDialFailed, "%s", err)
		}
		target = resolved
	}

	timeoutMs := int64(20000)
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl).Milliseconds()
		if rem <= 0 {
			return nil, proto.Errorf(proto.CodeTimeout, "dial timed out before connecting to %s:%d", host, port)
		}
		timeoutMs = rem
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", n.proc.Socket())
	if err != nil {
		return nil, proto.Errorf(proto.CodeNetworkError, "could not reach ZeroTier worker: %v", err)
	}
	reqLine, err := json.Marshal(map[string]any{
		"op":         "dial",
		"host":       target,
		"port":       port,
		"timeout_ms": timeoutMs,
	})
	if err != nil {
		_ = conn.Close()
		return nil, proto.Errorf(proto.CodeInvalid, "%v", err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(time.Duration(timeoutMs+2000) * time.Millisecond))
	}
	if _, err := conn.Write(append(reqLine, '\n')); err != nil {
		_ = conn.Close()
		return nil, proto.Errorf(proto.CodeNetworkError, "could not send dial request to ZeroTier worker: %v", err)
	}
	br := bufio.NewReader(conn)
	line, err := br.ReadBytes('\n')
	if err != nil {
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, proto.Errorf(proto.CodeTimeout, "no answer from %s:%d inside ZeroTier network in time", host, port)
		}
		return nil, proto.Errorf(proto.CodeDialFailed, "ZeroTier worker closed while connecting to %s:%d: %v", host, port, err)
	}
	var resp struct {
		OK      bool   `json:"ok"`
		Code    string `json:"code"`
		Auth    string `json:"auth"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		_ = conn.Close()
		return nil, proto.Errorf(proto.CodeNetworkError, "malformed answer from ZeroTier worker")
	}
	if !resp.OK {
		_ = conn.Close()
		code := resp.Code
		if code == "" {
			code = proto.CodeDialFailed
		}
		pe := proto.Errorf(code, "%s", resp.Message)
		pe.Auth = resp.Auth
		return nil, pe
	}
	// Clear control deadline before handing raw TCP stream to caller.
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

func (n *Node) resolveMemberName(ctx context.Context, name string) (string, error) {
	if n.central == nil {
		return "", fmt.Errorf("ZeroTier requires an IP address (or a member name with a Central API token); got %q", name)
	}
	peers, err := n.Peers(ctx)
	if err != nil {
		return "", fmt.Errorf("cannot resolve ZeroTier member %q: %w", name, err)
	}
	for _, p := range peers {
		if (strings.EqualFold(p.Name, name) || strings.EqualFold(p.ID, name)) && len(p.Addresses) > 0 {
			return p.Addresses[0], nil
		}
	}
	return "", fmt.Errorf("no authorized ZeroTier member named %q with an IP address", name)
}

// Peers lists authorized ZeroTier members via the Central / controller API.
func (n *Node) Peers(ctx context.Context) ([]proto.Peer, error) {
	if n.central == nil {
		return nil, errors.New("listing ZeroTier members requires a Central API token: add one in the network settings, or enter the host's ZeroTier IP directly")
	}
	n.mu.RLock()
	selfID := n.lastStatus.NodeID
	n.mu.RUnlock()

	peers, err := n.central.ListMembers(ctx, n.plan.networkID, selfID)
	if err != nil {
		return nil, err
	}
	count := len(peers)
	n.mu.Lock()
	n.peerCount = &count
	n.cachedPeers = peers
	n.peersAt = time.Now()
	n.mu.Unlock()
	return peers, nil
}

// Close stops the worker process while keeping its identity directory so
// authorization persists across idle restarts.
func (n *Node) Close() error {
	return n.shutdown(false)
}

// CloseAndForget stops the worker, best-effort removes our node from Central,
// and deletes the persistent identity directory.
func (n *Node) CloseAndForget() error {
	return n.shutdown(true)
}

func (n *Node) shutdown(forget bool) error {
	var retErr error
	n.closeOnce.Do(func() {
		defer func() {
			n.backend.mu.Lock()
			if n.backend.live[n.plan.id] == n {
				delete(n.backend.live, n.plan.id)
			}
			n.backend.mu.Unlock()
			close(n.closed)
		}()
		n.cancel()
		n.markSettled()

		n.mu.RLock()
		nodeID := n.lastStatus.NodeID
		n.mu.RUnlock()

		// Ask worker to stop cleanly first.
		if c, err := net.DialTimeout("unix", n.proc.Socket(), time.Second); err == nil {
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = io.WriteString(c, `{"op":"stop"}`+"\n")
			_, _ = bufio.NewReader(c).ReadBytes('\n')
			_ = c.Close()
		}
		_ = n.proc.Kill()
		_ = os.Remove(n.proc.Socket())

		if forget {
			if n.central != nil && nodeID != "" {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				if err := n.central.DeleteMember(ctx, n.plan.networkID, nodeID); err != nil {
					n.log.Debug("could not delete ZeroTier member from API on forget", "node_id", nodeID, "error", err)
				}
				cancel()
			}
			if err := os.RemoveAll(n.stateDir); err != nil {
				retErr = err
			}
		}
	})
	return retErr
}

func waitForSocket(ctx context.Context, path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		c, err := net.DialTimeout("unix", path, 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) { return b.r.Read(p) }

type tailBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > 4096 {
		t.buf = t.buf[len(t.buf)-4096:]
	}
	return len(p), nil
}

func (t *tailBuffer) Len() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.buf)
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.buf)
}
