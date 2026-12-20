package zt

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TermoakSSH/server/netd/internal/netd"
	"github.com/TermoakSSH/server/netd/internal/proto"
)

func TestParseValidation(t *testing.T) {
	good := &proto.Spec{
		ID:     "01950000-0000-7000-8000-123456789abc",
		Name:   "office",
		Kind:   "zerotier",
		Config: json.RawMessage(`{"network_id":"8056C2E21C000001"}`),
		Secret: json.RawMessage(`{"api_token":"tok-secret-123"}`),
	}
	p, err := parse(good)
	if err != nil {
		t.Fatalf("parse good: %v", err)
	}
	if p.networkID != "8056c2e21c000001" {
		t.Fatalf("networkID = %q, want lowercased", p.networkID)
	}
	if p.centralURL != DefaultCentralURL {
		t.Fatalf("centralURL = %q", p.centralURL)
	}
	if p.nodeName != "termoak-56789abc" {
		t.Fatalf("nodeName = %q", p.nodeName)
	}
	if p.apiToken != "tok-secret-123" {
		t.Fatalf("apiToken mismatch")
	}

	// Bad network IDs.
	for _, bad := range []string{"", "1234", "8056c2e21c00000g", "8056c2e21c0000011"} {
		spec := &proto.Spec{ID: "id1", Kind: "zerotier", Config: json.RawMessage(`{"network_id":"` + bad + `"}`)}
		if _, err := parse(spec); err == nil {
			t.Errorf("expected error for network_id %q", bad)
		}
	}

	// Bad central URLs.
	for _, bad := range []string{"ftp://zt.local", "https://user:pass@zt.local", "https://zt.local?x=1", "not-a-url"} {
		spec := &proto.Spec{
			ID:     "id1",
			Kind:   "zerotier",
			Config: json.RawMessage(`{"network_id":"8056c2e21c000001","central_url":"` + bad + `"}`),
		}
		if _, err := parse(spec); err == nil {
			t.Errorf("expected error for central_url %q", bad)
		}
	}

	// Bad API token (with space) must not echo the token.
	spec := &proto.Spec{
		ID:     "id1",
		Kind:   "zerotier",
		Config: json.RawMessage(`{"network_id":"8056c2e21c000001"}`),
		Secret: json.RawMessage(`{"api_token":"super secret token"}`),
	}
	_, err = parse(spec)
	if err == nil {
		t.Fatal("expected error for token with spaces")
	}
	if strings.Contains(err.Error(), "super") {
		t.Fatalf("error echoed secret: %v", err)
	}
}

func TestMapState(t *testing.T) {
	m := mapState(workerStatus{NodeOnline: false, NetStatus: "STARTING"}, "8056c2e21c000001", false, "")
	if m.state != proto.StateStarting {
		t.Fatalf("want starting, got %+v", m)
	}

	m = mapState(workerStatus{NodeOnline: true, NodeID: "a1b2c3d4e5", NetStatus: "ACCESS_DENIED"}, "8056c2e21c000001", false, "")
	if m.state != proto.StateNeedsAuth || m.auth != proto.AuthApproval || !strings.Contains(m.message, "a1b2c3d4e5") {
		t.Fatalf("want needs_auth/approval with node_id, got %+v", m)
	}

	m = mapState(workerStatus{NodeOnline: true, NodeID: "a1b2c3d4e5", NetStatus: "ACCESS_DENIED"}, "8056c2e21c000001", true, "HTTP 401")
	if m.state != proto.StateNeedsAuth || !strings.Contains(m.message, "HTTP 401") {
		t.Fatalf("want auth error in message, got %+v", m)
	}

	m = mapState(workerStatus{NodeOnline: true, NetStatus: "NOT_FOUND"}, "8056c2e21c000001", false, "")
	if m.state != proto.StateError {
		t.Fatalf("want error for NOT_FOUND, got %+v", m)
	}

	m = mapState(workerStatus{NodeOnline: true, NetStatus: "OK", TransportReady: true, Addresses: []string{"10.147.20.5/24"}}, "8056c2e21c000001", false, "")
	if m.state != proto.StateUp {
		t.Fatalf("want up, got %+v", m)
	}

	m = mapState(workerStatus{Fatal: true, Error: "boom"}, "8056c2e21c000001", false, "")
	if m.state != proto.StateError || m.message != "boom" {
		t.Fatalf("want fatal error, got %+v", m)
	}
}

func TestCentralClientV1AndController(t *testing.T) {
	var gotAuthHeader string
	var authorized, deleted atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuthHeader = r.Header.Get("Authorization")
		if gotAuthHeader != "token secret-tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/network/8056c2e21c000001/member/a1b2c3d4e5":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			cfg, _ := body["config"].(map[string]any)
			if cfg["authorized"] == true {
				authorized.Store(true)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"nodeId":"a1b2c3d4e5"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/network/8056c2e21c000001/member":
			_, _ = w.Write([]byte(`[
				{"nodeId":"a1b2c3d4e5","name":"termoak-self","online":true,"config":{"authorized":true,"ipAssignments":["10.147.20.1"]}},
				{"nodeId":"1111111111","name":"db-01","online":true,"lastOnline":1700000000000,"clientVersion":"1.14.2","config":{"authorized":true,"ipAssignments":["10.147.20.10"]}},
				{"nodeId":"2222222222","name":"unauth","online":true,"config":{"authorized":false,"ipAssignments":["10.147.20.20"]}},
				{"nodeId":"3333333333","name":"hidden-box","hidden":true,"config":{"authorized":true,"ipAssignments":["10.147.20.30"]}},
				{"nodeId":"4444444444","name":"","online":false,"lastOnline":1700000000,"config":{"authorized":true,"ipAssignments":["10.147.20.40/24"]}}
			]`))
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/network/8056c2e21c000001/member/a1b2c3d4e5":
			deleted.Store(true)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c := newCentralClient(srv.URL, "secret-tok", srv.Client())
	ctx := context.Background()

	if err := c.AuthorizeMember(ctx, "8056c2e21c000001", "a1b2c3d4e5", "termoak-1"); err != nil {
		t.Fatalf("AuthorizeMember: %v", err)
	}
	if !authorized.Load() {
		t.Fatal("expected authorized=true")
	}

	peers, err := c.ListMembers(ctx, "8056c2e21c000001", "a1b2c3d4e5")
	if err != nil {
		t.Fatalf("ListMembers: %v", err)
	}
	if len(peers) != 2 {
		t.Fatalf("expected 2 peers (excluding self/unauth/hidden), got %+v", peers)
	}
	if peers[0].Name != "db-01" || peers[0].Addresses[0] != "10.147.20.10" || peers[0].Online == nil || !*peers[0].Online {
		t.Fatalf("unexpected first peer: %+v", peers[0])
	}
	if peers[1].Name != "4444444444" || peers[1].Addresses[0] != "10.147.20.40" || peers[1].LastSeen != 1700000000000 {
		t.Fatalf("unexpected second peer: %+v", peers[1])
	}

	if err := c.DeleteMember(ctx, "8056c2e21c000001", "a1b2c3d4e5"); err != nil {
		t.Fatalf("DeleteMember: %v", err)
	}
	if !deleted.Load() {
		t.Fatal("expected member delete")
	}

	// Self-hosted /controller mode uses X-ZT1-Auth.
	var gotZTAuth string
	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotZTAuth = r.Header.Get("X-ZT1-Auth")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/controller/network/8056c2e21c000001/member/a1b2c3d4e5":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/controller/network/8056c2e21c000001/member":
			_, _ = w.Write([]byte(`{"a1b2c3d4e5":1,"beef000001":2}`))
		case r.Method == http.MethodGet && r.URL.Path == "/controller/network/8056c2e21c000001/member/beef000001":
			_, _ = w.Write([]byte(`{"id":"beef000001","authorized":true,"ipAssignments":["10.99.0.5"]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ctrl.Close()

	cc := newCentralClient(ctrl.URL+"/controller", "ctrl-secret", ctrl.Client())
	if err := cc.AuthorizeMember(ctx, "8056c2e21c000001", "a1b2c3d4e5", "termoak-1"); err != nil {
		t.Fatalf("controller authorize: %v", err)
	}
	if gotZTAuth != "ctrl-secret" {
		t.Fatalf("expected X-ZT1-Auth header, got %q", gotZTAuth)
	}
	cpeers, err := cc.ListMembers(ctx, "8056c2e21c000001", "a1b2c3d4e5")
	if err != nil || len(cpeers) != 1 || cpeers[0].ID != "beef000001" || cpeers[0].Addresses[0] != "10.99.0.5" {
		t.Fatalf("unexpected controller peers: %+v, err=%v", cpeers, err)
	}
}

// fakeWorker simulates termoak-zt-worker over a real Unix socket.
type fakeWorker struct {
	sock   string
	ln     net.Listener
	mu     sync.Mutex
	status workerStatus
	dials  []string
	done   chan struct{}
}

func startFakeWorker(t *testing.T, opts workerStartOpts, initial workerStatus) *fakeWorker {
	t.Helper()
	// Persist a marker identity file just like libzt does.
	_ = os.WriteFile(filepath.Join(opts.StateDir, "identity.secret"), []byte("fake-id"), 0o600)
	ln, err := net.Listen("unix", opts.SocketPath)
	if err != nil {
		t.Fatalf("listen fake worker: %v", err)
	}
	fw := &fakeWorker{sock: opts.SocketPath, ln: ln, status: initial, done: make(chan struct{})}
	go func() {
		defer close(fw.done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go fw.handle(c)
		}
	}()
	return fw
}

func (f *fakeWorker) setStatus(ws workerStatus) {
	f.mu.Lock()
	f.status = ws
	f.mu.Unlock()
}

func (f *fakeWorker) handle(c net.Conn) {
	defer c.Close()
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		return
	}
	var req struct {
		Op   string `json:"op"`
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	if err := json.Unmarshal(line, &req); err != nil {
		return
	}
	switch req.Op {
	case "status":
		f.mu.Lock()
		st := f.status
		f.mu.Unlock()
		st.OK = true
		b, _ := json.Marshal(st)
		_, _ = c.Write(append(b, '\n'))
	case "stop":
		_, _ = io.WriteString(c, "{\"ok\":true}\n")
		_ = f.ln.Close()
	case "dial":
		f.mu.Lock()
		f.dials = append(f.dials, req.Host)
		f.mu.Unlock()
		if req.Host == "10.147.20.99" {
			_, _ = io.WriteString(c, `{"ok":false,"code":"dial_failed","message":"connection refused"}`+"\n")
			return
		}
		_, _ = io.WriteString(c, `{"ok":true}`+"\n")
		// Echo everything back to verify bidirectional stream piping.
		_, _ = io.Copy(c, c)
	}
}

func (f *fakeWorker) Socket() string { return f.sock }
func (f *fakeWorker) Wait() error    { <-f.done; return nil }
func (f *fakeWorker) Kill() error    { _ = f.ln.Close(); <-f.done; return nil }

func TestNodeAutoAuthDialPeersAndForget(t *testing.T) {
	dir := t.TempDir()
	var fw *fakeWorker
	var deletedMember atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/member/a1b2c3d4e5"):
			// Approving the member flips the fake worker from ACCESS_DENIED to OK!
			fw.setStatus(workerStatus{
				NodeOnline:     true,
				NodeID:         "a1b2c3d4e5",
				NetStatus:      "OK",
				TransportReady: true,
				NetName:        "CorpZT",
				Addresses:      []string{"10.147.20.2/24"},
			})
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/member"):
			_, _ = w.Write([]byte(`[
				{"nodeId":"a1b2c3d4e5","name":"termoak-self","online":true,"config":{"authorized":true,"ipAssignments":["10.147.20.2"]}},
				{"nodeId":"9988776655","name":"app-server","online":true,"config":{"authorized":true,"ipAssignments":["10.147.20.10"]}}
			]`))
		case r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/member/a1b2c3d4e5"):
			deletedMember.Store(true)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	backend := &Backend{
		StateDir:   dir,
		HTTPClient: srv.Client(),
		StartWorker: func(opts workerStartOpts, _ *slog.Logger) (workerProc, error) {
			fw = startFakeWorker(t, opts, workerStatus{
				NodeOnline: true,
				NodeID:     "a1b2c3d4e5",
				NetStatus:  "ACCESS_DENIED",
			})
			return fw, nil
		},
	}

	netd.Register("zerotier", backend)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := netd.NewManager(netd.DefaultLimits(), log)

	spec := &proto.Spec{
		ID:       "net-zt-1",
		Name:     "CorpZT",
		Kind:     "zerotier",
		Revision: "rev1",
		Config:   json.RawMessage(`{"network_id":"8056c2e21c000001","central_url":"` + srv.URL + `"}`),
		Secret:   json.RawMessage(`{"api_token":"my-token"}`),
	}

	st, err := m.Up(context.Background(), spec)
	if err != nil {
		t.Fatalf("Up: %v", err)
	}
	if st.State != proto.StateUp {
		t.Fatalf("expected StateUp after auto-auth, got %+v", st)
	}
	if st.Node == nil || st.Node.NodeID != "a1b2c3d4e5" || len(st.Node.Addresses) != 1 {
		t.Fatalf("unexpected node: %+v", st.Node)
	}
	if st.Tailnet != "CorpZT" {
		t.Fatalf("expected network name in Tailnet field, got %q", st.Tailnet)
	}

	// Peers list works.
	peers, err := m.Peers(context.Background(), spec)
	if err != nil || len(peers) != 1 || peers[0].Name != "app-server" {
		t.Fatalf("Peers: %+v, err=%v", peers, err)
	}

	// Dial by member name resolves via Central API and pipes bytes.
	stream, err := m.Dial(context.Background(), spec, "app-server", 22)
	if err != nil {
		t.Fatalf("Dial by member name: %v", err)
	}
	_, _ = io.WriteString(stream, "hello zerotier")
	if cw, ok := stream.Conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	echoed, err := io.ReadAll(stream)
	stream.Done()
	_ = stream.Close()
	if err != nil || string(echoed) != "hello zerotier" {
		t.Fatalf("echoed = %q, err=%v", echoed, err)
	}

	// Refused host maps cleanly to dial_failed.
	if _, err := m.Dial(context.Background(), spec, "10.147.20.99", 22); err == nil {
		t.Fatal("expected dial failure")
	}

	// Close (Down) keeps persistent identity directory.
	m.Down("net-zt-1", "idle")
	time.Sleep(150 * time.Millisecond)
	idFile := filepath.Join(dir, "zerotier", "net-zt-1", "identity.secret")
	if _, err := os.Stat(idFile); err != nil {
		t.Fatalf("Down should keep persistent identity: %v", err)
	}

	// Bring up again and Forget: deletes Central member AND removes identity dir.
	if _, err := m.Up(context.Background(), spec); err != nil {
		t.Fatalf("second Up: %v", err)
	}
	m.Forget("net-zt-1")
	time.Sleep(200 * time.Millisecond)
	if !deletedMember.Load() {
		t.Fatal("expected Forget to delete member in Central")
	}
	if _, err := os.Stat(filepath.Join(dir, "zerotier", "net-zt-1")); !os.IsNotExist(err) {
		t.Fatalf("expected Forget to remove identity dir, stat err=%v", err)
	}
}

func TestNodeManualAuthNeedsApproval(t *testing.T) {
	dir := t.TempDir()
	backend := &Backend{
		StateDir: dir,
		StartWorker: func(opts workerStartOpts, _ *slog.Logger) (workerProc, error) {
			return startFakeWorker(t, opts, workerStatus{
				NodeOnline: true,
				NodeID:     "deadbeef01",
				NetStatus:  "ACCESS_DENIED",
			}), nil
		},
	}
	netd.Register("zerotier", backend)
	m := netd.NewManager(netd.DefaultLimits(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer m.DownAll("test")

	spec := &proto.Spec{
		ID:       "net-zt-manual",
		Name:     "ManualZT",
		Kind:     "zerotier",
		Revision: "rev1",
		Config:   json.RawMessage(`{"network_id":"8056c2e21c000001"}`),
	}
	st, err := m.Up(context.Background(), spec)
	if err != nil {
		t.Fatalf("Up: %v", err)
	}
	if st.State != proto.StateNeedsAuth || st.Auth != proto.AuthApproval {
		t.Fatalf("want needs_auth/approval, got %+v", st)
	}
	if st.Node == nil || st.Node.NodeID != "deadbeef01" {
		t.Fatalf("expected node_id deadbeef01, got %+v", st.Node)
	}
	// Dial while unauthorized returns CodeNeedsAuth with Auth=approval.
	_, err = m.Dial(context.Background(), spec, "10.147.20.5", 22)
	pe, ok := err.(*proto.Error)
	if !ok || pe.Code != proto.CodeNeedsAuth || pe.Auth != proto.AuthApproval {
		t.Fatalf("expected needs_auth/approval on Dial, got %#v", err)
	}
}
