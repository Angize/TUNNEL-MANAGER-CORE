package packet

import (
	"bytes"
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type truncatedDownload struct{ http.ResponseWriter }

func (w truncatedDownload) Write(p []byte) (int, error) {
	_, err := w.ResponseWriter.Write(p[:len(p)/2])
	return len(p), err
}

func TestDirectUploadRepairsOnlyTheMissingDownloadRange(t *testing.T) {
	for _, carrier := range []string{"http", "ws", "grpc"} {
		t.Run(carrier, func(t *testing.T) { checkDownloadRepair(t, carrier) })
	}
}

func checkDownloadRepair(t *testing.T, carrier string) {
	server := &TCP{ws: true, httpc: carrier != "ws", httpcMode: carrier, cdnDownloadMode: "chunked", cryptoOn: true, cipher: "aes-256-gcm", psk: "download-test", wsPath: "/flow", httpDirectOrigin: "enabled", preAuth: make(chan struct{}, 8)}
	var upgrades, partials, repairs atomic.Int64
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Upgrade") != downloadUpgrade {
			t.Errorf("unexpected direct request %s", r.Method)
			http.NotFound(w, r)
			return
		}
		upgrades.Add(1)
		server.httpcHandler(w, r)
	}))
	defer direct.Close()
	var corrupt, deny atomic.Bool
	var checkedID atomic.Value
	edge := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wireOK := r.Method == http.MethodGet
		switch carrier {
		case "ws":
			wireOK = wsUpgradeForUs(r, server.wsPath)
		case "grpc":
			wireOK = r.Method == http.MethodPost && r.ProtoMajor == 2 && r.Header.Get("Content-Type") == "application/grpc"
		}
		if !wireOK {
			t.Errorf("unexpected CDN request %s", r.Method)
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		if deny.Load() {
			http.Error(w, "unavailable", http.StatusForbidden)
			return
		}
		if q.Has("check") {
			checkedID.Store(q.Get("download"))
		}
		if q.Has("next") && corrupt.CompareAndSwap(true, false) {
			partials.Add(1)
			if carrier == "http" {
				w = truncatedDownload{w}
			} else {
				value, ok := server.downloads.Load(q.Get("download"))
				if !ok {
					t.Error("missing session")
					return
				}
				if _, _, ok = value.(*downloadBuffer).claim(r.Context()); !ok {
					t.Error("no piece claimed")
					return
				}
				http.Error(w, "interrupted CDN response", http.StatusBadGateway)
				return
			}
		}
		if q.Has("at") {
			repairs.Add(1)
		}
		server.httpcHandler(w, r)
	}))
	edge.EnableHTTP2 = carrier == "grpc"
	edge.StartTLS()
	defer edge.Close()
	roots := x509.NewCertPool()
	roots.AddCert(edge.Certificate())
	client := &TCP{ws: true, httpc: carrier != "ws", httpcMode: carrier, cdnDownloadMode: "chunked", isClient: true, httpDirectUpload: true, wsTLS: true, wsPath: server.wsPath, wsRoots: roots, psk: server.psk, cipher: server.cipher, httpDirectOrigin: direct.Listener.Addr().String()}
	deny.Store(true)
	if conn, err := client.dialHTTPCOnce(edge.Listener.Addr().String(), "example.com", nil); err == nil {
		conn.Close()
		t.Fatal("unavailable CDN was accepted")
	}
	deny.Store(false)
	conn, err := client.dialHTTPCOnce(edge.Listener.Addr().String(), "example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	if err = client.clientHandshake(client.newFramer(conn)); err != nil {
		t.Fatal(err)
	}
	value, ok := server.downloads.Load(checkedID.Load())
	if !ok {
		t.Fatal("no session after authentication")
	}
	state := value.(*downloadBuffer)
	payload := make([]byte, downloadWindow+3*downloadBlock+77)
	for i := range payload {
		payload[i] = byte(i*31 + i/277)
	}
	corrupt.Store(true)
	sent := make(chan error, 1)
	go func() { _, e := state.write(payload, time.Now().Add(8*time.Second).UnixNano()); sent <- e }()
	got := make([]byte, len(payload))
	if _, err = io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if err = <-sent; err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("download mismatched: %v", err)
	}
	if upgrades.Load() != 2 || partials.Load() != 1 || repairs.Load() == 0 {
		t.Fatalf("upgrades=%d truncated=%d repairs=%d", upgrades.Load(), partials.Load(), repairs.Load())
	}
}

func TestDownloadWindowBoundsAndShutdown(t *testing.T) {
	s := newDownloadBuffer(downloadBlock)
	data := bytes.Repeat([]byte{9}, downloadWindow)
	if _, err := s.write(data, 0); err != nil {
		t.Fatal(err)
	}
	if s.acknowledge(uint64(len(data)+1)) || s.copyRange(make([]byte, 4), downloadWindow-1) {
		t.Fatal("accepted out-of-window range")
	}
	if _, err := s.write([]byte{1}, time.Now().Add(time.Millisecond).UnixNano()); err == nil {
		t.Fatal("write ignored deadline")
	}
	if !s.acknowledge(8) {
		t.Fatal("ack rejected")
	}
	if _, err := s.write([]byte{1, 2, 3, 4, 5, 6, 7, 8}, 0); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 5)
	if !s.copyRange(got, downloadWindow-2) || !bytes.Equal(got, []byte{9, 9, 1, 2, 3}) || s.copyRange(got, 0) {
		t.Fatal("wrong wrap or stale data")
	}
	sent := make(chan error, 1)
	go func() { _, err := s.write([]byte{1}, 0); sent <- err }()
	s.close()
	select {
	case err := <-sent:
		if err == nil {
			t.Fatal("closed write succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("closed writer hung")
	}
}

func TestDownloadSessionProofsAreNotInterchangeable(t *testing.T) {
	b := &TCP{httpc: true, psk: "test-key"}
	id := strings.Repeat("a", 32)
	key := downloadKey(b.psk, "read", id)
	b.downloads.Store(key, newDownloadBuffer(downloadBlock))
	for _, tt := range []struct {
		method, id, proof string
		want              int
	}{
		{http.MethodGet, key, "", http.StatusNoContent},
		{http.MethodGet, id, "", http.StatusNotFound},
		{http.MethodPost, id, key, http.StatusNotFound},
		{http.MethodPost, id, "", http.StatusNotFound},
	} {
		req := httptest.NewRequest(tt.method, "/flow?check=1&download="+tt.id, nil)
		req.Header.Set("Upgrade", downloadUpgrade)
		req.Header.Set("X-Session-Proof", tt.proof)
		w := httptest.NewRecorder()
		b.handleDownload(w, req)
		if w.Code != tt.want {
			t.Fatalf("%s: got %d, want %d", tt.method, w.Code, tt.want)
		}
	}
}

func TestChunkRequestsShareDialBudgetWithWarmSockets(t *testing.T) {
	session, stop := context.WithCancel(context.Background())
	defer stop()
	started := make(chan struct{}, 4)
	release := make(chan struct{})
	pool := &downloadSockets{
		ctx: session, ready: make(chan net.Conn), slots: make(chan struct{}, 2),
		dial: func(ctx context.Context) (net.Conn, error) {
			started <- struct{}{}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-release:
				a, b := net.Pipe()
				b.Close()
				return a, nil
			}
		},
	}
	pool.prepare(2)
	for range 2 {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("warm dial did not start")
		}
	}
	ctx, cancel := context.WithTimeout(session, 30*time.Millisecond)
	defer cancel()
	if c, err := pool.take(ctx); err != context.DeadlineExceeded {
		if c != nil {
			c.Close()
		}
		t.Fatalf("waiting caller got %v", err)
	}
	select {
	case <-started:
		t.Fatal("a client request dialed beyond the warm socket budget")
	default:
	}
	close(release)
	c, err := pool.take(session)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	select {
	case <-started:
		t.Fatal("the first waiting caller did not consume a warm socket")
	default:
	}
}
