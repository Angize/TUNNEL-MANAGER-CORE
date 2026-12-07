package packet

import (
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPDirectReturnAuthenticatesAcrossSeparatePaths(t *testing.T) {
	server := &TCP{ws: true, httpc: true, cryptoOn: true, cipher: "aes-256-gcm", psk: "split-test-secret",
		preAuth: make(chan struct{}, 8), httpcSessions: make(map[string]*httpcSession), httpDirectOrigin: "enabled"}
	var gets, posts atomic.Int32
	var readID atomic.Value
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected %s on the direct path", r.Method)
			http.NotFound(w, r)
			return
		}
		gets.Add(1)
		readID.Store(r.URL.Query().Get("s"))
		server.httpcHandler(w, r)
	}))
	defer direct.Close()
	var reject atomic.Bool
	edge := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("unexpected %s on the CDN", r.Method)
		}
		if reject.Load() {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		posts.Add(1)
		server.httpcHandler(w, r)
	}))
	defer edge.Close()
	roots := x509.NewCertPool()
	roots.AddCert(edge.Certificate())
	client := &TCP{ws: true, isClient: true, wsTLS: true, wsPath: "/transfer", wsRoots: roots,
		psk: server.psk, cipher: server.cipher, httpDirectOrigin: direct.Listener.Addr().String()}
	for _, unavailable := range []bool{false, true, false} {
		reject.Store(unavailable)
		conn, err := client.dialHTTPCOnce(edge.Listener.Addr().String(), "example.com", nil)
		if unavailable {
			if err == nil {
				conn.Close()
				t.Fatal("direct GET alone was reported as a working session")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		res := httptest.NewRecorder()
		server.httpcHandler(res, httptest.NewRequest(http.MethodPost, "/transfer?s="+readID.Load().(string), nil))
		if res.Code != http.StatusNotFound {
			conn.Close()
			t.Fatalf("direct read token accepted as a CDN write token: %d", res.Code)
		}
		conn.SetDeadline(time.Now().Add(4 * time.Second))
		err = client.clientHandshake(client.newFramer(conn))
		conn.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	if gets.Load() < 3 || posts.Load() < 4 {
		t.Fatalf("direct GETs=%d, CDN POSTs=%d", gets.Load(), posts.Load())
	}
}

func TestOrdinaryHTTPStillUsesOneEdge(t *testing.T) {
	server := &TCP{ws: true, httpc: true, cryptoOn: true, cipher: "aes-256-gcm", psk: "ordinary-http",
		preAuth: make(chan struct{}, 8), httpcSessions: make(map[string]*httpcSession)}
	edge := httptest.NewTLSServer(http.HandlerFunc(server.httpcHandler))
	defer edge.Close()
	roots := x509.NewCertPool()
	roots.AddCert(edge.Certificate())
	client := &TCP{ws: true, isClient: true, wsTLS: true, wsPath: "/transfer", wsRoots: roots,
		psk: server.psk, cipher: server.cipher}
	conn, err := client.dialHTTPCOnce(edge.Listener.Addr().String(), "example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	if err := client.clientHandshake(client.newFramer(conn)); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPDirectReturnOneOriginPort(t *testing.T) {
	server, err := ListenWS("127.0.0.1:0", nil, false, true, "one-port-secret", "aes-256-gcm", "/transfer", nil, "http", "enabled", "")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ln := server.lns[0].(*originListener)
	go server.runHTTPCServer()
	addr := ln.Addr().String()
	silent, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	leaf, err := x509.ParseCertificate(ln.config.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	client := &TCP{ws: true, isClient: true, wsTLS: true, wsPath: server.wsPath, wsRoots: roots,
		psk: server.psk, cipher: server.cipher, httpDirectOrigin: addr}
	conn, err := client.dialHTTPCOnce(addr, leaf.DNSNames[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(4 * time.Second))
	if err := client.clientHandshake(client.newFramer(conn)); err != nil {
		t.Fatal(err)
	}
}
