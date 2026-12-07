package packet

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

type splitCount struct{ n atomic.Int64 }

func (c *splitCount) Write(p []byte) (int, error) { c.n.Add(int64(len(p))); return len(p), nil }

type splitTap struct {
	net.Listener
	up, down splitCount
}

func tapOrigin(t *testing.T, addr string) *splitTap {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	tap := &splitTap{Listener: l}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() {
				defer c.Close()
				o, e := net.Dial("tcp", addr)
				if e != nil {
					return
				}
				defer o.Close()
				go func() { io.Copy(o, io.TeeReader(c, &tap.up)); o.Close() }()
				io.Copy(c, io.TeeReader(o, &tap.down))
			}()
		}
	}()
	return tap
}
func TestSplitStreamCarriesEachDirectionOnItsSelectedConnection(t *testing.T) {
	for _, carrier := range []string{"http", "ws", "grpc"} {
		for _, mode := range []string{"reverse", "stream", "chunked"} {
			upload := mode != "reverse"
			method := mode
			if !upload {
				method = ""
			}
			for _, ech := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/ech=%t", carrier, mode, ech), func(t *testing.T) {
					checkCDNDirections(t, carrier, upload, method, ech, "", "")
				})
			}
		}
	}
}
func TestIndependentCDNPaths(t *testing.T) {
	for _, carrier := range []string{"http", "grpc", "ws"} {
		for _, up := range []string{"direct", "stream", "chunked"} {
			for _, down := range []string{"direct", "stream", "chunked"} {
				for _, ech := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/%s-%s/ECH=%t", carrier, up, down, ech), func(t *testing.T) {
						checkCDNDirections(t, carrier, false, "", ech, up, down)
					})
				}
			}
		}
	}
}
func checkCDNDirections(t *testing.T, carrier string, upload bool, method string, ech bool, upPath, downPath string) {
	t.Helper()
	srv, e := ListenWS("127.0.0.1:0", nil, false, true, "test-split", "aes-256-gcm", "/transfer", nil, carrier, "enabled", method)
	if e != nil {
		t.Fatal(e)
	}
	defer srv.Close()
	ln := srv.lns[0].(*originListener)
	var echList []byte
	if ech {
		key, err := hex.DecodeString("b88f4351a114e499f2d66ae56917ac4fe36ddd7d19b3f7dbae43c40e079c9a7d")
		if err != nil {
			t.Fatal(err)
		}
		echList, err = base64.StdEncoding.DecodeString("AEX+DQBBtgAgACBgwX/4d1wCMxhr+i2UhRsIyLhdtA0A1xNporqtYcT6dwAIAAEAAQABAAJADnB1YmxpYy5leGFtcGxlAAA=")
		if err != nil {
			t.Fatal(err)
		}
		ln.config.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{{Config: echList[2:], PrivateKey: key}}
	}
	srv.SetCDNPaths(upPath, downPath)
	if srv.httpCarrierHandler() {
		go srv.runHTTPCServer()
	} else {
		go srv.acceptLoopOn(ln)
	}
	edge, direct := tapOrigin(t, ln.Addr().String()), tapOrigin(t, ln.Addr().String())
	leaf, e := x509.ParseCertificate(ln.config.Certificates[0].Certificate[0])
	if e != nil {
		t.Fatal(e)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	clientMode := "post"
	if carrier == "grpc" {
		clientMode = "grpc"
	}
	client, e := DialWS(edge.Addr().String(), nil, false, true, srv.psk, srv.cipher, leaf.DNSNames[0], srv.wsPath, true, echList, ca, carrier != "ws", clientMode, false)
	if e != nil {
		t.Fatal(e)
	}
	client.SetHTTPDirectOrigin(direct.Addr().String())
	client.SetHTTPDirectUpload(upload)
	client.SetCDNDownloadMode(method)
	client.SetCDNPaths(upPath, downPath)
	c, _, _, e := client.dialCarrier()
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	f := client.newFramer(c)
	if e = client.clientHandshake(f); e != nil {
		t.Fatal(e)
	}
	if e = f.writeFrame(typePing, nil); e != nil {
		t.Fatal(e)
	}
	if typ, _, _, _, err := f.readFrame(nil); err != nil || typ != typePong {
		t.Fatalf("ping: type=%d error=%v", typ, err)
	}
	server := srv.cur.Load()
	if server == nil {
		t.Fatal("server did not install authenticated connection")
	}
	payload := bytes.Repeat([]byte{7, 29, 43, 82}, 256)
	count := 256
	if upPath == "stream" && downPath == "chunked" {
		count = downloadWindow/8/len(payload) + 32
	}
	up, down := edge, direct
	if upload {
		up, down = direct, edge
	}
	if upPath != "" {
		up, down = edge, edge
		if upPath == "direct" {
			up = direct
		}
		if downPath == "direct" {
			down = direct
		}
	}
	wrongUp, wrongDown := edge, edge
	if up == edge {
		wrongUp = direct
	}
	if down == edge {
		wrongDown = direct
	}
	u0, d0, wu0, wd0 := up.up.n.Load(), down.down.n.Load(), wrongUp.up.n.Load(), wrongDown.down.n.Load()
	for i := 0; i < count; i++ {
		if e = f.writeFrame(typePong, payload); e != nil {
			t.Fatal(e)
		}
	}
	// A pong after the upload proves the server consumed all preceding frames.
	if e = f.writeFrame(typePing, nil); e != nil {
		t.Fatal(e)
	}
	if _, _, _, _, e = f.readFrame(nil); e != nil {
		t.Fatal(e)
	}
	var ranged bool
	srv.downloads.Range(func(_, _ any) bool { ranged = true; return false })
	if ranged != (method == "chunked" || downPath == "chunked") {
		t.Fatalf("range session active=%v", ranged)
	}
	sent := make(chan error, 1)
	go func() {
		for i := 0; i < count; i++ {
			if err := server.writeFrame(typePong, payload); err != nil {
				sent <- err
				return
			}
		}
		sent <- nil
	}()
	for i := 0; i < count; i++ {
		typ, _, _, p, e := f.readFrame(nil)
		if e != nil || typ != typePong || !bytes.Equal(p, payload) {
			t.Fatalf("downstream frame %d: %v", i, e)
		}
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	if err := f.writeFrame(typePing, nil); err != nil {
		t.Fatal(err)
	}
	if typ, _, _, _, err := f.readFrame(nil); err != nil || typ != typePong {
		t.Fatalf("ping after download acknowledgement: type=%d error=%v", typ, err)
	}
	n := int64(len(payload) * count)
	a, b, x, y := up.up.n.Load()-u0, down.down.n.Load()-d0, wrongUp.up.n.Load()-wu0, wrongDown.down.n.Load()-wd0
	t.Logf("payload=%d upload=%d download=%d opposite=%d/%d", n, a, b, x, y)
	if a < n || b < n || (method != "chunked" && downPath != "chunked" && x >= n/2) || (upPath != "chunked" && y >= n/2) {
		t.Fatal("payload used wrong connection")
	}
}
func TestSplitRejectsWrongProofAndClosesWaitingLeg(t *testing.T) {
	b := &TCP{psk: "test", closeCh: make(chan struct{})}
	id := randSID()
	for _, key := range []string{"wrong", "test"} {
		a, c := net.Pipe()
		done := make(chan net.Conn, 1)
		go func() { done <- b.acceptSplitLeg(a) }()
		c.SetDeadline(time.Now().Add(time.Second))
		io.WriteString(c, splitTicket(key, id, 'w'))
		if key == "test" {
			close(b.closeCh)
		}
		select {
		case conn := <-done:
			if conn != nil {
				t.Fatal("unexpected session")
			}
		case <-time.After(time.Second):
			t.Fatal("pending leg hung")
		}
		c.Close()
	}
	if _, found := b.splitWaiting.Load(id); found {
		t.Fatal("pending session leaked")
	}
}

func TestSplitSessionsStaySeparateAndDropBothLegsOnDisconnect(t *testing.T) {
	b := &TCP{psk: "test-key", closeCh: make(chan struct{})}
	defer close(b.closeCh)
	type attempt struct {
		client net.Conn
		result chan net.Conn
	}
	open := func(id string, role byte) attempt {
		t.Helper()
		server, client := net.Pipe()
		t.Cleanup(func() { client.Close() })
		client.SetDeadline(time.Now().Add(3 * time.Second))
		result := make(chan net.Conn, 1)
		go func() { result <- b.acceptSplitLeg(server) }()
		if _, err := io.WriteString(client, splitTicket(b.psk, id, role)); err != nil {
			t.Fatal(err)
		}
		return attempt{client, result}
	}
	ids := []string{randSID(), randSID()}
	readers := []attempt{open(ids[0], 'r'), open(ids[1], 'r')}
	for i := len(ids) - 1; i >= 0; i-- {
		writer := open(ids[i], 'w')
		var conn net.Conn
		for _, leg := range []attempt{readers[i], writer} {
			select {
			case c := <-leg.result:
				if c != nil {
					conn = c
				}
			case <-time.After(3 * time.Second):
				t.Fatal("paired session hung")
			}
		}
		if conn == nil {
			t.Fatal("missing paired session")
		}
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		go io.WriteString(writer.client, ids[i])
		data := make([]byte, len(ids[i]))
		if _, err := io.ReadFull(conn, data); err != nil || string(data) != ids[i] {
			t.Fatalf("crossed session: %q, %v", data, err)
		}
		readers[i].client.Close()
		if _, err := conn.Read(data); err != io.ErrClosedPipe && err != io.EOF {
			t.Fatalf("lost writer left reader open: %v", err)
		}
		conn.Close()
	}
}
