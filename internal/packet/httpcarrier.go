package packet

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"

const chromeAcceptEncoding = "gzip, deflate, br, zstd"

const grpcUA = "grpc-go/1.65.0"

const grpcAcceptEncoding = "gzip"

const maxPostBody = 1 << 20

const httpcHeaderWait = 3 * handshakeTimeout

type strAddr string

func (a strAddr) Network() string { return "http" }
func (a strAddr) String() string  { return string(a) }

type httpcConn struct {
	r  io.Reader
	aw asyncWriter

	wdl     atomic.Int64
	mu      sync.Mutex
	closed  bool
	closeFn func()
	idle    *time.Timer
	expired atomic.Bool
	ra, la  net.Addr
}

func (c *httpcConn) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if err != nil && c.expired.Load() {
		return n, os.ErrDeadlineExceeded
	}
	return n, err
}

func (c *httpcConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return c.aw.write(p, c.wdl.Load())
}

func (c *httpcConn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	if c.idle != nil {
		c.idle.Stop()
	}
	fn := c.closeFn
	c.mu.Unlock()

	if rc, ok := c.r.(io.Closer); ok {
		rc.Close()
	}
	if fn != nil {
		fn()
	}
	return nil
}

func (c *httpcConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	if c.idle != nil {
		c.idle.Stop()
		c.idle = nil
	}
	if !t.IsZero() {
		d := time.Until(t)
		if d < 0 {
			d = 0
		}
		c.idle = time.AfterFunc(d, func() {
			c.expired.Store(true)
			c.Close()
		})
	}
	return nil
}

func (c *httpcConn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		c.wdl.Store(0)
	} else {
		c.wdl.Store(t.UnixNano())
	}
	return nil
}
func (c *httpcConn) SetDeadline(t time.Time) error {
	_ = c.SetWriteDeadline(t)
	return c.SetReadDeadline(t)
}
func (c *httpcConn) LocalAddr() net.Addr  { return c.la }
func (c *httpcConn) RemoteAddr() net.Addr { return c.ra }

var chromeClientHints = [][2]string{
	{"sec-ch-ua", `"Not(A:Brand";v="99", "Google Chrome";v="133", "Chromium";v="133"`},
	{"sec-ch-ua-mobile", "?0"},
	{"sec-ch-ua-platform", `"Windows"`},
	{"Sec-Fetch-Dest", "empty"},
	{"Sec-Fetch-Mode", "cors"},
	{"Sec-Fetch-Site", "same-origin"},
}

func browserHeaders(r *http.Request) {
	r.Header.Set("User-Agent", chromeUA)
	r.Header.Set("Accept", "*/*")
	r.Header.Set("Accept-Encoding", chromeAcceptEncoding)
	r.Header.Set("Accept-Language", "en-US,en;q=0.9")
	r.Header.Set("Cache-Control", "no-store")
	for _, h := range chromeClientHints {
		r.Header.Set(h[0], h[1])
	}

	if r.Method == http.MethodPost {
		r.Header.Set("Origin", "https://"+r.URL.Host)
	}
}

func downstreamUnusable(enc string) bool {
	e := strings.ToLower(strings.TrimSpace(enc))
	return e != "" && e != "identity"
}

func grpcHeaders(r *http.Request) {
	r.Header.Set("User-Agent", grpcUA)
	r.Header.Set("grpc-accept-encoding", grpcAcceptEncoding)
}

func randSID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

type seqChunk struct {
	seq  uint64
	data []byte
	own  *[]byte
}

const (
	MaxHTTPUpWorkers = 96
	MinHTTPUpBatchKB = 8
	MaxHTTPUpBatchKB = 512
	MaxHTTPUpRate    = 1000
)

var (
	maxUpBatch = 512 << 10

	upWorkers          = 8
	chunkUploadWorkers = 48

	upMinGap time.Duration
)

func SetHTTPUpstream(workers, batchKB, ratePerSec int) {
	if workers > 0 {
		upWorkers = workers
		chunkUploadWorkers = workers
	}
	if batchKB > 0 {
		maxUpBatch = max(batchKB, MinHTTPUpBatchKB) << 10
	}
	if ratePerSec > 0 {
		upMinGap = time.Second / time.Duration(ratePerSec)
	}
}

type httpcUp struct {
	hc       *http.Client
	ctx      context.Context
	urlFor   func(seq uint64) string
	setHdr   func(*http.Request)
	ch       chan *[]byte
	parallel *cdnUpload
	writeMu  sync.Mutex

	mu       sync.Mutex
	seq      uint64
	carry    *[]byte
	parts    []*[]byte
	lastSend time.Time

	minGap   time.Duration
	maxBatch int
	fail     func()
	once     sync.Once
}

func newHTTPCUp(ctx context.Context, hc *http.Client, urlFor func(uint64) string, setHdr func(*http.Request), fail func(), parallel *cdnUpload) *httpcUp {
	u := &httpcUp{hc: hc, ctx: ctx, urlFor: urlFor, setHdr: setHdr, fail: fail,
		parallel: parallel,
		minGap:   upMinGap, maxBatch: maxUpBatch}
	workers := upWorkers
	queueSize := u.maxBatch/1400 + 2
	if parallel != nil {
		u.maxBatch = min(u.maxBatch, cdnUploadBlock)
		workers = parallel.workers
		u.minGap = 0
		queueSize = max(u.maxBatch/1400+2, workers)
	}
	u.ch = make(chan *[]byte, queueSize)
	for i := 0; i < workers; i++ {
		go u.worker()
	}
	return u
}

func (u *httpcUp) write(p []byte, deadline int64) (int, error) {
	if u.parallel == nil {
		return u.enqueue(p, deadline)
	}
	u.writeMu.Lock()
	defer u.writeMu.Unlock()
	written := 0
	for len(p) > u.maxBatch {
		n, err := u.enqueue(p[:u.maxBatch], deadline)
		written += n
		if err != nil {
			return written, err
		}
		p = p[n:]
	}
	n, err := u.enqueue(p, deadline)
	return written + n, err
}

func (u *httpcUp) enqueue(p []byte, deadline int64) (int, error) {
	select {
	case <-u.ctx.Done():
		return 0, io.ErrClosedPipe
	default:
	}
	own := getChunk(len(p))
	copy(*own, p)
	select {
	case u.ch <- own:
		return len(p), nil
	default:
	}
	if deadline == 0 {
		select {
		case u.ch <- own:
			return len(p), nil
		case <-u.ctx.Done():
			putChunk(own)
			return 0, io.ErrClosedPipe
		}
	}
	t := time.NewTimer(time.Until(time.Unix(0, deadline)))
	defer t.Stop()
	select {
	case u.ch <- own:
		return len(p), nil
	case <-u.ctx.Done():
		putChunk(own)
		return 0, io.ErrClosedPipe
	case <-t.C:
		putChunk(own)
		return 0, os.ErrDeadlineExceeded
	}
}

func (u *httpcUp) next() (seqChunk, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	own := u.carry
	u.carry = nil
	if own == nil {
		select {
		case own = <-u.ch:
		case <-u.ctx.Done():
			return seqChunk{}, false
		}
	}
	if u.minGap > 0 && !u.lastSend.IsZero() {
		if d := u.minGap - time.Since(u.lastSend); d > 0 {
			t := time.NewTimer(d)
			select {
			case <-t.C:
			case <-u.ctx.Done():
				t.Stop()
				putChunk(own)
				return seqChunk{}, false
			}
		}
	}
	total := len(*own)
	u.parts = append(u.parts[:0], own)
	var wait <-chan time.Time
	if u.parallel != nil && total >= 1000 && total < u.maxBatch {
		timer := time.NewTimer(2 * time.Millisecond)
		defer timer.Stop()
		wait = timer.C
	}
drain:
	for total < u.maxBatch {
		var more *[]byte
		select {
		case more = <-u.ch:
		default:
			if wait == nil {
				break drain
			}
			select {
			case more = <-u.ch:
			case <-wait:
				break drain
			case <-u.ctx.Done():
				break drain
			}
		}
		if total+len(*more) > u.maxBatch {
			u.carry = more
			break drain
		}
		u.parts = append(u.parts, more)
		total += len(*more)
	}
	if len(u.parts) > 1 {
		own = getChunk(total)
		buf := (*own)[:0]
		for _, p := range u.parts {
			buf = append(buf, *p...)
			putChunk(p)
		}
	}
	clear(u.parts)
	u.lastSend = time.Now()
	sc := seqChunk{u.seq, *own, own}
	u.seq++
	return sc, true
}

func (u *httpcUp) worker() {
	for {
		sc, ok := u.next()
		if !ok {
			return
		}
		if err := u.post(sc); err != nil {
			u.once.Do(u.fail)
			return
		}
	}
}

func (u *httpcUp) post(sc seqChunk) error {
	if u.parallel != nil {
		return u.postRange(sc)
	}
	ctx, cancel := context.WithTimeout(u.ctx, writeTimeout)
	defer cancel()
	var writing atomic.Int32
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn:      func(httptrace.GotConnInfo) { writing.Add(1) },
		WroteRequest: func(httptrace.WroteRequestInfo) { writing.Add(-1) },
	})
	req, err := http.NewRequestWithContext(ctx, "POST", u.urlFor(sc.seq), bytes.NewReader(sc.data))
	if err != nil {
		return err
	}
	u.setHdr(req)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := u.hc.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("httpc: up seq %d got HTTP %d", sc.seq, resp.StatusCode)
	}
	if writing.Load() == 0 {
		putChunk(sc.own)
	}
	return nil
}

func (b *TCP) establishHTTPC() (net.Conn, string, string, error) {
	dialAddr, host, ech, err := b.edgeTarget("httpc")
	if err != nil {
		return nil, "", "", err
	}
	conn, err := b.dialHTTPCOnce(dialAddr, host, ech)

	if err != nil && b.wsTLS && len(ech) > 0 {
		if retry, ok := echRetry(err); ok {
			ech = retry
			log.Printf("core/http: ECH self-heal for %s (%s) — stale key rejected, retrying with fresh key %s",
				host, dialAddr, base64.StdEncoding.EncodeToString(ech))
			conn, err = b.dialHTTPCOnce(dialAddr, host, ech)
			if err == nil {
				b.noteECHSelfHeal(host, ech)
			}
		}
	}

	if err != nil {
		return nil, dialAddr, "", err
	}
	return conn, dialAddr, activeLabel(dialAddr, host), nil
}

func (b *TCP) dialHTTPCOnce(dialAddr, host string, ech []byte) (net.Conn, error) {
	if b.usesDownloadRanges() {
		return b.dialUploadSession(dialAddr, host, ech)
	}
	return b.dialHTTPCEndpoint(dialAddr, host, ech, b.wsTLS)
}

type sessionSocket struct {
	net.Conn
	stop func() bool
}

func (c *sessionSocket) Close() error {
	c.stop()
	return c.Conn.Close()
}

func (b *TCP) dialHTTPCEndpoint(dialAddr, host string, ech []byte, useTLS bool) (net.Conn, error) {
	h2 := b.httpcMode == "grpc"
	session, cancel := context.WithCancel(context.Background())
	var parallel *cdnUpload
	var rt http.RoundTripper
	var closeIdle func()
	dial := func(ctx context.Context) (net.Conn, error) {
		raw, err := dialFromBand(ctx, func() *net.Dialer { return b.dialer(connectTimeout) }, dialAddr)
		if err != nil {
			return nil, err
		}
		c := &sessionSocket{Conn: raw, stop: context.AfterFunc(session, func() { raw.Close() })}
		if useTLS {
			alpn := []string{"http/1.1"}
			if h2 {
				alpn = []string{"h2"}
			}
			stop := context.AfterFunc(ctx, func() { raw.Close() })
			secured, err := uEdgeHandshake(b.fragWrap(raw, host, ech), host, ech, b.wsRoots, alpn, h2, handshakeTimeout)
			if !stop() {
				c.Close()
				return nil, ctx.Err()
			}
			if err != nil {
				c.Close()
				return nil, stageErr{stageTLS, err}
			}
			c.Conn = secured
		}
		return c, nil
	}
	if h2 {
		tr := &http2.Transport{
			AllowHTTP:          !useTLS,
			DisableCompression: true,
			DialTLSContext: func(ctx context.Context, _, _ string, _ *tls.Config) (net.Conn, error) {
				return dial(ctx)
			},
		}
		rt, closeIdle = tr, tr.CloseIdleConnections
	} else {
		tr := &http.Transport{MaxIdleConns: upWorkers * 4, MaxIdleConnsPerHost: upWorkers * 2, IdleConnTimeout: 90 * time.Second}
		connect := func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) }
		if useTLS {
			if b.httpc && b.httpDirectOrigin != "" && !b.httpDirectUpload && len(ech) > 0 {
				sockets := &downloadSockets{ctx: session, ready: make(chan net.Conn), slots: make(chan struct{}, upWorkers), dial: dial}
				parallel = newCDNUpload(sockets, upWorkers, upMinGap)
				tr.DisableKeepAlives = true
				tr.DialTLSContext = func(try context.Context, _, _ string) (net.Conn, error) { return sockets.take(try) }
			} else {
				tr.DialTLSContext = connect
			}
		} else {
			tr.DialContext = connect
		}
		rt, closeIdle = tr, tr.CloseIdleConnections
	}
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	sid := randSID()
	base := scheme + "://" + host + b.wsPath
	hc := &http.Client{Transport: rt}
	setHdr := browserHeaders
	if b.httpcMode == "grpc" {
		setHdr = grpcHeaders
	}

	var conn net.Conn
	var err error
	switch b.httpcMode {
	case "grpc":
		conn, err = b.dialHTTPCGrpc(hc, closeIdle, session, cancel, base, sid, dialAddr, setHdr)
	default:
		conn, err = b.dialHTTPCPost(hc, closeIdle, session, cancel, base, sid, dialAddr, setHdr, parallel)
	}
	if err != nil {
		cancel()
		closeIdle()
	}
	return conn, err
}

func doWithHeaderTimeout(hc *http.Client, req *http.Request, d time.Duration) (*http.Response, error) {
	type doRes struct {
		resp *http.Response
		err  error
	}
	ch := make(chan doRes, 1)
	go func() { r, e := hc.Do(req); ch <- doRes{r, e} }()
	select {
	case r := <-ch:
		return r.resp, r.err
	case <-time.After(d):
		return nil, fmt.Errorf("httpc: response-header timeout (%s)", d)
	}
}

const grpcMaxMsg = 1 << 20

func grpcAppendFrame(dst, p []byte) []byte {
	var hunk [1 + binary.MaxVarintLen64]byte
	hunk[0] = 0x0a
	h := 1 + binary.PutUvarint(hunk[1:], uint64(len(p)))
	dst = append(dst, 0, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(dst[len(dst)-4:], uint32(h+len(p)))
	dst = append(dst, hunk[:h]...)
	return append(dst, p...)
}

func grpcUnhunk(msg []byte) []byte {
	if len(msg) >= 1 && msg[0] == 0x0a {
		if n, adv := binary.Uvarint(msg[1:]); adv > 0 && n <= uint64(len(msg)) {
			if start, end := 1+adv, 1+adv+int(n); end <= len(msg) {
				return msg[start:end]
			}
		}
	}
	return msg
}

type grpcFramingWriter struct{ w io.Writer }

func (g *grpcFramingWriter) Write(p []byte) (int, error) {
	own := getChunk(5 + 1 + binary.MaxVarintLen64 + len(p))
	if _, err := g.w.Write(grpcAppendFrame((*own)[:0], p)); err != nil {
		return 0, err
	}
	putChunk(own)
	return len(p), nil
}

type grpcDeframingReader struct {
	r   io.Reader
	buf []byte
	own *[]byte
}

func (g *grpcDeframingReader) Read(p []byte) (int, error) {
	for len(g.buf) == 0 {
		putChunk(g.own)
		g.own = nil
		var hdr [5]byte
		if _, err := io.ReadFull(g.r, hdr[:]); err != nil {
			return 0, err
		}

		if hdr[0] != 0 {
			return 0, fmt.Errorf("http/grpc: message came back compressed (flag %d) — this path compresses gRPC "+
				"messages, which the carrier cannot decode; turn message compression off for it at the CDN", hdr[0])
		}
		msgLen := binary.BigEndian.Uint32(hdr[1:5])
		if msgLen > grpcMaxMsg {
			return 0, fmt.Errorf("http/grpc: message too large (%d)", msgLen)
		}
		if msgLen == 0 {
			continue
		}
		own := getChunk(int(msgLen))
		if _, err := io.ReadFull(g.r, *own); err != nil {
			putChunk(own)
			return 0, err
		}
		g.own = own
		g.buf = grpcUnhunk(*own)
	}
	n := copy(p, g.buf)
	g.buf = g.buf[n:]
	if len(g.buf) == 0 {
		putChunk(g.own)
		g.own = nil
	}
	return n, nil
}

func (g *grpcDeframingReader) Close() error {
	if c, ok := g.r.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

func (b *TCP) openGrpcStream(hc *http.Client, ctx context.Context, base, sid string, i int, setHdr func(*http.Request)) (*http.Response, *io.PipeWriter, error) {
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, "POST", base+"?s="+sid+"&d="+strconv.Itoa(i), pr)
	if err != nil {
		pw.Close()
		return nil, nil, err
	}
	setHdr(req)
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	req.ContentLength = -1
	resp, err := doWithHeaderTimeout(hc, req, httpcHeaderWait)
	if err != nil {
		pw.Close()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		pw.Close()
		if resp.StatusCode == http.StatusForbidden {
			return nil, nil, edgeHTTPErr{errors.New("http/grpc: got HTTP 403 — enable gRPC on the zone (Cloudflare: Network -> gRPC) " +
				"or use ws / http; the application/grpc content-type alone triggers it")}
		}
		return nil, nil, edgeHTTPErr{fmt.Errorf("http/grpc: got HTTP %d (want 200)", resp.StatusCode)}
	}
	return resp, pw, nil
}

func (b *TCP) runGrpcStream(hc *http.Client, ctx context.Context, base, sid string, i int, setHdr func(*http.Request), tx *stripeTx, q *reseq, fail func(), first *http.Response, firstPW *io.PipeWriter) {
	resp, pw := first, firstPW
	for {
		if resp == nil {
			var err error
			if resp, pw, err = b.openGrpcStream(hc, ctx, base, sid, i, setHdr); err != nil {
				resp = nil
				select {
				case <-ctx.Done():
					return
				case <-time.After(stripeRetry):
				}
				continue
			}
		}
		q.attach(1)
		read := make(chan struct{})
		go func(resp *http.Response, pw *io.PipeWriter) {
			readStripe(&grpcDeframingReader{r: resp.Body}, q, fail)
			pw.Close()
			close(read)
		}(resp, pw)
		tx.serve(ctx, &grpcFramingWriter{w: pw}, func() {}, nil)
		pw.Close()
		resp.Body.Close()
		<-read
		if q.attach(-1) == 0 {
			fail()
			return
		}
		resp, pw = nil, nil
		select {
		case <-ctx.Done():
			return
		case <-time.After(stripeRetry):
		}
	}
}

func newHTTPCClientConn(dialAddr string, cancel, closeIdle func()) (*httpcConn, *io.PipeWriter, func()) {
	pr, pw := io.Pipe()
	conn := &httpcConn{r: pr, ra: strAddr(dialAddr), la: strAddr("http-client")}
	conn.closeFn = func() { cancel(); pw.Close(); closeIdle() }
	return conn, pw, func() { conn.Close() }
}

func (b *TCP) dialHTTPCGrpc(hc *http.Client, closeIdle func(), ctx context.Context, cancel func(), base, sid, dialAddr string, setHdr func(*http.Request)) (net.Conn, error) {
	first, firstPW, err := b.openGrpcStream(hc, ctx, base, sid, 0, setHdr)
	if err != nil {
		cancel()
		return nil, err
	}
	conn, pw, fail := newHTTPCClientConn(dialAddr, cancel, closeIdle)
	tx := newStripeTx(ctx.Done())
	conn.aw = tx
	q := newReseq(pw, maxStripePend(1))
	go b.runGrpcStream(hc, ctx, base, sid, 0, setHdr, tx, q, fail, first, firstPW)
	for i := 1; i < carrierStreams; i++ {
		go b.runGrpcStream(hc, ctx, base, sid, i, setHdr, tx, q, fail, nil, nil)
	}
	return conn, nil
}

func (b *TCP) openDownStream(hc *http.Client, ctx context.Context, base, sid string, i int, setHdr func(*http.Request)) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", base+"?s="+sid+"&d="+strconv.Itoa(i), nil)
	if err != nil {
		return nil, err
	}
	setHdr(req)
	resp, err := doWithHeaderTimeout(hc, req, httpcHeaderWait)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, edgeHTTPErr{fmt.Errorf("httpc: down got HTTP %d (want 200)", resp.StatusCode)}
	}
	if enc := resp.Header.Get("Content-Encoding"); downstreamUnusable(enc) {
		resp.Body.Close()
		return nil, edgeHTTPErr{fmt.Errorf("httpc: down came back %s-encoded — this edge compresses the downstream, "+
			"which the carrier cannot decode; turn compression off for this path at the CDN", enc)}
	}
	return resp, nil
}

func (b *TCP) runDownStream(hc *http.Client, ctx context.Context, base, sid string, i int, setHdr func(*http.Request), q *reseq, fail func()) {
	for {
		if resp, err := b.openDownStream(hc, ctx, base, sid, i, setHdr); err == nil {
			readStripe(resp.Body, q, fail)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(stripeRetry):
		}
	}
}

func (b *TCP) dialHTTPCPost(hc *http.Client, closeIdle func(), ctx context.Context, cancel func(), base, sid, dialAddr string, setHdr func(*http.Request), parallel *cdnUpload) (net.Conn, error) {
	readClient, readBase, postID := hc, base, sid
	if b.httpDirectOrigin != "" {
		noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		hc.CheckRedirect = noRedirect
		direct := &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialFromBand(ctx, func() *net.Dialer { return b.dialer(connectTimeout) }, addr)
		}}
		readClient = &http.Client{Transport: direct, CheckRedirect: noRedirect}
		readBase = "http://" + b.httpDirectOrigin + b.wsPath
		if b.httpDirectUpload {
			hc, readClient = readClient, hc
			base, readBase = readBase, base
		}
		postID = directPostID(b.psk, sid)
		closeEdge := closeIdle
		closeIdle = func() {
			direct.CloseIdleConnections()
			closeEdge()
		}
	}
	first, err := b.openDownStream(readClient, ctx, readBase, sid, 0, setHdr)
	if err == nil && b.httpDirectOrigin != "" {
		err = checkHTTPPostPath(ctx, hc, base, postID, setHdr)
	}
	if err != nil {
		cancel()
		if first != nil {
			first.Body.Close()
		}
		readClient.CloseIdleConnections()
		return nil, err
	}
	urlFor := func(seq uint64) string {
		return base + "?s=" + postID + "&seq=" + strconv.FormatUint(seq, 10)
	}
	conn, pw, fail := newHTTPCClientConn(dialAddr, cancel, closeIdle)
	q := newReseq(pw, maxStripePend(carrierStreams))
	go func() {
		readStripe(first.Body, q, fail)
		b.runDownStream(readClient, ctx, readBase, sid, 0, setHdr, q, fail)
	}()
	for i := 1; i < carrierStreams; i++ {
		go b.runDownStream(readClient, ctx, readBase, sid, i, setHdr, q, fail)
	}
	conn.aw = newHTTPCUp(ctx, hc, urlFor, setHdr, fail, parallel)
	return conn, nil
}

type httpcSession struct {
	upR   *io.PipeReader
	upW   *io.PipeWriter
	up    *reseq
	down  *stripeTx
	done  chan struct{}
	start sync.Once
	end   sync.Once
}

func directPostID(psk, readID string) string {
	mac := hmac.New(sha256.New, []byte(psk))
	mac.Write([]byte("http-direct-post:" + readID))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

func checkHTTPPostPath(ctx context.Context, hc *http.Client, base, id string, setHdr func(*http.Request)) error {
	probe, cancel := context.WithTimeout(ctx, httpcHeaderWait)
	defer cancel()
	req, err := http.NewRequestWithContext(probe, http.MethodPost, base+"?s="+id, nil)
	if err != nil {
		return err
	}
	setHdr(req)
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		return edgeHTTPErr{fmt.Errorf("httpc: CDN session check got HTTP %d", resp.StatusCode)}
	}
	return nil
}

func (b *TCP) httpcGetOrCreate(sid string) *httpcSession {
	b.httpcMu.Lock()
	defer b.httpcMu.Unlock()
	if s := b.httpcSessions[sid]; s != nil {
		return s
	}
	s := newHTTPCSession()
	b.httpcSessions[sid] = s
	return s
}

func newHTTPCSession() *httpcSession {
	pr, pw := io.Pipe()
	done := make(chan struct{})
	return &httpcSession{upR: pr, upW: pw, up: newReseq(pw, maxPendBytes()), down: newStripeTx(done), done: done}
}

func (b *TCP) httpcLookup(sid string) *httpcSession {
	b.httpcMu.Lock()
	defer b.httpcMu.Unlock()
	return b.httpcSessions[sid]
}

func maxPendBytes() int {
	if n := 2 * upWorkers * maxUpBatch; n > 4<<20 {
		return n
	}
	return 4 << 20
}

func (s *httpcSession) close(b *TCP, sid string) {
	s.end.Do(func() {
		close(s.done)
		s.upW.Close()
		s.upR.Close()
		b.httpcMu.Lock()
		delete(b.httpcSessions, sid)
		b.httpcMu.Unlock()
	})
}

func (s *httpcSession) startConn(b *TCP, sid, remote string) {
	s.start.Do(func() {
		go b.handleServerConn(&httpcConn{
			r:       s.upR,
			aw:      s.down,
			ra:      strAddr(remote),
			la:      strAddr("http-server"),
			closeFn: func() { s.close(b, sid) },
		})
	})
}

func (b *TCP) serveHTTPCGrpc(w http.ResponseWriter, r *http.Request, sid string) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("grpc-encoding", "identity")
	w.Header().Set("Trailer", "grpc-status")
	w.WriteHeader(http.StatusOK)
	fl.Flush()

	s := b.httpcGetOrCreate(sid)
	s.startConn(b, sid, r.RemoteAddr)
	s.up.attach(1)
	defer func() {
		if s.up.attach(-1) == 0 {
			s.close(b, sid)
		}
	}()
	read := make(chan struct{})
	go func() {
		readStripe(&grpcDeframingReader{r: r.Body}, s.up, func() { s.close(b, sid) })
		close(read)
	}()
	s.down.serve(r.Context(), &grpcFramingWriter{w: w}, fl.Flush, http.NewResponseController(w).SetWriteDeadline)
	<-read
	w.Header().Set("grpc-status", "0")
}

func readPostBody(r *http.Request, pool bool) ([]byte, *[]byte, error) {
	cl := r.ContentLength
	if cl < 0 || cl >= maxPostBody {
		data, err := io.ReadAll(io.LimitReader(r.Body, maxPostBody))
		return data, nil, err
	}
	var own *[]byte
	var buf []byte
	if pool {
		own = getChunk(int(cl))
		buf = *own
	} else {
		buf = make([]byte, cl)
	}
	m := 0
	var tail [1]byte
	for {
		dst := buf[m:]
		if m == len(buf) {
			dst = tail[:]
		}
		k, err := r.Body.Read(dst)
		if m == len(buf) && k > 0 {
			return buf, own, io.ErrUnexpectedEOF
		}
		m += k
		if err == io.EOF {
			if m != len(buf) {
				return buf[:m], own, io.ErrUnexpectedEOF
			}
			return buf[:m], own, nil
		}
		if err != nil {
			return buf[:m], own, err
		}
	}
}

func (b *TCP) httpcHandler(w http.ResponseWriter, r *http.Request) {
	if b.cdnPaths.up != "" {
		if r.URL.Path != b.wsPath {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		switch {
		case b.cdnPaths.down == "chunked" && q.Has("download"):
			b.servePathDownload(w, r)
			return
		case b.cdnPaths.up == "chunked" && q.Has("upload"):
			b.servePathUpload(w, r)
			return
		case !b.httpc:
			b.servePathWS(w, r)
			return
		}
	}
	grpc := r.Method == http.MethodPost && strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc")
	if b.usesDownloadRanges() && r.URL.Query().Has("download") {
		b.handleDownload(w, r)
		return
	}
	if b.httpDirectOrigin != "" || b.cdnPaths.up != "" {
		if b.httpcMode == "grpc" {
			if r.ProtoMajor != 2 || !grpc {
				http.NotFound(w, r)
				return
			}
		} else if grpc {
			http.NotFound(w, r)
			return
		}
	}

	sid := r.URL.Query().Get("s")
	if len(sid) != 32 || strings.Trim(sid, "0123456789abcdef") != "" {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	if grpc {
		b.serveHTTPCGrpc(w, r, sid)
		return
	}
	if r.Method == http.MethodPost {
		s := b.httpcLookup(sid)
		if s == nil {
			http.Error(w, "Not Found", http.StatusNotFound)
			return
		}
		if b.httpDirectOrigin != "" && r.ContentLength == 0 && !r.URL.Query().Has("seq") {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		seq, repair, split, err := parseUploadSeq(r.URL.Query().Get("seq"), r.ContentLength)
		if err != nil || (split > 0 && b.httpDirectOrigin == "") {
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}
		data, own, rerr := readPostBody(r, split == 0 && s.up.due(seq))
		if rerr != nil {
			log.Printf("core/http: truncated upstream chunk seq=%d (%d bytes read): %v — dropping so the client re-dials", seq, len(data), rerr)
			putChunk(own)
			http.Error(w, "", http.StatusBadRequest)
			return
		}
		if !s.up.deliverParts(seq, repair, split, data, own) {
			http.Error(w, "", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	if b.httpDirectOrigin != "" {
		sid = directPostID(b.psk, sid)
	}

	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "", http.StatusInternalServerError)
		return
	}
	s := b.httpcGetOrCreate(sid)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fl.Flush()

	s.startConn(b, sid, r.RemoteAddr)
	s.down.serve(r.Context(), w, fl.Flush, http.NewResponseController(w).SetWriteDeadline)
}

func (b *TCP) runHTTPCServer() {
	mux := http.NewServeMux()
	mux.HandleFunc(b.wsPath, b.httpcHandler)

	h2s := &http2.Server{}
	if n := wantTCPBuf(); n > 0 {
		h2s.MaxUploadBufferPerConnection = int32(n)
		h2s.MaxUploadBufferPerStream = int32(n)
	}
	srv := &http.Server{Handler: h2c.NewHandler(mux, h2s)}
	if b.httpDirectOrigin != "" || b.cdnPaths.up != "" {
		srv.ReadHeaderTimeout = httpcHeaderWait
	}
	b.httpSrv.Store(srv)
	if err := srv.Serve(b.lns[0]); err != nil && !b.closed.Load() {
		log.Printf("core/http: server: %v", err)
	}
}
