package packet

import (
	"container/heap"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type downloadSockets struct {
	ctx   context.Context
	ready chan net.Conn
	slots chan struct{}
	dial  func(context.Context) (net.Conn, error)
}

func (p *downloadSockets) prepare(target int) {
	for range min(cap(p.slots), target) - len(p.slots) {
		select {
		case <-p.ctx.Done():
			return
		case p.slots <- struct{}{}:
		default:
			return
		}
		go func() {
			defer func() { <-p.slots }()
			c, err := p.dial(p.ctx)
			if err != nil {
				return
			}
			t := time.NewTimer(5 * time.Second)
			defer t.Stop()
			select {
			case p.ready <- c:
				return
			case <-p.ctx.Done():
			case <-t.C:
			}
			c.Close()
		}()
	}
}
func (p *downloadSockets) take(ctx context.Context) (net.Conn, error) {
	select {
	case c := <-p.ready:
		return c, nil
	default:
	}
	select {
	case c := <-p.ready:
		return c, nil
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
		return p.dial(ctx)
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-p.ctx.Done():
		return nil, p.ctx.Err()
	}
}

type downPiece struct {
	at   uint64
	data []byte
}
type pieceQueue []downPiece

func (q pieceQueue) Len() int           { return len(q) }
func (q pieceQueue) Less(i, j int) bool { return q[i].at < q[j].at }
func (q pieceQueue) Swap(i, j int)      { q[i], q[j] = q[j], q[i] }
func (q *pieceQueue) Push(v any)        { *q = append(*q, v.(downPiece)) }
func (q *pieceQueue) Pop() any {
	a := *q
	i := len(a) - 1
	v := a[i]
	a[i] = downPiece{}
	*q = a[:i]
	return v
}

type downloadStats struct{ gets, handshakes, partial, repairs, full, small atomic.Uint64 }

func downloadSuffix(id, at uint64, count int) string {
	if count > 0 {
		return "&at=" + strconv.FormatUint(at, 10) + "&n=" + strconv.Itoa(count)
	}
	return "&next=" + strconv.FormatUint(id, 10)
}

func readDownload(ctx context.Context, h *http.Client, link string, at uint64, count int, stats *downloadStats) (downPiece, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return downPiece{}, err
	}
	req.Close = true
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Cache-Control", "no-store")
	resp, err := h.Do(req)
	if err != nil {
		return downPiece{}, err
	}
	defer resp.Body.Close()
	if count == 0 && resp.StatusCode == http.StatusNoContent {
		return downPiece{}, nil
	}
	n := int(resp.ContentLength)
	if resp.StatusCode != http.StatusPartialContent || n < 1 || n > downloadBlock || downstreamUnusable(resp.Header.Get("Content-Encoding")) {
		return downPiece{}, fmt.Errorf("CDN download: unexpected HTTP %d or length %d", resp.StatusCode, n)
	}
	hdr := resp.Header.Get("Content-Range")
	if count == 0 {
		prefix, _, ok := strings.Cut(strings.TrimPrefix(hdr, "bytes "), "-")
		if !ok {
			return downPiece{}, fmt.Errorf("invalid download range")
		}
		at, err = strconv.ParseUint(prefix, 10, 64)
		if err != nil {
			return downPiece{}, err
		}
	} else if count != n {
		return downPiece{}, fmt.Errorf("CDN changed range length")
	}
	if hdr != rangeText(at, n) || at+uint64(n) < at {
		return downPiece{}, fmt.Errorf("CDN changed download offset")
	}
	data := make([]byte, n)
	timer := time.AfterFunc(180*time.Millisecond, func() { resp.Body.Close() })
	defer timer.Stop()
	k, err := io.ReadFull(resp.Body, data)
	if err != nil {
		stats.partial.Add(1)
	}
	if k == downloadBlock {
		stats.full.Add(1)
	} else if k > 0 {
		stats.small.Add(1)
	}
	return downPiece{at, data[:k]}, err
}

func receiveDownload(ctx context.Context, fetch func(context.Context, uint64, int) (downPiece, error), block int, br io.Reader, pw *io.PipeWriter, up *uploadWriter, sockets *downloadSockets, stats *downloadStats) error {
	var limit atomic.Uint64
	notice := make(chan struct{}, 1)
	ended := make(chan error, 1)
	go func() {
		var word [8]byte
		for {
			_, e := io.ReadFull(br, word[:])
			if e != nil {
				ended <- e
				return
			}
			n := binary.BigEndian.Uint64(word[:])
			floor := up.consumed.Load()
			if n < limit.Load() || (n > floor && n-floor > downloadWindow) {
				ended <- fmt.Errorf("invalid download window")
				return
			}
			limit.Store(n)
			select {
			case notice <- struct{}{}:
			default:
			}
		}
	}()
	type result struct {
		p      downPiece
		repair bool
		asked  uint64
	}
	results := make(chan result, downloadWorkers+2)
	start := func(at uint64, n int) {
		go func() {
			timeout := 8 * time.Second
			if n != 0 {
				timeout = 550 * time.Millisecond
			}
			attempt, cancel := context.WithTimeout(ctx, timeout)
			p, e := fetch(attempt, at, n)
			cancel()
			if e != nil && n == 0 && len(p.data) == 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(100 * time.Millisecond):
				}
			}
			select {
			case results <- result{p: p, repair: n > 0, asked: at}:
			case <-ctx.Done():
			}
		}()
	}
	var pending pieceQueue
	pendingBytes := 0
	var floor, lastAck uint64
	var burst, gap, lastRepair, stuck time.Time
	repairs := make(map[uint64]int)
	activeRepairs := 0
	var polls int
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		end := limit.Load()
		now := time.Now()
		var wake <-chan time.Time
		if end > floor+4096 {
			burst = now.Add(time.Second)
		}
		target := 6
		if now.Before(burst) {
			target = downloadWorkers
		}
		if polls < target {
			sockets.prepare(min(20, max(2, (target-polls)/2)))
		}
		for polls < target {
			polls++
			start(0, 0)
		}
		if end > floor || (len(pending) > 0 && pending[0].at > floor) {
			if stuck.IsZero() {
				stuck = now
			}
			if now.Sub(stuck) > handshakeTimeout {
				return fmt.Errorf("CDN made no progress at %d", floor)
			}
			delay := 160 * time.Millisecond
			if len(pending) > 0 {
				delay = 50 * time.Millisecond
			}
			if gap.IsZero() {
				gap = now
			}
			retryDelay := 50 * time.Millisecond
			if repairs[floor] > 0 {
				retryDelay = 270 * time.Millisecond
			}
			if now.Sub(gap) >= delay && activeRepairs < 8 && repairs[floor] < 2 && now.Sub(lastRepair) >= retryDelay {
				upto := end
				if len(pending) > 0 {
					upto = pending[0].at
				}
				if upto > floor {
					n := min(uint64(block), upto-floor)
					stats.repairs.Add(1)
					repairs[floor]++
					activeRepairs++
					lastRepair = now
					start(floor, int(n))
				}
			}
			timer.Reset(25 * time.Millisecond)
			wake = timer.C
		} else {
			stuck = time.Time{}
			gap = time.Time{}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-ended:
			return err
		case <-notice:
		case <-wake:
		case out := <-results:
			if out.repair {
				activeRepairs--
				repairs[out.asked]--
				if repairs[out.asked] == 0 {
					delete(repairs, out.asked)
				}
			} else {
				polls--
			}
			p := out.p
			if len(p.data) == 0 {
				continue
			}
			if p.at+uint64(len(p.data)) <= floor {
				continue
			}
			if p.at+uint64(len(p.data))-floor > downloadWindow {
				return fmt.Errorf("CDN range exceeded the download window")
			}
			if len(pending) > downloadWindow/64 || pendingBytes+len(p.data) > 2*downloadWindow {
				return fmt.Errorf("CDN sent too many disjoint ranges")
			}
			heap.Push(&pending, p)
			pendingBytes += len(p.data)
			before := floor
			for len(pending) > 0 && pending[0].at <= floor {
				b := heap.Pop(&pending).(downPiece)
				pendingBytes -= len(b.data)
				if skip := floor - b.at; skip < uint64(len(b.data)) {
					n, err := pw.Write(b.data[skip:])
					floor += uint64(n)
					if err != nil {
						return err
					}
				}
			}
			if floor != before {
				lastRepair = time.Time{}
				gap = time.Time{}
				stuck = time.Time{}
				up.consumed.Store(floor)
			}
			if floor-lastAck >= downloadWindow/8 {
				if _, err := up.write(nil, time.Now().Add(writeTimeout).UnixNano()); err != nil {
					return err
				}
				lastAck = floor
			}
		}
	}
}

func checkDownloadSession(ctx context.Context, hc *http.Client, base, key string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"&check=1", nil)
	if err != nil {
		return err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("X-Download-Session") != key {
		return fmt.Errorf("CDN download session check: HTTP %d", resp.StatusCode)
	}
	return nil
}

func (b *TCP) dialUploadSession(addr, host string, ech []byte) (net.Conn, error) {
	ctx, cancel := context.WithCancel(context.Background())
	sid := randSID()
	c, br, err := b.openUpload(ctx, sid)
	if err != nil {
		cancel()
		return nil, err
	}
	return b.attachDownload(ctx, cancel, c, br, sid, addr, host, ech)
}

func (b *TCP) cdnSockets(ctx context.Context, addr, host string, ech []byte, workers int, stats *downloadStats) *downloadSockets {
	alpn := []string{"http/1.1"}
	grpc := b.httpcMode == "grpc"
	if grpc {
		alpn = []string{"h2"}
	}
	dial := func(try context.Context) (net.Conn, error) {
		lease, endLease := context.WithCancel(try)
		defer endLease()
		detach := context.AfterFunc(ctx, endLease)
		defer detach()
		raw, e := dialFromBand(lease, func() *net.Dialer { return b.dialer(connectTimeout) }, addr)
		if e != nil {
			return nil, e
		}
		stop := context.AfterFunc(lease, func() { raw.Close() })
		conn, e := uEdgeHandshake(b.fragWrap(raw, host, ech), host, ech, b.wsRoots, alpn, grpc, handshakeTimeout)
		if !stop() {
			raw.Close()
			return nil, lease.Err()
		}
		if e != nil {
			raw.Close()
			return nil, e
		}
		if stats != nil {
			stats.handshakes.Add(1)
		}
		return conn, nil
	}
	return &downloadSockets{ctx: ctx, ready: make(chan net.Conn), slots: make(chan struct{}, workers), dial: dial}
}

func (b *TCP) attachDownload(ctx context.Context, cancel context.CancelFunc, c net.Conn, br io.Reader, sid, addr, host string, ech []byte) (net.Conn, error) {
	var err error
	stats := &downloadStats{}
	sockets := b.cdnSockets(ctx, addr, host, ech, downloadWorkers, stats)
	tr := &http.Transport{DisableCompression: true, DisableKeepAlives: true, MaxConnsPerHost: downloadWorkers + 8, DialTLSContext: func(try context.Context, _, _ string) (net.Conn, error) { return sockets.take(try) }}
	hc := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	key := downloadKey(b.psk, "read", sid)
	base := "https://" + host + b.wsPath + "?download=" + key
	probe, stop := context.WithTimeout(ctx, handshakeTimeout)
	defer stop()
	fetch := func(try context.Context, at uint64, n int) (downPiece, error) {
		link := base + downloadSuffix(stats.gets.Add(1), at, n)
		if b.framedDownload() {
			return b.readDownloadFrame(try, sockets, link, at, n, stats)
		}
		return readDownload(try, hc, link, at, n, stats)
	}
	if b.framedDownload() {
		_, err = b.readDownloadFrame(probe, sockets, base+"&check=1", 0, downloadProbe, stats)
	} else {
		err = checkDownloadSession(probe, hc, base, key)
	}
	if err != nil {
		cancel()
		c.Close()
		tr.CloseIdleConnections()
		var requestError *url.Error
		if errors.As(err, &requestError) {
			err = requestError.Err
		}
		return nil, err
	}
	up := &uploadWriter{c: c}
	pr, pw := io.Pipe()
	conn := &httpcConn{r: pr, aw: up, ra: strAddr(addr), la: c.LocalAddr(), closeFn: func() { cancel(); c.Close(); pw.Close(); tr.CloseIdleConnections() }}
	go func() {
		err := receiveDownload(ctx, fetch, b.downloadBlockSize(), br, pw, up, sockets, stats)
		log.Printf("core/http: download ended: %v; bytes=%d requests=%d TLS=%d ECH=%t short=%d repairs=%d full=%d small=%d", err, up.consumed.Load(), stats.gets.Load(), stats.handshakes.Load(), len(ech) > 0, stats.partial.Load(), stats.repairs.Load(), stats.full.Load(), stats.small.Load())
		pw.CloseWithError(err)
		conn.Close()
	}()
	return conn, nil
}
