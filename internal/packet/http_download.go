package packet

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	downloadWindow  = 4 << 20
	downloadBlock   = 24 << 10
	downloadWorkers = 96
	downloadUpgrade = "tnl-upload"
)

func downloadKey(psk, purpose, id string) string {
	h := hmac.New(sha256.New, []byte(psk))
	io.WriteString(h, purpose+":"+id)
	return hex.EncodeToString(h.Sum(nil)[:16])
}

type downloadBuffer struct {
	mu                             sync.Mutex
	data                           []byte
	block                          uint64
	base, end, advertised, claimed uint64
	available                      chan struct{}
	wake                           chan struct{}
	notice                         chan struct{}
	closeOnce                      sync.Once
	done                           chan struct{}
}

func newDownloadBuffer(block int) *downloadBuffer {
	return &downloadBuffer{block: uint64(block), available: make(chan struct{}, 1), notice: make(chan struct{}, 1), done: make(chan struct{})}
}

func (s *downloadBuffer) acknowledge(n uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n > s.end {
		return false
	}
	if n > s.base {
		s.base = n
		if s.wake != nil {
			close(s.wake)
			s.wake = nil
		}
	}
	return true
}

func (s *downloadBuffer) write(p []byte, deadline int64) (int, error) {
	var timeout <-chan time.Time

	written := 0
	for len(p) > 0 {
		s.mu.Lock()
		select {
		case <-s.done:
			s.mu.Unlock()
			return written, net.ErrClosed
		default:
		}
		free := downloadWindow - int(s.end-s.base)
		if free == 0 {
			if s.wake == nil {
				s.wake = make(chan struct{})
			}
			if deadline != 0 && timeout == nil {
				t := time.NewTimer(time.Until(time.Unix(0, deadline)))
				defer t.Stop()
				timeout = t.C
			}
			wake := s.wake
			s.mu.Unlock()
			select {
			case <-s.done:
				return written, net.ErrClosed
			case <-timeout:
				return written, os.ErrDeadlineExceeded
			case <-wake:
			}
			continue
		}
		if s.data == nil {
			s.data = make([]byte, downloadWindow)
		}
		n := min(len(p), free)
		at := int(s.end % downloadWindow)
		k := copy(s.data[at:], p[:n])
		copy(s.data, p[k:n])
		s.end += uint64(n)
		s.mu.Unlock()
		select {
		case s.notice <- struct{}{}:
		default:
		}
		p = p[n:]
		written += n
	}
	return written, nil
}

func (s *downloadBuffer) copyRange(dst []byte, at uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if at < s.base || at > s.end || uint64(len(dst)) > s.end-at {
		return false
	}
	s.readAtLocked(dst, at)
	return true
}

func (s *downloadBuffer) readAtLocked(dst []byte, at uint64) {
	pos := int(at % downloadWindow)
	k := copy(dst, s.data[pos:])
	copy(dst[k:], s.data)
}

func (s *downloadBuffer) close() { s.closeOnce.Do(func() { close(s.done) }) }

func (s *downloadBuffer) publish(c net.Conn, stop <-chan struct{}) {
	defer c.Close()
	defer s.close()
	var word [8]byte
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	var tick <-chan time.Time
	for {
		tail := false
		select {
		case <-s.done:
			return
		case <-stop:
			return
		case <-s.notice:
		case <-tick:
			tail = true
			tick = nil
		}
		s.mu.Lock()
		end := s.end
		n := end
		if !tail {
			n = s.advertised + (end-s.advertised)/s.block*s.block
		}
		changed := n > s.advertised
		s.advertised = n
		s.mu.Unlock()
		if n < end && tick == nil {
			timer.Reset(4 * time.Millisecond)
			tick = timer.C
		}
		if !changed {
			continue
		}
		select {
		case s.available <- struct{}{}:
		default:
		}
		binary.BigEndian.PutUint64(word[:], n)
		c.SetWriteDeadline(time.Now().Add(writeTimeout))
		if _, err := c.Write(word[:]); err != nil {
			return
		}
	}
}

func (s *downloadBuffer) claim(ctx context.Context) (uint64, []byte, bool) {
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		s.mu.Lock()
		at := max(s.claimed, s.base)
		if at < s.advertised {
			n := min(s.block, s.advertised-at)
			s.claimed = at + n
			data := make([]byte, n)
			s.readAtLocked(data, at)
			if s.claimed < s.advertised {
				select {
				case s.available <- struct{}{}:
				default:
				}
			}
			s.mu.Unlock()
			return at, data, true
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return 0, nil, false
		case <-s.done:
			return 0, nil, false
		case <-timer.C:
			return 0, nil, false
		case <-s.available:
		}
	}
}

type uploadReader struct {
	r         io.Reader
	state     *downloadBuffer
	remaining uint32
}

func (u *uploadReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for u.remaining == 0 {
		var h [12]byte
		if _, err := io.ReadFull(u.r, h[:]); err != nil {
			return 0, err
		}
		if !u.state.acknowledge(binary.BigEndian.Uint64(h[:8])) {
			return 0, fmt.Errorf("invalid download acknowledgement")
		}
		u.remaining = binary.BigEndian.Uint32(h[8:])
	}
	n, err := u.r.Read(p[:min(uint64(len(p)), uint64(u.remaining))])
	u.remaining -= uint32(n)
	return n, err
}

type uploadWriter struct {
	c        net.Conn
	mu       sync.Mutex
	consumed atomic.Uint64
}

func (u *uploadWriter) write(p []byte, deadline int64) (int, error) {
	if uint64(len(p)) > 1<<32-1 {
		return 0, fmt.Errorf("upload frame exceeds maximum size")
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	var dl time.Time
	if deadline != 0 {
		dl = time.Unix(0, deadline)
	}
	u.c.SetWriteDeadline(dl)
	var h [12]byte
	binary.BigEndian.PutUint64(h[:8], u.consumed.Load())
	binary.BigEndian.PutUint32(h[8:], uint32(len(p)))
	bufs := net.Buffers{h[:], p}
	n, err := bufs.WriteTo(u.c)
	return max(0, int(n)-len(h)), err
}

func (b *TCP) handleDownload(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	id := q.Get("download")
	if len(id) != 32 || strings.Trim(id, "0123456789abcdef") != "" {
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodPost && strings.EqualFold(r.Header.Get("Upgrade"), downloadUpgrade) {
		if !hmac.Equal([]byte(r.Header.Get("X-Session-Proof")), []byte(downloadKey(b.psk, "open", id))) {
			http.NotFound(w, r)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "upgrade unavailable", http.StatusBadRequest)
			return
		}
		state := newDownloadBuffer(b.downloadBlockSize())
		key := downloadKey(b.psk, "read", id)
		if _, used := b.downloads.LoadOrStore(key, state); used {
			http.Error(w, "session exists", http.StatusConflict)
			return
		}
		defer b.downloads.Delete(key)
		c, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		defer state.close()
		c.SetDeadline(time.Time{})
		if _, err = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: " + downloadUpgrade + "\r\n\r\n"); err != nil {
			return
		}
		if err = rw.Flush(); err != nil {
			return
		}
		go state.publish(c, b.closeCh)
		conn := &httpcConn{r: &uploadReader{r: rw.Reader, state: state}, aw: state, la: c.LocalAddr(), ra: c.RemoteAddr(), closeFn: func() { state.close(); c.Close() }}
		b.handleServerConn(conn)
		return
	}
	value, ok := b.downloads.Load(id)
	if !ok {
		http.NotFound(w, r)
		return
	}
	state := value.(*downloadBuffer)
	if b.framedDownload() {
		b.serveDownloadFrame(w, r, state)
		return
	}
	if r.Method != http.MethodGet {
		http.NotFound(w, r)
		return
	}
	if q.Has("check") {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Download-Session", id)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	at, data, status := state.requestRange(r)
	if status != http.StatusPartialContent {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Cache-Control", "private, no-store, no-transform")
	h.Set("Content-Length", strconv.Itoa(len(data)))
	h.Set("Content-Range", rangeText(at, len(data)))
	w.WriteHeader(http.StatusPartialContent)
	w.Write(data)
}

func (state *downloadBuffer) requestRange(r *http.Request) (uint64, []byte, int) {
	q := r.URL.Query()
	var at uint64
	var data []byte
	if q.Has("next") {
		var ok bool
		at, data, ok = state.claim(r.Context())
		if !ok {
			return 0, nil, http.StatusNoContent
		}
	} else {
		start, e1 := strconv.ParseUint(q.Get("at"), 10, 64)
		n, e2 := strconv.Atoi(q.Get("n"))
		if e1 != nil || e2 != nil || n < 1 || uint64(n) > state.block {
			return 0, nil, http.StatusRequestedRangeNotSatisfiable
		}
		at = start
		data = make([]byte, n)
		if !state.copyRange(data, at) {
			return 0, nil, http.StatusRequestedRangeNotSatisfiable
		}
	}
	return at, data, http.StatusPartialContent
}

func rangeText(at uint64, n int) string { return fmt.Sprintf("bytes %d-%d/*", at, at+uint64(n)-1) }

func (b *TCP) openUpload(ctx context.Context, id string) (net.Conn, *bufio.Reader, error) {
	c, err := dialFromBand(ctx, func() *net.Dialer { return b.dialer(connectTimeout) }, b.httpDirectOrigin)
	if err != nil {
		return nil, nil, err
	}
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+b.httpDirectOrigin+b.wsPath+"?download="+id, nil)
	if err == nil {
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", downloadUpgrade)
		req.Header.Set("X-Session-Proof", downloadKey(b.psk, "open", id))
		err = req.Write(c)
	}
	br := bufio.NewReader(c)
	if err == nil {
		var resp *http.Response
		resp, err = http.ReadResponse(br, req)
		if err == nil && (resp.StatusCode != http.StatusSwitchingProtocols || !strings.EqualFold(resp.Header.Get("Upgrade"), downloadUpgrade)) {
			err = fmt.Errorf("direct upload handshake: HTTP %d", resp.StatusCode)
		}
	}
	if err != nil {
		c.Close()
		return nil, nil, err
	}
	c.SetDeadline(time.Time{})
	return c, br, nil
}
