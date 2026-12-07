package packet

import (
	"context"
	"crypto/hmac"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type cdnPaths struct{ up, down, origin string }

func ValidCDNPath(s string) bool { return s == "direct" || s == "stream" || s == "chunked" }
func (p cdnPaths) pair() bool    { return p.up != "" && p.up != p.down && !p.chunked() }
func (p cdnPaths) chunked() bool { return p.up == "chunked" || p.down == "chunked" }

func (b *TCP) SetCDNPaths(up, down string) {
	if up == "" {
		return
	}
	if up == "direct" && down == "chunked" {
		b.httpDirectUpload = b.isClient
		b.cdnDownloadMode = "chunked"
		return
	}
	b.cdnPaths = cdnPaths{up, down, b.httpDirectOrigin}
	b.httpDirectOrigin = ""
}

type deadlineWriter struct{ net.Conn }

func (w deadlineWriter) write(data []byte, at int64) (int, error) {
	var deadline time.Time
	if at != 0 {
		deadline = time.Unix(0, at)
	}
	if err := w.SetWriteDeadline(deadline); err != nil {
		return 0, err
	}
	return w.Write(data)
}

func (b *TCP) dialCDNPaths() (net.Conn, string, string, error) {
	p := b.cdnPaths
	var addr, host string
	var ech []byte
	var err error
	if p.up != "direct" || p.down != "direct" {
		addr, host, ech, err = b.edgeTarget("cdn")
		if err != nil {
			return nil, "", "", err
		}
	}
	conn, address, label, err := b.dialCDNPathsOnce(p, addr, host, ech)
	if err != nil && len(ech) != 0 {
		if retry, ok := echRetry(err); ok {
			conn, address, label, err = b.dialCDNPathsOnce(p, addr, host, retry)
			if err == nil {
				b.noteECHSelfHeal(host, retry)
			}
		}
	}
	return conn, address, label, err
}

func (b *TCP) dialCDNPathsOnce(p cdnPaths, addr, host string, ech []byte) (net.Conn, string, string, error) {
	dial := func(direct bool) (net.Conn, error) {
		dest, sni, config, tlsOn := addr, host, ech, b.wsTLS
		if direct {
			dest, sni, config, tlsOn = p.origin, p.origin, nil, false
		}
		if b.httpc {
			return b.dialHTTPCEndpoint(dest, sni, config, tlsOn)
		}
		return b.dialWSOnce(dest, sni, config, tlsOn)
	}
	label := activeLabel(addr, host)
	if addr == "" {
		addr, label = p.origin, p.origin
	}
	if p.pair() {
		reader, err := dial(p.down == "direct")
		if err != nil {
			return nil, addr, "", err
		}
		writer, err := dial(p.up == "direct")
		if err != nil {
			reader.Close()
			return nil, addr, "", err
		}
		return pairStreamConnections(reader, writer, b.psk, addr, label)
	}
	base, err := dial(p.up == "direct" || p.down == "direct")
	if err != nil || !p.chunked() {
		return base, addr, label, err
	}
	sid := randSID()
	base.SetDeadline(time.Now().Add(handshakeTimeout))
	if _, err = io.WriteString(base, sid+downloadKey(b.psk, "paths", sid)); err == nil {
		var ack [1]byte
		_, err = io.ReadFull(base, ack[:])
		if err == nil && ack[0] != 1 {
			err = errors.New("CDN path registration rejected")
		}
	}
	if err != nil {
		base.Close()
		return nil, addr, "", err
	}
	base.SetDeadline(time.Time{})
	ctx, cancel := context.WithCancel(context.Background())
	c, err := b.openChunkPaths(ctx, cancel, base, sid, addr, host, ech)
	return c, addr, label, err
}

func (b *TCP) openChunkPaths(ctx context.Context, cancel context.CancelFunc, base net.Conn, sid, addr, host string, ech []byte) (net.Conn, error) {
	c := base
	if b.cdnPaths.up == "chunked" {
		sockets := b.cdnSockets(ctx, addr, host, ech, chunkUploadWorkers, nil)
		tr := &http.Transport{DisableCompression: true, DisableKeepAlives: true, DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return sockets.take(ctx) }}
		hc := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		if b.framedDownload() {
			hc.Transport = &framedUploadTransport{carrier: b.httpcMode, sockets: sockets}
		}
		link := "https://" + host + b.wsPath + "?upload=" + downloadKey(b.psk, "post", sid) + "&seq="
		wrapped := &httpcConn{r: base, ra: base.RemoteAddr(), la: base.LocalAddr(), closeFn: func() { cancel(); tr.CloseIdleConnections(); base.Close() }}
		wrapped.aw = newHTTPCUp(ctx, hc, func(seq uint64) string { return link + strconv.FormatUint(seq, 10) }, browserHeaders, func() { wrapped.Close() }, newCDNUpload(sockets, chunkUploadWorkers, upMinGap))
		c = wrapped
	}
	if b.cdnPaths.down == "chunked" {
		return b.attachDownload(ctx, cancel, c, base, sid, addr, host, ech)
	}
	return c, nil
}

func (b *TCP) acceptChunkSession(base net.Conn) (net.Conn, error) {
	fail := func(err error) (net.Conn, error) { base.Close(); return nil, err }
	var ticket [64]byte
	base.SetDeadline(time.Now().Add(handshakeTimeout))
	if _, err := io.ReadFull(base, ticket[:]); err != nil {
		return fail(err)
	}
	id := string(ticket[:32])
	if !hmac.Equal(ticket[32:], []byte(downloadKey(b.psk, "paths", id))) {
		return fail(errors.New("invalid CDN path registration"))
	}
	var r io.Reader = base
	var w asyncWriter = deadlineWriter{base}
	var stopUp, stopDown func()
	if b.cdnPaths.up == "chunked" {
		pr, pw := io.Pipe()
		key := downloadKey(b.psk, "post", id)
		if _, dup := b.uploads.LoadOrStore(key, newReseq(pw, maxPendBytes())); dup {
			pr.Close()
			pw.Close()
			return fail(errors.New("duplicate upload session"))
		}
		stopUp = func() { b.uploads.Delete(key); pw.Close(); pr.Close() }
		r = pr
	}
	var buf *downloadBuffer
	if b.cdnPaths.down == "chunked" {
		buf = newDownloadBuffer(b.downloadBlockSize())
		key := downloadKey(b.psk, "read", id)
		if _, dup := b.downloads.LoadOrStore(key, buf); dup {
			if stopUp != nil {
				stopUp()
			}
			return fail(errors.New("duplicate download session"))
		}
		stopDown = func() { b.downloads.Delete(key); buf.close() }
		r = &uploadReader{r: r, state: buf}
		w = buf
	}
	c := &httpcConn{r: r, aw: w, la: base.LocalAddr(), ra: base.RemoteAddr(), closeFn: func() {
		if stopUp != nil {
			stopUp()
		}
		if stopDown != nil {
			stopDown()
		}
		base.Close()
	}}
	if _, err := base.Write([]byte{1}); err != nil {
		c.Close()
		return nil, err
	}
	base.SetDeadline(time.Time{})
	if buf != nil {
		go buf.publish(base, b.closeCh)
	}
	if stopUp != nil {
		go func() { var unused [1]byte; io.ReadFull(base, unused[:]); c.Close() }()
	}
	return c, nil
}

func (b *TCP) servePathDownload(w http.ResponseWriter, r *http.Request) {
	if strings.EqualFold(r.Header.Get("Upgrade"), downloadUpgrade) {
		http.NotFound(w, r)
		return
	}
	b.handleDownload(w, r)
}

func (b *TCP) upgradePathWS(w http.ResponseWriter, r *http.Request) (*wsConn, error) {
	if r.Method != http.MethodGet || !wsUpgradeForUs(r, b.wsPath) {
		http.NotFound(w, r)
		return nil, errNotWS
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "upgrade unavailable", http.StatusBadRequest)
		return nil, errNotWS
	}
	c, rw, err := hijacker.Hijack()
	if err != nil {
		return nil, err
	}
	if _, err = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n", wsAccept(r.Header.Get("Sec-WebSocket-Key"))); err == nil {
		err = rw.Flush()
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	return &wsConn{Conn: c, r: rw.Reader}, nil
}

func (b *TCP) servePathWS(w http.ResponseWriter, r *http.Request) {
	c, err := b.upgradePathWS(w, r)
	if err == nil {
		b.handleServerConn(c)
	}
}
