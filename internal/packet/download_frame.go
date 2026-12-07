package packet

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/http2"
)

const framedBlock = 32 << 10
const downloadProbe = -1

func (b *TCP) usesDownloadRanges() bool {
	if b.httpDirectOrigin == "" {
		return false
	}
	if b.cdnDownloadMode != "" {
		return b.cdnDownloadMode == "chunked"
	}
	return b.httpc && b.httpcMode != "grpc" && (!b.isClient || b.httpDirectUpload)
}

func (b *TCP) httpCarrierHandler() bool {
	return b.httpc || b.cdnDownloadMode == "chunked"
}

func (b *TCP) framedDownload() bool {
	return !b.httpc || b.httpcMode == "grpc"
}

func (b *TCP) downloadBlockSize() int {
	if b.framedDownload() {
		return framedBlock
	}
	return downloadBlock
}

func (b *TCP) serveDownloadFrame(w http.ResponseWriter, r *http.Request, state *downloadBuffer) {
	if b.httpcMode == "grpc" {
		if r.ProtoMajor != 2 || r.Method != http.MethodPost || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			http.NotFound(w, r)
			return
		}
		var empty [5]byte
		if _, err := io.ReadFull(r.Body, empty[:]); err != nil || empty != [5]byte{} {
			http.Error(w, "invalid gRPC request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Trailer", "Grpc-Status")
		w.WriteHeader(http.StatusOK)
		if writeDownloadFrame(&grpcFramingWriter{w: w}, r, state) != nil {
			w.Header().Set("Grpc-Status", "13")
		} else {
			w.Header().Set("Grpc-Status", "0")
		}
		return
	}
	if r.Method != http.MethodGet || !wsUpgradeForUs(r, b.wsPath) {
		http.NotFound(w, r)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "upgrade unavailable", http.StatusBadRequest)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(writeTimeout))
	if _, err = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\n\r\n", wsAccept(r.Header.Get("Sec-WebSocket-Key"))); err != nil {
		return
	}
	if err = rw.Flush(); err != nil {
		return
	}
	ws := &wsConn{Conn: conn, r: rw.Reader}
	if writeDownloadFrame(ws, r, state) == nil {
		ws.writeWSFrame(8, nil)
	}
}

func writeDownloadFrame(w io.Writer, r *http.Request, state *downloadBuffer) error {
	var at uint64
	var data []byte
	if !r.URL.Query().Has("check") {
		var status int
		at, data, status = state.requestRange(r)
		if status != http.StatusNoContent && status != http.StatusPartialContent {
			return fmt.Errorf("download range unavailable")
		}
	}
	var hdr [12]byte
	binary.BigEndian.PutUint64(hdr[:8], at)
	binary.BigEndian.PutUint32(hdr[8:], uint32(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	for len(data) > 0 {
		n := min(len(data), 8192)
		if _, err := w.Write(data[:n]); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

func (b *TCP) readDownloadFrame(ctx context.Context, sockets *downloadSockets, link string, at uint64, n int, stats *downloadStats) (downPiece, error) {
	c, err := sockets.take(ctx)
	if err != nil {
		return downPiece{}, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if b.httpcMode == "grpc" {
		tr := &http2.Transport{DisableCompression: true}
		cc, err := tr.NewClientConn(c)
		if err != nil {
			return downPiece{}, err
		}
		defer cc.Close()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, link, bytes.NewReader(make([]byte, 5)))
		if err != nil {
			return downPiece{}, err
		}
		grpcHeaders(req)
		req.Header.Set("TE", "trailers")
		req.Header.Set("Content-Type", "application/grpc")
		resp, err := cc.RoundTrip(req)
		if err != nil {
			return downPiece{}, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/grpc") {
			return downPiece{}, fmt.Errorf("gRPC download: HTTP %d", resp.StatusCode)
		}
		reader := &grpcDeframingReader{r: resp.Body}
		p, err := decodeDownloadFrame(c, reader, at, n, stats)
		if err != nil {
			return p, err
		}
		var extra [1]byte
		if _, err = io.ReadFull(reader, extra[:]); err != io.EOF || resp.Trailer.Get("Grpc-Status") != "0" {
			return downPiece{}, fmt.Errorf("invalid gRPC download trailers")
		}
		return p, nil
	}
	u, err := url.Parse(link)
	if err != nil {
		return downPiece{}, err
	}
	deadline, _ := ctx.Deadline()
	br, err := wsClientHandshake(c, u.Host, u.RequestURI(), deadline)
	if err != nil {
		return downPiece{}, err
	}
	return decodeDownloadFrame(c, &wsConn{Conn: c, r: br, client: true}, at, n, stats)
}

func decodeDownloadFrame(c net.Conn, r io.Reader, wantAt uint64, wantN int, stats *downloadStats) (downPiece, error) {
	var hdr [12]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return downPiece{}, err
	}
	at := binary.BigEndian.Uint64(hdr[:8])
	n := int(binary.BigEndian.Uint32(hdr[8:]))
	if n > framedBlock || at+uint64(n) < at || (wantN > 0 && (at != wantAt || n != wantN)) || (wantN == downloadProbe && (at != 0 || n != 0)) {
		return downPiece{}, fmt.Errorf("invalid download range")
	}
	if n == 0 {
		return downPiece{}, nil
	}
	c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	data := make([]byte, n)
	k, err := io.ReadFull(r, data)
	if err != nil {
		stats.partial.Add(1)
	}
	if k == framedBlock {
		stats.full.Add(1)
	} else if k > 0 {
		stats.small.Add(1)
	}
	return downPiece{at, data[:k]}, err
}
