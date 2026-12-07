package packet

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/http2"
)

type framedUploadTransport struct {
	carrier string
	sockets *downloadSockets
}

func (f *framedUploadTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	defer req.Body.Close()
	if req.ContentLength <= 0 || req.ContentLength > cdnUploadBlock {
		return nil, fmt.Errorf("invalid upload frame size %d", req.ContentLength)
	}
	data := make([]byte, 4+int(req.ContentLength))
	binary.BigEndian.PutUint32(data, uint32(req.ContentLength))
	if _, err := io.ReadFull(req.Body, data[4:]); err != nil {
		return nil, err
	}
	ctx := req.Context()
	c, err := f.sockets.take(ctx)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	var ack [1]byte
	if f.carrier == "grpc" {
		tr := &http2.Transport{DisableCompression: true}
		cc, err := tr.NewClientConn(c)
		if err != nil {
			return nil, err
		}
		defer cc.Close()
		msg, err := http.NewRequestWithContext(ctx, http.MethodPost, req.URL.String(), bytes.NewReader(grpcAppendFrame(nil, data)))
		if err != nil {
			return nil, err
		}
		grpcHeaders(msg)
		msg.Header.Set("Content-Type", "application/grpc")
		msg.Header.Set("TE", "trailers")
		resp, err := cc.RoundTrip(msg)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return &http.Response{StatusCode: resp.StatusCode, Body: http.NoBody, Header: make(http.Header), Request: req}, nil
		}
		rd := &grpcDeframingReader{r: resp.Body}
		if _, err = io.ReadFull(rd, ack[:]); err != nil {
			return nil, err
		}
		var extra [1]byte
		if _, err = io.ReadFull(rd, extra[:]); err != io.EOF || resp.Trailer.Get("Grpc-Status") != "0" {
			return nil, fmt.Errorf("invalid upload trailers")
		}
	} else {
		br, err := wsClientHandshake(c, req.URL.Host, req.URL.RequestURI(), deadline)
		if err != nil {
			return nil, err
		}
		ws := &wsConn{Conn: c, r: br, client: true}
		if _, err = ws.Write(data); err != nil {
			return nil, err
		}
		if _, err = io.ReadFull(ws, ack[:]); err != nil {
			return nil, err
		}
	}
	if ack[0] != 1 {
		return nil, fmt.Errorf("invalid upload acknowledgement")
	}
	return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody, Header: make(http.Header), Request: req}, nil
}

func (b *TCP) servePathUpload(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	v, ok := b.uploads.Load(q.Get("upload"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	upstream := v.(*reseq)
	if !b.framedDownload() {
		if r.Method != http.MethodPost || r.ContentLength < 1 || r.ContentLength > cdnUploadBlock {
			http.Error(w, "invalid upload", http.StatusBadRequest)
			return
		}
		data, _, err := readPostBody(r, false)
		if err != nil || !deliverUpload(upstream, q.Get("seq"), data) {
			http.Error(w, "invalid upload", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var in io.Reader
	var out io.Writer
	if b.httpcMode == "grpc" {
		if r.Method != http.MethodPost || r.ProtoMajor != 2 || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			http.NotFound(w, r)
			return
		}
		in = &grpcDeframingReader{r: r.Body}
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		out = &grpcFramingWriter{w: w}
	} else {
		c, err := b.upgradePathWS(w, r)
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(writeTimeout))
		in, out = c, c
	}
	data, err := readUploadFrame(in)
	if err != nil || !deliverUpload(upstream, q.Get("seq"), data) {
		if b.httpcMode == "grpc" {
			w.WriteHeader(http.StatusBadRequest)
		}
		return
	}
	out.Write([]byte{1})
	if b.httpcMode == "grpc" {
		w.Header().Set("Grpc-Status", "0")
	}
}

func readUploadFrame(in io.Reader) ([]byte, error) {
	var word [4]byte
	if _, err := io.ReadFull(in, word[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(word[:])
	if n == 0 || n > cdnUploadBlock {
		return nil, fmt.Errorf("invalid upload frame size %d", n)
	}
	data := make([]byte, n)
	_, err := io.ReadFull(in, data)
	return data, err
}

func deliverUpload(q *reseq, raw string, data []byte) bool {
	seq, repair, split, err := parseUploadSeq(raw, int64(len(data)))
	if err != nil {
		return false
	}
	return q.deliverParts(seq, repair, split, data, nil)
}
