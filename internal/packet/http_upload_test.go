package packet

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestUploadPostRepairsMissingPrefixOnce(t *testing.T) {
	const sid = "00000000000000000000000000000001"
	b := &TCP{httpDirectOrigin: "origin:443", httpcSessions: make(map[string]*httpcSession)}
	s := b.httpcGetOrCreate(sid)
	defer s.close(b, sid)
	server := httptest.NewServer(http.HandlerFunc(b.httpcHandler))
	defer server.Close()
	data := make(chan string, 1)
	go func() {
		buf := make([]byte, 3)
		n, _ := io.ReadFull(s.upR, buf)
		data <- string(buf[:n])
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	post := func(seq, body string, want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "POST", server.URL+"?s="+sid+"&seq="+seq, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("seq %s: got HTTP %d want %d", seq, resp.StatusCode, want)
		}
	}
	for _, seq := range []string{"1:2:1", "1:0:0", "1:0:2", "1:0:1:3", "1::1"} {
		post(seq, "BA", 400)
	}
	post("2", "C", 204)
	post("1:0:1", "BA", 204)
	post("0", "A", 204)
	post("1:0:1", "BA", 204)
	select {
	case got := <-data:
		if got != "ABC" {
			t.Fatalf("received %q", got)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if n := s.up.nextDue.Load(); n != 3 {
		t.Fatalf("expected 3 bytes/chunks, next=%d", n)
	}
	req := httptest.NewRequest("POST", "/?s="+sid+"&seq=4:3:1", strings.NewReader("Z"))
	req.ContentLength = 2
	rec := httptest.NewRecorder()
	b.httpcHandler(rec, req)
	if rec.Code != 400 || s.up.nextDue.Load() != 3 {
		t.Fatalf("truncated pair status %d next %d", rec.Code, s.up.nextDue.Load())
	}
}

func TestUploadSplitsLargeWritesAcrossRealPOSTs(t *testing.T) {
	payload := bytes.Repeat([]byte{0, 255, 1, 2, 4, 8}, 6000)
	const sid = "00000000000000000000000000000002"
	b := &TCP{httpDirectOrigin: "origin:443", httpcSessions: make(map[string]*httpcSession)}
	session := b.httpcGetOrCreate(sid)
	defer session.close(b, sid)
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > cdnUploadBlock {
			t.Errorf("oversized POST %d", r.ContentLength)
		}
		if r.URL.Query().Get("seq") == "0" && attempts.Add(1) == 1 {
			http.Error(w, "retry", http.StatusServiceUnavailable)
			return
		}
		b.httpcHandler(w, r)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	path := newCDNUpload(&downloadSockets{ctx: ctx}, 4, 0)
	u := newHTTPCUp(ctx, server.Client(), func(seq uint64) string { return server.URL + "?s=" + sid + "&seq=" + strconv.FormatUint(seq, 10) }, browserHeaders, cancel, path)
	received := make(chan []byte, 1)
	go func() {
		buf := make([]byte, len(payload))
		n, _ := io.ReadFull(session.upR, buf)
		received <- buf[:n]
	}()
	if n, err := u.write(payload, 0); err != nil || n != len(payload) {
		t.Fatalf("write = %d, %v", n, err)
	}
	select {
	case got := <-received:
		if !bytes.Equal(got, payload) {
			t.Fatalf("wrong stream, got %d bytes", len(got))
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

}

func TestUploadResponseControlsRetries(t *testing.T) {
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusForbidden} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var attempts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("seq") != "7" {
					t.Errorf("retried a different sequence: %s", r.URL.RawQuery)
				}
				data, _ := io.ReadAll(r.Body)
				if string(data) != "upload" {
					t.Errorf("body %q", data)
				}
				if attempts.Add(1) == 1 {
					w.WriteHeader(status)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer server.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			u := &httpcUp{ctx: ctx, hc: server.Client(), parallel: newCDNUpload(&downloadSockets{ctx: ctx}, 1, 0),
				urlFor: func(seq uint64) string { return server.URL + "?seq=" + strconv.FormatUint(seq, 10) }, setHdr: browserHeaders}
			own := getChunk(6)
			copy(*own, "upload")
			err := u.postRange(seqChunk{seq: 7, data: *own, own: own})
			if status == 503 && (err != nil || attempts.Load() != 2) {
				t.Fatalf("transient response, attempts=%d err=%v", attempts.Load(), err)
			}
			if status == 403 && (err == nil || attempts.Load() != 1) {
				t.Fatalf("permanent response, attempts=%d err=%v", attempts.Load(), err)
			}
		})
	}
}

func TestUploadCancellationReleasesPacedRequestSlot(t *testing.T) {
	u := newCDNUpload(&downloadSockets{}, 2, time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if err := u.takeRequest(ctx); err != nil {
		t.Fatal(err)
	}
	if err := u.takeRequest(ctx); err == nil {
		t.Fatal("paced request started ahead of its slot")
	}
	if n := len(u.requests); n != 1 {
		t.Fatalf("canceled request retained a slot, %d still taken", n)
	}
	<-u.requests
}

func TestUploadAcceptsSlowAcknowledgementOnRetry(t *testing.T) {
	var count atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		select {
		case <-r.Context().Done():
			return
		case <-time.After(950 * time.Millisecond):
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	u := &httpcUp{ctx: ctx, hc: server.Client(), parallel: newCDNUpload(&downloadSockets{ctx: ctx}, 1, 0),
		urlFor: func(uint64) string { return server.URL }, setHdr: browserHeaders}
	own := getChunk(1)
	if err := u.postRange(seqChunk{seq: 0, data: *own, own: own}); err != nil || count.Load() < 2 {
		t.Fatalf("slow ACK: attempts=%d err=%v", count.Load(), err)
	}
}
