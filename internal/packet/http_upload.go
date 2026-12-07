package packet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const cdnUploadBlock = 8 << 10

type cdnUpload struct {
	requests   chan struct{}
	pace       chan struct{}
	gap        time.Duration
	lastStart  time.Time
	sockets    *downloadSockets
	workers    int
	active     atomic.Int32
	highestAck atomic.Uint64
	mu         sync.Mutex
	pending    map[uint64]*uploadPiece
}

func newCDNUpload(sockets *downloadSockets, workers int, gap time.Duration) *cdnUpload {
	u := &cdnUpload{sockets: sockets, workers: workers, requests: make(chan struct{}, workers), gap: gap}
	if gap > 0 {
		u.pace = make(chan struct{}, 1)
	}
	return u
}

func (u *cdnUpload) takeRequest(ctx context.Context) error {
	select {
	case u.requests <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	if u.pace == nil {
		return nil
	}
	select {
	case u.pace <- struct{}{}:
	case <-ctx.Done():
		<-u.requests
		return ctx.Err()
	}
	defer func() { <-u.pace }()
	if delay := time.Until(u.lastStart.Add(u.gap)); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			<-u.requests
			return ctx.Err()
		}
	}
	u.lastStart = time.Now()
	return nil
}

type uploadPiece struct {
	data       []byte
	lastRepair time.Time
}

func (u *cdnUpload) track(seq uint64, data []byte) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.pending == nil {
		u.pending = make(map[uint64]*uploadPiece)
	}
	u.pending[seq] = &uploadPiece{data: data}
}

func (u *cdnUpload) forget(seq uint64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.pending, seq)
}

func (u *cdnUpload) repair(seq uint64, space int) (uint64, []byte) {
	if space <= 0 {
		return 0, nil
	}
	now := time.Now()
	u.mu.Lock()
	defer u.mu.Unlock()
	earliest := seq
	var piece *uploadPiece
	for id, candidate := range u.pending {
		if id < earliest && len(candidate.data) <= space && now.Sub(candidate.lastRepair) >= 50*time.Millisecond {
			earliest = id
			piece = candidate
		}
	}
	if piece == nil {
		return 0, nil
	}
	piece.lastRepair = now
	return earliest, piece.data
}

func (u *cdnUpload) acknowledge(seq uint64) {
	for prev := u.highestAck.Load(); prev < seq; prev = u.highestAck.Load() {
		if u.highestAck.CompareAndSwap(prev, seq) {
			return
		}
	}
}

func parseUploadSeq(raw string, size int64) (uint64, uint64, int, error) {
	main, suffix, paired := strings.Cut(raw, ":")
	seq, err := strconv.ParseUint(main, 10, 64)
	if err != nil || !paired {
		return seq, 0, 0, err
	}
	idText, start, ok := strings.Cut(suffix, ":")
	repair, e1 := strconv.ParseUint(idText, 10, 64)
	split, e2 := strconv.Atoi(start)
	if !ok || size > cdnUploadBlock || repair >= seq || e1 != nil || e2 != nil || split <= 0 || int64(split) >= size {
		return 0, 0, 0, errors.New("httpc: invalid upload sequence")
	}
	return seq, repair, split, nil
}

func (u *httpcUp) postRange(sc seqChunk) error {
	data := bytes.Clone(sc.data)
	putChunk(sc.own)
	path := u.parallel
	path.track(sc.seq, data)
	defer path.forget(sc.seq)
	busy := int(path.active.Add(1))
	defer path.active.Add(-1)
	path.sockets.prepare(min(path.workers, max(2, busy*2)))
	ctx, cancel := context.WithTimeout(u.ctx, writeTimeout)
	defer cancel()
	replies := make(chan error, 2)
	active := 0
	timeout := 850 * time.Millisecond
	attempt := func() {
		active++
		budget := timeout
		timeout = min(writeTimeout, 2*timeout)
		go func() {
			err := u.sendRange(ctx, sc.seq, data, budget)
			select {
			case replies <- err:
			case <-ctx.Done():
			}
		}()
	}
	attempt()
	timer := time.NewTicker(90 * time.Millisecond)
	defer timer.Stop()
	started := time.Now()
	for {
		select {
		case err := <-replies:
			active--
			if err == nil {
				path.acknowledge(sc.seq)
				return nil
			}
			var permanent *permanentUploadError
			if errors.As(err, &permanent) {
				return err
			}
		case <-timer.C:
			lagging := path.highestAck.Load() > sc.seq || time.Since(started) > 300*time.Millisecond
			if active == 0 || active == 1 && lagging {
				attempt()
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

type permanentUploadError struct{ status int }

func (e *permanentUploadError) Error() string {
	return fmt.Sprintf("httpc: upload rejected with HTTP %d", e.status)
}

func (u *httpcUp) sendRange(ctx context.Context, seq uint64, data []byte, budget time.Duration) error {
	if err := u.parallel.takeRequest(ctx); err != nil {
		return err
	}
	defer func() { <-u.parallel.requests }()
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	url := u.urlFor(seq)
	body := data
	if id, previous := u.parallel.repair(seq, cdnUploadBlock-len(data)); len(previous) > 0 {
		url += ":" + strconv.FormatUint(id, 10) + ":" + strconv.Itoa(len(data))
		body = make([]byte, 0, len(data)+len(previous))
		body = append(body, data...)
		body = append(body, previous...)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	u.setHdr(req)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Close = true
	resp, err := u.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNoContent, http.StatusOK:
		return nil
	case http.StatusForbidden, http.StatusUnauthorized, http.StatusNotFound, http.StatusBadRequest:
		return &permanentUploadError{resp.StatusCode}
	default:
		return fmt.Errorf("httpc: upload HTTP %d", resp.StatusCode)
	}
}

func (q *reseq) deliverParts(seq, repair uint64, split int, data []byte, own *[]byte) bool {
	if split > 0 {
		if !q.deliver(repair, data[split:], nil) {
			return false
		}
		data = data[:split]
	}
	return q.deliver(seq, data, own)
}
