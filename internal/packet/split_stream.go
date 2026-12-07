package packet

import (
	"crypto/hmac"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

type splitStreamConn struct {
	net.Conn
	writer net.Conn
	once   sync.Once
}

func newSplitStream(reader, writer net.Conn) net.Conn {
	c := &splitStreamConn{Conn: reader, writer: writer}
	go func() {
		var unused [1]byte
		_, _ = io.ReadFull(writer, unused[:])
		c.Close()
	}()
	return c
}

func (c *splitStreamConn) Write(p []byte) (int, error)        { return c.writer.Write(p) }
func (c *splitStreamConn) SetWriteDeadline(t time.Time) error { return c.writer.SetWriteDeadline(t) }
func (c *splitStreamConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}
func (c *splitStreamConn) Close() error {
	var err error
	c.once.Do(func() { err = errors.Join(c.Conn.Close(), c.writer.Close()) })
	return err
}

func (b *TCP) splitStream() bool {
	return b.httpDirectOrigin != "" && b.cdnDownloadMode != "chunked" && (!b.httpc || b.httpcMode == "grpc")
}

func splitTicket(psk, id string, role byte) string {
	return string(role) + id + downloadKey(psk, "stream-leg-"+string(role), id)
}

func (b *TCP) dialSplitStream() (net.Conn, string, string, error) {
	var edge net.Conn
	var addr, label string
	var err error
	if b.httpc {
		edge, addr, label, err = b.establishHTTPC()
	} else {
		edge, addr, label, err = b.establishWS()
	}
	if err != nil {
		return nil, addr, "", err
	}
	origin := b.httpDirectOrigin
	var direct net.Conn
	if b.httpc {
		direct, err = b.dialHTTPCEndpoint(origin, origin, nil, false)
	} else {
		direct, err = b.dialWSOnce(origin, origin, nil, false)
	}
	if err != nil {
		edge.Close()
		return nil, origin, "", err
	}
	reader, writer := direct, edge
	if b.httpDirectUpload {
		reader, writer = edge, direct
	}
	return pairStreamConnections(reader, writer, b.psk, addr, label)
}

func pairStreamConnections(reader, writer net.Conn, psk, addr, label string) (net.Conn, string, string, error) {
	var err error
	id := randSID()
	deadline := time.Now().Add(handshakeTimeout)
	reader.SetWriteDeadline(deadline)
	writer.SetWriteDeadline(deadline)
	if _, err = io.WriteString(reader, splitTicket(psk, id, 'r')); err == nil {
		_, err = io.WriteString(writer, splitTicket(psk, id, 'w'))
	}
	if err != nil {
		reader.Close()
		writer.Close()
		return nil, addr, "", err
	}
	reader.SetWriteDeadline(time.Time{})
	writer.SetWriteDeadline(time.Time{})
	return newSplitStream(reader, writer), addr, label, nil
}

type splitWaiter struct {
	role byte
	peer chan net.Conn
	done chan struct{}
}

func (b *TCP) acceptSplitLeg(c net.Conn) net.Conn {
	var ticket [65]byte
	c.SetReadDeadline(time.Now().Add(handshakeTimeout))
	if _, err := io.ReadFull(c, ticket[:]); err != nil {
		c.Close()
		return nil
	}
	role := ticket[0]
	id := string(ticket[1:33])
	if (role != 'r' && role != 'w') || !hmac.Equal(ticket[:], []byte(splitTicket(b.psk, id, role))) {
		c.Close()
		return nil
	}
	c.SetReadDeadline(time.Time{})
	wait := &splitWaiter{role: role, peer: make(chan net.Conn), done: make(chan struct{})}
	value, loaded := b.splitWaiting.LoadOrStore(id, wait)
	if loaded {
		first := value.(*splitWaiter)
		if first.role != role {
			select {
			case first.peer <- c:
				return nil
			case <-first.done:
			case <-b.closeCh:
			}
		}
		c.Close()
		return nil
	}
	defer b.splitWaiting.Delete(id)
	defer close(wait.done)
	timer := time.NewTimer(handshakeTimeout)
	defer timer.Stop()
	select {
	case peer := <-wait.peer:
		if role == 'w' {
			return newSplitStream(c, peer)
		}
		return newSplitStream(peer, c)
	case <-b.closeCh:
	case <-timer.C:
	}
	c.Close()
	return nil
}
