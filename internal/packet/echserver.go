package packet

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net"
	"sync"

	"github.com/Angize/TUNNEL-MANAGER-CORE/internal/tlscover"
)

type originListener struct {
	net.Listener
	config *tls.Config
}

type originConn struct {
	net.Conn
	protocol func() (net.Conn, error)
}

func (l *originListener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	selectProtocol := sync.OnceValues(func() (net.Conn, error) {
		var first [1]byte
		if _, err := io.ReadFull(raw, first[:]); err != nil {
			return nil, err
		}
		c := tlscover.ReplayPrefix(raw, first[:])
		if first[0] == 0x16 {
			return tls.Server(c, l.config), nil
		}
		return c, nil
	})
	return &originConn{Conn: raw, protocol: selectProtocol}, nil
}

func (c *originConn) Read(p []byte) (int, error) {
	conn, err := c.protocol()
	if err != nil {
		return 0, err
	}
	return conn.Read(p)
}

func (c *originConn) Write(p []byte) (int, error) {
	conn, err := c.protocol()
	if err != nil {
		return 0, err
	}
	return conn.Write(p)
}

func serverListen(addr string, tlsCfg *tls.Config, split bool, carrier string) (net.Listener, error) {
	if split {
		cert, err := tlscover.SelfSignedCert("tunnel-origin")
		if err != nil {
			return nil, err
		}
		ln, err := listenTCP(addr)
		if err != nil {
			return nil, err
		}
		protos := []string{"http/1.1"}
		if carrier == "grpc" {
			protos = []string{"h2"}
		}
		return &originListener{ln, &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12, NextProtos: protos}}, nil
	}
	ln, err := listenTCP(addr)
	if err != nil || tlsCfg == nil {
		return ln, err
	}
	return tls.NewListener(ln, tlsCfg), nil
}

func ServerTLS(certPEM, keyPEM, echKeyHex, echConfB64 string) (*tls.Config, error) {
	if certPEM == "" {
		return nil, nil
	}
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"http/1.1"},
	}
	if echKeyHex != "" {
		k, err := echKey(echKeyHex, echConfB64)
		if err != nil {
			return nil, err
		}
		k.SendAsRetry = true
		cfg.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{k}
	}
	return cfg, nil
}

func echKey(keyHex, confB64 string) (tls.EncryptedClientHelloKey, error) {
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		return tls.EncryptedClientHelloKey{}, err
	}
	conf, err := base64.StdEncoding.DecodeString(confB64)
	if err != nil {
		return tls.EncryptedClientHelloKey{}, err
	}
	return tls.EncryptedClientHelloKey{Config: conf, PrivateKey: key}, nil
}
