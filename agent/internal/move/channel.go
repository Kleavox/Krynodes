package move

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

const (
	MovePort    = 20250
	secretSize  = 32
	nonceSize   = 32
	listenLimit = 10 * time.Minute
	dialLimit   = 60 * time.Second
	dialEvery   = time.Second
	proofLabel  = "krynodes-move-v1 "
)

var (
	handshakeLimit = 10 * time.Second
	IdleLimit      = 2 * time.Minute
)

type Conn struct {
	conn net.Conn
	mu   sync.Mutex
}

func (c *Conn) Read(p []byte) (int, error) {
	if err := c.conn.SetReadDeadline(time.Now().Add(IdleLimit)); err != nil {
		return 0, err
	}
	return c.conn.Read(p)
}

type writeFunc func([]byte) (int, error)

func (f writeFunc) Write(p []byte) (int, error) {
	return f(p)
}

func (c *Conn) write(p []byte) (int, error) {
	if err := c.conn.SetWriteDeadline(time.Now().Add(IdleLimit)); err != nil {
		return 0, err
	}
	return c.conn.Write(p)
}

func (c *Conn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.write(p)
}

func (c *Conn) Close() error {
	return c.conn.Close()
}

func (c *Conn) ReadFrame() (Frame, error) {
	return ReadFrame(c)
}

func (c *Conn) WriteFrame(f Frame, body io.Reader) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return WriteFrame(writeFunc(c.write), f, body)
}

func (c *Conn) Busy(ctx context.Context) func() {
	tick, stopTicks := ticks()
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		defer stopTicks()
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case <-tick:
				if c.WriteFrame(Frame{Op: OpWait}, nil) != nil {
					return
				}
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() { close(done) })
		<-stopped
	}
}

func valid(port int, secret []byte, addresses ...netip.Addr) error {
	if len(secret) != secretSize {
		return errors.New("the move's secret is not 32 bytes")
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("port %d is not a port", port)
	}
	for _, address := range addresses {
		if !address.Is4() {
			return fmt.Errorf("%s is not an IPv4 address", address)
		}
	}
	return nil
}

func Listen(ctx context.Context, local netip.Addr, port int, secret []byte, from netip.Addr) (*Conn, error) {
	if err := valid(port, secret, local, from); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeoutCause(ctx, listenLimit, fmt.Errorf("%s did not connect within 10 minutes", from))
	defer cancel()
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", netip.AddrPortFrom(local, uint16(port)).String())
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	defer context.AfterFunc(ctx, func() { ln.Close() })()
	for {
		raw, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil, context.Cause(ctx)
			}
			return nil, err
		}
		if addr, ok := raw.RemoteAddr().(*net.TCPAddr); !ok || addr.AddrPort().Addr().Unmap() != from {
			raw.Close()
			continue
		}
		return handshake(ctx, raw, secret, from, asTarget)
	}
}

func Dial(ctx context.Context, local, remote netip.Addr, port int, secret []byte) (*Conn, error) {
	if err := valid(port, secret, local, remote); err != nil {
		return nil, err
	}
	trying, cancel := context.WithTimeoutCause(ctx, dialLimit, fmt.Errorf("%s did not answer on port %d within 60 s", remote, port))
	defer cancel()
	dialer := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(local, 0))}
	address := net.JoinHostPort(remote.String(), strconv.Itoa(port))
	for {
		raw, err := dialer.DialContext(trying, "tcp4", address)
		if err == nil {
			return handshake(ctx, raw, secret, remote, asSource)
		}
		select {
		case <-trying.Done():
			return nil, fmt.Errorf("%w: %v", context.Cause(trying), err)
		case <-time.After(dialEvery):
		}
	}
}

func handshake(ctx context.Context, raw net.Conn, secret []byte, peer netip.Addr, half func(net.Conn, []byte) (bool, error)) (*Conn, error) {
	raw.SetDeadline(time.Now().Add(handshakeLimit))
	stop := context.AfterFunc(ctx, func() { raw.SetDeadline(time.Unix(1, 0)) })
	proved, err := half(raw, secret)
	if !stop() || err != nil || !proved || raw.SetDeadline(time.Time{}) != nil {
		raw.Close()
		switch {
		case ctx.Err() != nil:
			return nil, context.Cause(ctx)
		case err != nil:
			return nil, fmt.Errorf("the handshake with %s did not finish: %w", peer, err)
		case !proved:
			return nil, fmt.Errorf("%s did not prove it holds this move's secret", peer)
		}
		return nil, fmt.Errorf("the handshake with %s did not finish", peer)
	}
	return &Conn{conn: raw}, nil
}

func proof(secret []byte, side string, nonce []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(proofLabel + side))
	mac.Write(nonce)
	return mac.Sum(nil)
}

func asTarget(raw net.Conn, secret []byte) (bool, error) {
	nonce := make([]byte, nonceSize)
	rand.Read(nonce)
	if _, err := raw.Write(nonce); err != nil {
		return false, err
	}
	answer := make([]byte, nonceSize+sha256.Size)
	if _, err := io.ReadFull(raw, answer); err != nil {
		return false, err
	}
	if !hmac.Equal(answer[nonceSize:], proof(secret, "source", nonce)) {
		return false, nil
	}
	_, err := raw.Write(proof(secret, "target", answer[:nonceSize]))
	return true, err
}

func asSource(raw net.Conn, secret []byte) (bool, error) {
	theirs := make([]byte, nonceSize)
	if _, err := io.ReadFull(raw, theirs); err != nil {
		return false, err
	}
	nonce := make([]byte, nonceSize)
	rand.Read(nonce)
	if _, err := raw.Write(append(nonce, proof(secret, "source", theirs)...)); err != nil {
		return false, err
	}
	answer := make([]byte, sha256.Size)
	if _, err := io.ReadFull(raw, answer); err != nil {
		return false, err
	}
	return hmac.Equal(answer, proof(secret, "target", nonce)), nil
}
