package move

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

var loop = netip.MustParseAddr("127.0.0.1")

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func secretOf(b byte) []byte {
	return bytes.Repeat([]byte{b}, 32)
}

type listened struct {
	conn *Conn
	err  error
}

func listen(ctx context.Context, port int, secret []byte, from netip.Addr) chan listened {
	done := make(chan listened, 1)
	go func() {
		conn, err := Listen(ctx, loop, port, secret, from)
		done <- listened{conn, err}
	}()
	return done
}

func waitFor(t *testing.T, done chan listened) listened {
	t.Helper()
	select {
	case got := <-done:
		return got
	case <-time.After(15 * time.Second):
		t.Fatal("Listen did not return")
	}
	return listened{}
}

func rawDial(t *testing.T, port int) net.Conn {
	t.Helper()
	var err error
	for range 50 {
		var raw net.Conn
		if raw, err = net.Dial("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port))); err == nil {
			t.Cleanup(func() { raw.Close() })
			return raw
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal(err)
	return nil
}

func pair(t *testing.T) (*Conn, *Conn, int) {
	t.Helper()
	port := freePort(t)
	done := listen(t.Context(), port, secretOf(1), loop)
	source, err := Dial(t.Context(), loop, loop, port, secretOf(1))
	if err != nil {
		t.Fatal(err)
	}
	got := waitFor(t, done)
	if got.err != nil {
		t.Fatal(got.err)
	}
	t.Cleanup(func() { source.Close(); got.conn.Close() })
	return source, got.conn, port
}

func closedUnread(t *testing.T, raw net.Conn) {
	t.Helper()
	raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := raw.Read(make([]byte, 64))
	if n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the connection was not closed: %d bytes, %v", n, err)
	}
}

func shortLimits(t *testing.T) {
	savedHandshake, savedIdle := handshakeLimit, IdleLimit
	handshakeLimit, IdleLimit = 300*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { handshakeLimit, IdleLimit = savedHandshake, savedIdle })
}

func TestTheMovePortIsTheProtocols(t *testing.T) {
	if MovePort != 20250 {
		t.Fatal(MovePort)
	}
}

func TestTheRightSecretConnectsEvenWhenTheSourceDialsFirst(t *testing.T) {
	port := freePort(t)
	dialed := make(chan *Conn, 1)
	go func() {
		conn, err := Dial(t.Context(), loop, loop, port, secretOf(1))
		if err != nil {
			t.Error(err)
		}
		dialed <- conn
	}()
	time.Sleep(300 * time.Millisecond)
	got := waitFor(t, listen(t.Context(), port, secretOf(1), loop))
	if got.err != nil {
		t.Fatal(got.err)
	}
	defer got.conn.Close()
	source := <-dialed
	if source == nil {
		t.FailNow()
	}
	defer source.Close()
	if err := source.WriteFrame(Frame{Op: OpReady}, nil); err != nil {
		t.Fatal(err)
	}
	if frame, err := got.conn.ReadFrame(); err != nil || frame.Op != OpReady {
		t.Fatalf("%+v %v", frame, err)
	}
	if err := got.conn.WriteFrame(Frame{Op: OpPlan, Size: 3}, strings.NewReader("abc")); err != nil {
		t.Fatal(err)
	}
	frame, err := source.ReadFrame()
	body := make([]byte, frame.Size)
	if _, readErr := io.ReadFull(source, body); err != nil || readErr != nil || frame.Op != OpPlan || string(body) != "abc" {
		t.Fatalf("%+v %q %v %v", frame, body, err, readErr)
	}
}

func TestAWrongSecretOnEitherSideFails(t *testing.T) {
	for _, secrets := range [][2][]byte{{secretOf(1), secretOf(2)}, {secretOf(2), secretOf(1)}} {
		port := freePort(t)
		done := listen(t.Context(), port, secrets[0], loop)
		source, err := Dial(t.Context(), loop, loop, port, secrets[1])
		got := waitFor(t, done)
		if source != nil || err == nil || got.conn != nil || got.err == nil {
			t.Fatalf("source %v %v, target %v %v", source, err, got.conn, got.err)
		}
		for _, text := range []string{err.Error(), got.err.Error()} {
			for _, secret := range secrets {
				if strings.Contains(text, hex.EncodeToString(secret)) || strings.Contains(text, string(secret)) {
					t.Fatalf("an error carries the secret: %q", text)
				}
			}
		}
	}
}

func TestTheSourceMustProveFirst(t *testing.T) {
	port := freePort(t)
	done := listen(t.Context(), port, secretOf(1), loop)
	raw := rawDial(t, port)
	raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(raw, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	raw.Write(make([]byte, 64))
	closedUnread(t, raw)
	if got := waitFor(t, done); got.err == nil {
		t.Fatal("a source without the secret was taken")
	}
}

func TestOnlyIPv4AndA32ByteSecretAreTaken(t *testing.T) {
	six := netip.MustParseAddr("::1")
	for name, err := range map[string]error{
		"short listen": func() error { _, err := Listen(t.Context(), loop, freePort(t), secretOf(1)[:16], loop); return err }(),
		"short dial":   func() error { _, err := Dial(t.Context(), loop, loop, freePort(t), secretOf(1)[:16]); return err }(),
		"v6 listen":    func() error { _, err := Listen(t.Context(), six, freePort(t), secretOf(1), loop); return err }(),
		"v6 from":      func() error { _, err := Listen(t.Context(), loop, freePort(t), secretOf(1), six); return err }(),
		"v6 dial":      func() error { _, err := Dial(t.Context(), loop, six, freePort(t), secretOf(1)); return err }(),
		"port 0":       func() error { _, err := Dial(t.Context(), loop, loop, 0, secretOf(1)); return err }(),
	} {
		if err == nil {
			t.Fatalf("%s was taken", name)
		}
	}
}

func TestASecondDialerIsClosed(t *testing.T) {
	source, target, port := pair(t)
	if raw, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 5*time.Second); err == nil {
		defer raw.Close()
		closedUnread(t, raw)
	}
	if err := source.WriteFrame(Frame{Op: OpWait}, nil); err != nil {
		t.Fatal(err)
	}
	if frame, err := target.ReadFrame(); err != nil || frame.Op != OpWait {
		t.Fatalf("the first connection broke: %+v %v", frame, err)
	}
}

func TestADialerFromTheWrongAddressIsClosedUnread(t *testing.T) {
	port := freePort(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := listen(ctx, port, secretOf(1), netip.MustParseAddr("127.0.0.2"))
	raw := rawDial(t, port)
	raw.Write(make([]byte, 64))
	closedUnread(t, raw)
	select {
	case got := <-done:
		t.Fatalf("Listen stopped on a stranger: %v", got.err)
	case <-time.After(200 * time.Millisecond):
	}
	cancel()
	if got := waitFor(t, done); got.err == nil {
		t.Fatal("a cancelled Listen returned a connection")
	}
}

func TestTheHandshakeDeadlineClosesASilentPeer(t *testing.T) {
	shortLimits(t)
	port := freePort(t)
	done := listen(t.Context(), port, secretOf(1), loop)
	raw := rawDial(t, port)
	started := time.Now()
	if got := waitFor(t, done); got.err == nil || time.Since(started) > 5*time.Second {
		t.Fatalf("a silent source: %v after %s", got.err, time.Since(started))
	}
	io.ReadFull(raw, make([]byte, 32))
	closedUnread(t, raw)

	silent, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	go func() {
		if conn, err := silent.Accept(); err == nil {
			defer conn.Close()
			io.Copy(io.Discard, conn)
		}
	}()
	started = time.Now()
	if _, err := Dial(t.Context(), loop, loop, silent.Addr().(*net.TCPAddr).Port, secretOf(1)); err == nil || time.Since(started) > 5*time.Second {
		t.Fatalf("a silent target: %v after %s", err, time.Since(started))
	}
}

type slowReader struct {
	every time.Duration
}

func (s slowReader) Read(p []byte) (int, error) {
	time.Sleep(s.every)
	p[0] = 'x'
	return 1, nil
}

func TestTheIdleDeadlineRenewsOnEveryRead(t *testing.T) {
	source, target, _ := pair(t)
	shortLimits(t)
	go source.WriteFrame(Frame{Op: OpPlan, Size: 10}, slowReader{every: 100 * time.Millisecond})
	frame, err := target.ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(target, make([]byte, frame.Size)); err != nil {
		t.Fatalf("a body that kept flowing timed out: %v", err)
	}
	if _, err := target.ReadFrame(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a silent peer: %v", err)
	}
}

func TestTheWriteDeadlineEndsAPeerThatStopsReading(t *testing.T) {
	source, _, _ := pair(t)
	shortLimits(t)
	chunk := make([]byte, 1<<20)
	var err error
	for range 1024 {
		if _, err = source.Write(chunk); err != nil {
			break
		}
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("a write to a peer that stopped reading: %v", err)
	}
}

func TestBusyNeverSplitsAFrameThatSendStreams(t *testing.T) {
	source, target, _ := pair(t)
	saved := ticks
	ticks = func() (<-chan time.Time, func()) {
		ticker := time.NewTicker(time.Millisecond)
		return ticker.C, ticker.Stop
	}
	t.Cleanup(func() { ticks = saved })
	from, to := t.TempDir(), t.TempDir()
	write(t, filepath.Join(from, "data", "big"), strings.Repeat("0123456789abcdef", 1<<20))
	write(t, filepath.Join(from, "data", "small"), "abc")
	os.MkdirAll(filepath.Join(to, "data"), 0o755)
	roots := Roots{"volume:data": filepath.Join(from, "data")}
	stop := source.Busy(t.Context())
	failed := make(chan error, 1)
	go func() {
		before, err := Send(source, roots, nil, nil)
		if err == nil {
			_, err = Send(source, roots, before, nil)
		}
		failed <- err
	}()
	got, err := Receive(target, Roots{"volume:data": filepath.Join(to, "data")}, Limits{Bytes: 1 << 30, Files: 1 << 20})
	stop()
	if sendErr := <-failed; err != nil || sendErr != nil {
		t.Fatalf("receive %v, send %v", err, sendErr)
	}
	if got["volume:data"]["big"].Size != 16<<20 {
		t.Fatalf("received %+v", got["volume:data"]["big"])
	}
}

func TestBusyKeepsASilenceLongerThanTheIdleLimitAlive(t *testing.T) {
	source, target, _ := pair(t)
	shortLimits(t)
	saved := ticks
	ticks = func() (<-chan time.Time, func()) {
		ticker := time.NewTicker(IdleLimit / 6)
		return ticker.C, ticker.Stop
	}
	t.Cleanup(func() { ticks = saved })
	stop := source.Busy(t.Context())
	until := time.Now().Add(3 * IdleLimit)
	waits := 0
	for time.Now().Before(until) {
		frame, err := target.ReadFrame()
		if err != nil || frame.Op != OpWait {
			t.Fatalf("after %d waits: %+v %v", waits, frame, err)
		}
		waits++
	}
	stop()
	stop()
	for {
		frame, err := target.ReadFrame()
		if errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
		if err != nil || frame.Op != OpWait {
			t.Fatalf("after stop: %+v %v", frame, err)
		}
	}
	if waits < 3 {
		t.Fatalf("%d waits", waits)
	}
}
