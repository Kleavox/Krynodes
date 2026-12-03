package service

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Kleavox/krynodes/agent/internal/network"
	"github.com/Kleavox/krynodes/agent/internal/reporter"
	"github.com/Kleavox/krynodes/agent/windows/internal/names"
	"golang.org/x/net/dns/dnsmessage"
)

type resolver struct {
	own    netip.Addr
	names  func() map[string]netip.Addr
	closed bool
}

func (r *resolver) Close() error {
	r.closed = true
	return nil
}

func (f *fixture) resolvers() *[]*resolver {
	var started []*resolver
	f.service.Names = func(own netip.Addr, list func() map[string]netip.Addr) (io.Closer, error) {
		next := &resolver{own: own, names: list}
		started = append(started, next)
		return next, nil
	}
	return &started
}

func (r *resolver) ask(t *testing.T, name string) (dnsmessage.RCode, []netip.Addr) {
	t.Helper()
	label, err := dnsmessage.NewName(name)
	if err != nil {
		t.Fatal(err)
	}
	query, err := (&dnsmessage.Message{Questions: []dnsmessage.Question{{Name: label, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	reply, ok := names.Answer(query, r.own, r.own, r.names())
	if !ok {
		t.Fatalf("%s was dropped", name)
	}
	var message dnsmessage.Message
	if err := message.Unpack(reply); err != nil {
		t.Fatal(err)
	}
	var found []netip.Addr
	for _, answer := range message.Answers {
		found = append(found, netip.AddrFrom4(answer.Body.(*dnsmessage.AResource).A))
	}
	return message.RCode, found
}

func (r *resolver) says(t *testing.T, name string, rcode dnsmessage.RCode, want ...string) {
	t.Helper()
	got, found := r.ask(t, name)
	var text []string
	for _, address := range found {
		text = append(text, address.String())
	}
	if got != rcode || strings.Join(text, ",") != strings.Join(want, ",") {
		t.Fatalf("%s: %v %v, want %v %v", name, got, text, rcode, want)
	}
}

func TestTheResolverFollowsTheCurrentDocument(t *testing.T) {
	f := newFixture(t)
	started := f.resolvers()
	first := f.serverA(1, "", nil)
	f.join(first)
	if len(*started) != 1 {
		t.Fatalf("%d resolvers started", len(*started))
	}
	resolver := (*started)[0]
	if resolver.own != netip.MustParseAddr("10.88.0.10") {
		t.Fatalf("the resolver listens on %v", resolver.own)
	}
	resolver.says(t, "server-a.kry.", dnsmessage.RCodeSuccess, "10.88.0.3")
	resolver.says(t, "server-1.kry.", dnsmessage.RCodeSuccess, "10.88.0.1")
	resolver.says(t, "laptop-1.kry.", dnsmessage.RCodeSuccess, "10.88.0.10")

	renamed := f.next(2, first, func(document *network.Document) { document.Members[3].Name = "Server A 2" })
	resolver.says(t, "server-a-2.kry.", dnsmessage.RCodeSuccess, "10.88.0.3")
	resolver.says(t, "server-a.kry.", dnsmessage.RCodeNameError)

	f.next(3, renamed, func(document *network.Document) {
		document.Members[3].Name = "Server A 2"
		document.Members[3].Cut = true
	})
	resolver.says(t, "server-a-2.kry.", dnsmessage.RCodeNameError)
	resolver.says(t, "server-1.kry.", dnsmessage.RCodeSuccess, "10.88.0.1")
	if len(*started) != 1 || resolver.closed {
		t.Fatalf("a new document restarted the resolver: %d started, closed %v", len(*started), resolver.closed)
	}
}

func TestTheResolverAnswersNothingBeforeTheLaptopHasJoined(t *testing.T) {
	f := newFixture(t)
	started := f.resolvers()
	if got := f.service.nameList(); len(got) != 0 {
		t.Fatalf("names before a document: %v", got)
	}
	f.join(f.serverA(1, "", nil))
	if len(*started) != 1 || len((*started)[0].names()) != 4 {
		t.Fatalf("started %d, names %v", len(*started), (*started)[0].names())
	}
}

func TestTheResolverRunsOnlyWhileTheTunnelIsUp(t *testing.T) {
	f := newFixture(t)
	started := f.resolvers()
	f.join(f.serverA(1, "", nil))
	if len(*started) != 1 {
		t.Fatalf("%d resolvers started", len(*started))
	}
	resolver, pushes := (*started)[0], len(f.applied)
	f.hint(reporter.Hints{Held: []string{server2}})
	if len(f.applied) == pushes {
		t.Fatal("the hint did not reach the tunnel, so it proves nothing")
	}
	if len(*started) != 1 || resolver.closed {
		t.Fatalf("an applied document restarted the resolver: %d started, closed %v", len(*started), resolver.closed)
	}
	if err := f.service.Connect(false); err != nil {
		t.Fatal(err)
	}
	if !resolver.closed {
		t.Fatal("the resolver outlived the tunnel")
	}
	if err := f.service.Connect(false); err != nil || len(*started) != 1 {
		t.Fatalf("a second disconnect: %v, %d started", err, len(*started))
	}
	if err := f.service.Connect(true); err != nil {
		t.Fatal(err)
	}
	if len(*started) != 2 || (*started)[1].closed || (*started)[1].own != resolver.own {
		t.Fatalf("the tunnel came back: %d started", len(*started))
	}
}

func TestTheResolverMovesWithTheLaptopsAddress(t *testing.T) {
	f := newFixture(t)
	started := f.resolvers()
	first := f.serverA(1, "", nil)
	f.join(first)
	f.next(2, first, func(document *network.Document) { document.Members[2].Address = "10.88.0.20" })
	if len(*started) != 2 || !(*started)[0].closed || (*started)[1].closed || (*started)[1].own != netip.MustParseAddr("10.88.0.20") {
		t.Fatalf("%d started, the first closed %v", len(*started), (*started)[0].closed)
	}
	(*started)[1].says(t, "laptop-1.kry.", dnsmessage.RCodeSuccess, "10.88.0.20")
}

func TestAFailedBindIsLoggedAndTheTunnelStaysUp(t *testing.T) {
	f := newFixture(t)
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	attempts := 0
	f.service.Names = func(netip.Addr, func() map[string]netip.Addr) (io.Closer, error) {
		attempts++
		if attempts == 1 {
			return nil, errors.New("listen udp 10.88.0.10:53: address in use")
		}
		return &resolver{}, nil
	}
	f.join(f.serverA(1, "", nil))
	if !strings.Contains(logged.String(), "names: listen udp 10.88.0.10:53: address in use\n") {
		t.Fatalf("the log says %q", logged.String())
	}
	if up := f.last(); up.Address != "10.88.0.10" || len(up.Peers) != 3 {
		t.Fatalf("the tunnel %+v", up)
	}
	f.hint(reporter.Hints{Held: []string{server2}})
	if attempts != 2 {
		t.Fatalf("a later document tried %d times, want a retry", attempts)
	}
}

func TestAFailedApplyLeavesTheResolverAlone(t *testing.T) {
	f := newFixture(t)
	started := f.resolvers()
	f.join(f.serverA(1, "", nil))
	f.service.Apply = func(Wanted) error { return errors.New("the adapter is busy") }
	f.hint(reporter.Hints{Held: []string{server2}})
	if len(*started) != 1 || (*started)[0].closed {
		t.Fatalf("%d started, closed %v", len(*started), (*started)[0].closed)
	}
}

func (f *fixture) retrying(every time.Duration) func() {
	f.t.Helper()
	f.service.namesEvery = every
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		f.service.retryNames(ctx)
		close(done)
	}()
	return func() {
		cancel()
		<-done
	}
}

func TestTheResolverStartsAfterAFailedApplyWithoutAnotherDocument(t *testing.T) {
	f := newFixture(t)
	made := make(chan *resolver, 4)
	f.service.Names = func(own netip.Addr, list func() map[string]netip.Addr) (io.Closer, error) {
		next := &resolver{own: own, names: list}
		made <- next
		return next, nil
	}
	busy := true
	f.service.Apply = func(Wanted) error {
		if busy {
			busy = false
			return errors.New("the adapter is busy")
		}
		return nil
	}
	f.join(f.serverA(1, "", nil))
	if len(made) != 0 {
		t.Fatal("the resolver started before the tunnel was applied")
	}
	stop := f.retrying(5 * time.Millisecond)
	select {
	case next := <-made:
		if next.own != netip.MustParseAddr("10.88.0.10") {
			t.Fatalf("the resolver listens on %v", next.own)
		}
		next.says(t, "server-1.kry.", dnsmessage.RCodeSuccess, "10.88.0.1")
	case <-time.After(5 * time.Second):
		t.Fatal("the resolver never started")
	}
	stop()
}

func TestTheResolverRebindsToANewAddressAfterAFailedApply(t *testing.T) {
	f := newFixture(t)
	made := make(chan *resolver, 4)
	f.service.Names = func(own netip.Addr, list func() map[string]netip.Addr) (io.Closer, error) {
		next := &resolver{own: own, names: list}
		made <- next
		return next, nil
	}
	first := f.serverA(1, "", nil)
	f.join(first)
	old := <-made
	f.service.Apply = func(Wanted) error { return errors.New("the adapter is busy") }
	f.next(2, first, func(document *network.Document) { document.Members[2].Address = "10.88.0.20" })
	if len(made) != 0 || old.closed {
		t.Fatalf("a failed Apply moved the resolver: closed %v, %d new", old.closed, len(made))
	}
	stop := f.retrying(5 * time.Millisecond)
	var next *resolver
	select {
	case next = <-made:
	case <-time.After(5 * time.Second):
		t.Fatal("the resolver stayed on the old address")
	}
	stop()
	if next.own != netip.MustParseAddr("10.88.0.20") || !old.closed || next.closed {
		t.Fatalf("new %v closed %v, old closed %v", next.own, next.closed, old.closed)
	}
	next.says(t, "laptop-1.kry.", dnsmessage.RCodeSuccess, "10.88.0.20")
}

func TestTheRetryLeavesAResolverAloneWhenTheTunnelIsWantedDown(t *testing.T) {
	f := newFixture(t)
	started := f.resolvers()
	f.join(f.serverA(1, "", nil))
	f.service.Apply = func(Wanted) error { return errors.New("the adapter is busy") }
	if err := f.service.Connect(false); err != nil {
		t.Fatal(err)
	}
	f.retrying(5 * time.Millisecond)()
	if len(*started) != 1 || (*started)[0].closed {
		t.Fatalf("the retry acted on an empty wanted address: %d started, closed %v", len(*started), (*started)[0].closed)
	}
}

func TestAFailedBindIsRetriedAndLoggedOnce(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	f := newFixture(t)
	made := make(chan *resolver, 4)
	attempts := 0
	f.service.Names = func(own netip.Addr, list func() map[string]netip.Addr) (io.Closer, error) {
		attempts++
		if attempts <= 4 {
			return nil, errors.New("listen udp 10.88.0.10:53: address in use")
		}
		next := &resolver{own: own, names: list}
		made <- next
		return next, nil
	}
	f.join(f.serverA(1, "", nil))
	stop := f.retrying(5 * time.Millisecond)
	select {
	case <-made:
	case <-time.After(5 * time.Second):
		t.Fatal("the resolver never started")
	}
	time.Sleep(50 * time.Millisecond)
	stop()
	if attempts != 5 {
		t.Fatalf("%d attempts, want 4 failures and 1 success with none after it", attempts)
	}
	if count := strings.Count(logged.String(), "names: "); count != 1 {
		t.Fatalf("the failure was logged %d times: %q", count, logged.String())
	}
}

func TestAFailureThatChangesIsLoggedAgain(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	f := newFixture(t)
	reasons := []string{"one", "one", "two", "two", "one"}
	f.service.Names = func(netip.Addr, func() map[string]netip.Addr) (io.Closer, error) {
		reason := reasons[0]
		reasons = reasons[1:]
		return nil, errors.New(reason)
	}
	f.join(f.serverA(1, "", nil))
	for range 4 {
		f.service.applying.Lock()
		f.service.name(netip.MustParseAddr("10.88.0.10"))
		f.service.applying.Unlock()
	}
	if lines := strings.Count(logged.String(), "names: "); lines != 3 || !strings.Contains(logged.String(), "names: two") {
		t.Fatalf("the log says %q", logged.String())
	}
}

func TestRunRetriesAResolverThatCouldNotStart(t *testing.T) {
	f := newFixture(t)
	made := make(chan *resolver, 4)
	attempts := 0
	f.service.Names = func(own netip.Addr, list func() map[string]netip.Addr) (io.Closer, error) {
		if attempts++; attempts == 1 {
			return nil, errors.New("listen udp 10.88.0.10:53: address in use")
		}
		next := &resolver{own: own, names: list}
		made <- next
		return next, nil
	}
	f.join(f.serverA(1, "", nil))
	record := f.record()
	record.Endpoint = "http://127.0.0.1:1"
	if err := f.service.save(record); err != nil {
		t.Fatal(err)
	}
	if err := f.secrets.Put(tokenSecret, []byte("token")); err != nil {
		t.Fatal(err)
	}
	f.service.namesEvery = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ended := make(chan error, 1)
	go func() { ended <- f.service.Run(ctx, "0.7.101") }()
	var next *resolver
	select {
	case next = <-made:
	case <-time.After(5 * time.Second):
		t.Fatal("Run never retried the resolver")
	}
	cancel()
	select {
	case err := <-ended:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not end")
	}
	if !next.closed {
		t.Fatal("the resolver outlived Run")
	}
}

func TestTheResolverStopsWhenRunEnds(t *testing.T) {
	f := newFixture(t)
	started := f.resolvers()
	f.join(f.serverA(1, "", nil))
	if err := f.secrets.Put(tokenSecret, []byte("token")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := f.service.Run(ctx, "0.7.101"); err != nil {
		t.Fatal(err)
	}
	if len(*started) != 1 || !(*started)[0].closed {
		t.Fatalf("%d started, closed %v", len(*started), len(*started) == 1 && (*started)[0].closed)
	}
	f.hint(reporter.Hints{Held: []string{server2}})
	f.service.applying.Lock()
	f.service.name(netip.MustParseAddr("10.88.0.10"))
	f.service.applying.Unlock()
	if len(*started) != 1 {
		t.Fatalf("a resolver started after Run ended: %d", len(*started))
	}
}
