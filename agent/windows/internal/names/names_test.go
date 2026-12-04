package names

import (
	"bytes"
	"math/rand"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

var (
	own    = netip.MustParseAddr("10.88.37.10")
	other  = netip.MustParseAddr("10.88.37.2")
	server = netip.MustParseAddr("10.88.37.1")
	known  = map[string]netip.Addr{"server-1.kry": server, "laptop-1.kry": own}
)

func ask(t *testing.T, name string, kind dnsmessage.Type) []byte {
	t.Helper()
	label, err := dnsmessage.NewName(name)
	if err != nil {
		t.Fatal(err)
	}
	packed, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0x1234, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: label, Type: kind, Class: dnsmessage.ClassINET}},
	}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	return packed
}

func unpack(t *testing.T, packet []byte) dnsmessage.Message {
	t.Helper()
	var message dnsmessage.Message
	if err := message.Unpack(packet); err != nil {
		t.Fatalf("the reply does not parse: %v", err)
	}
	return message
}

func answer(t *testing.T, query []byte) dnsmessage.Message {
	t.Helper()
	reply, ok := Answer(query, own, own, known)
	if !ok {
		t.Fatal("the query was dropped")
	}
	if len(reply) > 512 {
		t.Fatalf("the reply is %d bytes", len(reply))
	}
	message := unpack(t, reply)
	if !message.Response || message.ID != 0x1234 {
		t.Fatalf("header %+v", message.Header)
	}
	return message
}

func negativeCache(t *testing.T, message dnsmessage.Message) {
	t.Helper()
	if len(message.Authorities) != 1 {
		t.Fatalf("authorities %+v", message.Authorities)
	}
	soa, ok := message.Authorities[0].Body.(*dnsmessage.SOAResource)
	header := message.Authorities[0].Header
	if !ok || header.Type != dnsmessage.TypeSOA || header.Name.String() != "kry." || header.TTL != 5 || header.Class != dnsmessage.ClassINET || soa.MinTTL != 5 || soa.NS.String() != "kry." || soa.MBox.String() != "kry." {
		t.Fatalf("the negative answer carries %+v %+v", header, soa)
	}
}

func TestAnswerGivesTheMembersAddress(t *testing.T) {
	for _, name := range []string{"server-1.kry.", "SERVER-1.Kry."} {
		message := answer(t, ask(t, name, dnsmessage.TypeA))
		if message.RCode != dnsmessage.RCodeSuccess || len(message.Answers) != 1 || len(message.Questions) != 1 || message.Questions[0].Name.String() != name {
			t.Fatalf("%s: %+v", name, message)
		}
		got, ok := message.Answers[0].Body.(*dnsmessage.AResource)
		if !ok || netip.AddrFrom4(got.A) != server || message.Answers[0].Header.TTL != 60 || message.Answers[0].Header.Type != dnsmessage.TypeA || message.Answers[0].Header.Class != dnsmessage.ClassINET || len(message.Authorities) != 0 {
			t.Fatalf("%s: %+v", name, message.Answers[0])
		}
	}
}

func TestAnswerAcceptsAQueryWithAnEDNSRecord(t *testing.T) {
	label, _ := dnsmessage.NewName("server-1.kry.")
	query, err := (&dnsmessage.Message{
		Header:      dnsmessage.Header{ID: 0x1234},
		Questions:   []dnsmessage.Question{{Name: label, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Additionals: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: 1232}, Body: &dnsmessage.OPTResource{}}},
	}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	if message := answer(t, query); len(message.Answers) != 1 {
		t.Fatalf("%+v", message)
	}
}

func TestAnswerDropsQueriesFromAnyoneElse(t *testing.T) {
	query := ask(t, "server-1.kry.", dnsmessage.TypeA)
	for _, from := range []netip.Addr{other, netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("fd00::1"), {}} {
		if reply, ok := Answer(query, from, own, known); ok || reply != nil {
			t.Errorf("from %v: answered %x", from, reply)
		}
	}
	if _, ok := Answer(query, netip.MustParseAddr("::ffff:10.88.37.10"), own, known); !ok {
		t.Error("the laptop's own address, written as IPv6-mapped, was dropped")
	}
}

func TestAnswerRefusesNamesOutsideKry(t *testing.T) {
	for _, name := range []string{"example.test.", "server-1.kry.example.test.", "kry.", "notkry.", "."} {
		message := answer(t, ask(t, name, dnsmessage.TypeA))
		if message.RCode != dnsmessage.RCodeRefused || len(message.Answers) != 0 || len(message.Authorities) != 0 {
			t.Errorf("%s: %+v", name, message)
		}
	}
}

func TestAnswerServesTheInternetClassOnly(t *testing.T) {
	for _, class := range []dnsmessage.Class{dnsmessage.ClassCHAOS, dnsmessage.ClassHESIOD, dnsmessage.ClassANY, 0} {
		query := ask(t, "server-1.kry.", dnsmessage.TypeA)
		query[len(query)-1] = byte(class)
		query[len(query)-2] = byte(class >> 8)
		message := answer(t, query)
		if message.RCode != dnsmessage.RCodeRefused || len(message.Answers) != 0 || len(message.Authorities) != 0 {
			t.Errorf("class %v: %+v", class, message)
		}
	}
}

func TestAnswerDropsEverythingWithoutAValidOwnAddress(t *testing.T) {
	query := ask(t, "server-1.kry.", dnsmessage.TypeA)
	for _, from := range []netip.Addr{{}, own, netip.MustParseAddr("::")} {
		if reply, ok := Answer(query, from, netip.Addr{}, known); ok || reply != nil {
			t.Errorf("from %v with no own address: answered %x", from, reply)
		}
	}
}

func TestAnswerSaysUnknownKryNamesDoNotExist(t *testing.T) {
	for _, name := range []string{"server-9.kry.", "a.server-1.kry."} {
		message := answer(t, ask(t, name, dnsmessage.TypeA))
		if message.RCode != dnsmessage.RCodeNameError || len(message.Answers) != 0 || len(message.Questions) != 1 || !message.Authoritative {
			t.Errorf("%s: %+v", name, message)
		}
		negativeCache(t, message)
	}
}

func TestAnswerHasNoDataForOtherTypes(t *testing.T) {
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeAAAA, dnsmessage.TypeTXT, dnsmessage.TypeALL, dnsmessage.TypeMX} {
		message := answer(t, ask(t, "server-1.kry.", kind))
		if message.RCode != dnsmessage.RCodeSuccess || len(message.Answers) != 0 || len(message.Questions) != 1 {
			t.Errorf("%v: %+v", kind, message)
		}
		negativeCache(t, message)
	}
}

func TestAnswerHasNoDataForAnAddressItCannotWriteAsA(t *testing.T) {
	odd := map[string]netip.Addr{"server-1.kry": netip.MustParseAddr("fd00::1"), "server-2.kry": {}}
	for name := range odd {
		reply, ok := Answer(ask(t, name+".", dnsmessage.TypeA), own, own, odd)
		if !ok {
			t.Fatalf("%s dropped", name)
		}
		if message := unpack(t, reply); message.RCode != dnsmessage.RCodeSuccess || len(message.Answers) != 0 {
			t.Errorf("%s: %+v", name, message)
		} else {
			negativeCache(t, message)
		}
	}
}

func TestANegativeReplyToTheLongestNameStaysSmall(t *testing.T) {
	long := strings.Repeat(strings.Repeat("a", 62)+".", 3) + strings.Repeat("b", 60) + ".kry"
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		reply, ok := Answer(ask(t, long+".", kind), own, own, map[string]netip.Addr{strings.Replace(long, "a", "c", 1): server})
		if !ok || len(reply) > 512 {
			t.Fatalf("%d bytes, answered %v", len(reply), ok)
		}
		negativeCache(t, unpack(t, reply))
	}
}

func TestAReplyNeverExceedsFiveHundredAndTwelveBytes(t *testing.T) {
	long := strings.Repeat(strings.Repeat("a", 62)+".", 3) + strings.Repeat("b", 60) + ".kry"
	if len(long) != 253 {
		t.Fatalf("name is %d bytes", len(long))
	}
	reply, ok := Answer(ask(t, long+".", dnsmessage.TypeA), own, own, map[string]netip.Addr{long: server})
	if !ok || len(reply) > 512 || len(unpack(t, reply).Answers) != 1 {
		t.Fatalf("%d bytes, answered %v", len(reply), ok)
	}
}

func hostile(t *testing.T) map[string][]byte {
	t.Helper()
	header := func(flags byte, questions byte) []byte {
		return []byte{0xab, 0xcd, flags, 0, 0, questions, 0, 0, 0, 0, 0, 0}
	}
	tail := []byte{0, 1, 0, 1}
	good := ask(t, "server-1.kry.", dnsmessage.TypeA)
	two := append(append(header(0, 2), 3, 'k', 'r', 'y', 0, 0, 1, 0, 1), 3, 'k', 'r', 'y', 0, 0, 1, 0, 1)
	response := bytes.Clone(good)
	response[2] |= 0x80
	status := bytes.Clone(good)
	status[2] |= 2 << 3
	var long []byte
	for range 5 {
		long = append(long, 63)
		long = append(long, bytes.Repeat([]byte{'a'}, 63)...)
	}
	return map[string][]byte{
		"empty":                   {},
		"nil":                     nil,
		"a truncated header":      good[:7],
		"no question at all":      header(0, 0),
		"a missing question":      header(0, 1),
		"a cut name":              append(header(0, 1), 9, 'k', 'r'),
		"a cut question":          append(header(0, 1), 3, 'k', 'r', 'y', 0, 0, 1),
		"two questions":           two,
		"a response":              response,
		"another opcode":          status,
		"a pointer to itself":     append(append(header(0, 1), 0xc0, 12), tail...),
		"two pointers in a ring":  append(append(header(0, 1), 0xc0, 14, 0xc0, 12), tail...),
		"a pointer past the end":  append(append(header(0, 1), 0xc3, 0xff), tail...),
		"a forward pointer":       append(append(header(0, 1), 0xc0, 20), tail...),
		"a reserved label type":   append(append(header(0, 1), 0x80, 1), tail...),
		"a name of 320 bytes":     append(append(append(header(0, 1), long...), 0), tail...),
		"a name of 300 bytes":     append(append(append(header(0, 1), long[:300]...), 0), tail...),
		"many questions declared": append(header(0, 255), good[12:]...),
		"a name without a root":   append(header(0, 1), 3, 'k', 'r', 'y'),
		"every flag set":          append([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, good[12:]...),
		"a 512 byte datagram":     bytes.Repeat([]byte{0xc0}, 512),
	}
}

func TestAnswerSurvivesHostilePackets(t *testing.T) {
	for name, packet := range hostile(t) {
		reply, ok := Answer(packet, own, own, known)
		if !ok {
			continue
		}
		if len(reply) > 512 {
			t.Errorf("%s: a reply of %d bytes", name, len(reply))
		}
		if message := unpack(t, reply); message.RCode != dnsmessage.RCodeFormatError || len(message.Answers) != 0 || !message.Response {
			t.Errorf("%s: %+v", name, message)
		}
	}
}

func TestAnswerDropsAResponseInsteadOfAnsweringIt(t *testing.T) {
	packets := hostile(t)
	for _, name := range []string{"a response", "every flag set"} {
		if reply, ok := Answer(packets[name], own, own, known); ok {
			t.Errorf("%s: answered with %x", name, reply)
		}
	}
}

func TestAnswerSurvivesCutAndRandomPackets(t *testing.T) {
	good := ask(t, "server-1.kry.", dnsmessage.TypeA)
	for length := range len(good) + 1 {
		Answer(good[:length], own, own, known)
	}
	random := rand.New(rand.NewSource(1))
	for range 20000 {
		packet := make([]byte, random.Intn(600))
		random.Read(packet)
		if random.Intn(2) == 0 && len(packet) > len(good) {
			copy(packet, good[:12])
			packet[5] = 1
		}
		if reply, ok := Answer(packet, own, own, known); ok && len(reply) > 512 {
			t.Fatalf("a reply of %d bytes to %x", len(reply), packet)
		}
	}
}

func serveOn(t *testing.T, listens, from netip.Addr, list func() map[string]netip.Addr) (*Server, *net.UDPConn) {
	t.Helper()
	server, err := listen(netip.AddrPortFrom(listens, 0), from, list)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	client, err := net.DialUDP("udp", nil, server.conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return server, client
}

func exchange(t *testing.T, client *net.UDPConn, packet []byte, wait time.Duration) ([]byte, bool) {
	t.Helper()
	if _, err := client.Write(packet); err != nil {
		t.Fatal(err)
	}
	client.SetReadDeadline(time.Now().Add(wait))
	reply := make([]byte, 2048)
	n, err := client.Read(reply)
	return reply[:n], err == nil
}

func TestTheServerAnswersOverUDPAndFollowsTheList(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")
	list := map[string]netip.Addr{"server-1.kry": server}
	_, client := serveOn(t, loopback, loopback, func() map[string]netip.Addr { return list })
	reply, ok := exchange(t, client, ask(t, "server-1.kry.", dnsmessage.TypeA), 5*time.Second)
	if !ok || len(unpack(t, reply).Answers) != 1 {
		t.Fatalf("no answer: %x", reply)
	}
	list = map[string]netip.Addr{}
	reply, ok = exchange(t, client, ask(t, "server-1.kry.", dnsmessage.TypeA), 5*time.Second)
	if !ok || unpack(t, reply).RCode != dnsmessage.RCodeNameError {
		t.Fatalf("a removed name still answers: %x", reply)
	}
	if _, err := client.Write(bytes.Repeat([]byte{0xff}, 4096)); err != nil {
		t.Fatal(err)
	}
	list = map[string]netip.Addr{"server-1.kry": server}
	if _, err := client.Write(ask(t, "server-1.kry.", dnsmessage.TypeA)); err != nil {
		t.Fatal(err)
	}
	client.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		reply := make([]byte, 2048)
		n, err := client.Read(reply)
		if err != nil {
			t.Fatalf("the server stopped after an oversized datagram: %v", err)
		}
		var message dnsmessage.Message
		if message.Unpack(reply[:n]) == nil && len(message.Answers) == 1 {
			return
		}
	}
}

func TestOversizedDatagramsFromAStrangerDoNotDelayTheLaptop(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")
	list := map[string]netip.Addr{"server-1.kry": server}
	listener, client := serveOn(t, loopback, loopback, func() map[string]netip.Addr { return list })
	stranger, err := net.DialUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)}, listener.conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Skipf("no second loopback source: %v", err)
	}
	t.Cleanup(func() { stranger.Close() })
	if err := listener.conn.SetReadBuffer(1 << 20); err != nil {
		t.Fatal(err)
	}
	flood := bytes.Repeat([]byte{0xff}, 1400)
	for range 60 {
		if _, err := stranger.Write(flood); err != nil {
			t.Fatal(err)
		}
	}
	started := time.Now()
	reply, ok := exchange(t, client, ask(t, "server-1.kry.", dnsmessage.TypeA), time.Second)
	if !ok || len(unpack(t, reply).Answers) != 1 {
		t.Fatalf("no answer within a second of 60 oversized datagrams (waited %v)", time.Since(started))
	}
}

func TestTheServerSaysNothingToAnotherSource(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")
	called := make(chan struct{}, 8)
	_, client := serveOn(t, loopback, other, func() map[string]netip.Addr {
		called <- struct{}{}
		return known
	})
	if reply, ok := exchange(t, client, ask(t, "server-1.kry.", dnsmessage.TypeA), 300*time.Millisecond); ok {
		t.Fatalf("answered a stranger: %x", reply)
	}
	select {
	case <-called:
		t.Fatal("the list was read for a stranger")
	default:
	}
}

func TestCloseStopsTheServerAndFreesThePort(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")
	server, _ := serveOn(t, loopback, loopback, func() map[string]netip.Addr { return known })
	at := server.conn.LocalAddr().(*net.UDPAddr).AddrPort()
	done := make(chan error, 1)
	go func() { done <- server.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return")
	}
	again, err := listen(at, loopback, nil)
	if err != nil {
		t.Fatalf("the port is still held: %v", err)
	}
	again.Close()
}

func TestListenNeedsAnIPv4Address(t *testing.T) {
	for _, own := range []netip.Addr{{}, netip.MustParseAddr("fd00::1"), netip.MustParseAddr("::ffff:10.88.37.10"), netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("::")} {
		if server, err := Listen(own, nil); err == nil {
			server.Close()
			t.Errorf("listened on %v", own)
		}
	}
}

func TestReadErrorsBackOffAfterTheFirst(t *testing.T) {
	want := map[int]time.Duration{0: 0, 1: 0, 2: 50 * time.Millisecond, 3: 100 * time.Millisecond, 6: 250 * time.Millisecond, 1000: 250 * time.Millisecond}
	for failures, delay := range want {
		if got := backoff(failures); got != delay {
			t.Errorf("%d failures: %v, want %v", failures, got, delay)
		}
	}
}

func TestListenSaysWhyItCannotBind(t *testing.T) {
	if _, err := Listen(netip.MustParseAddr("203.0.113.77"), nil); err == nil {
		t.Fatal("bound an address this machine does not have")
	}
}
