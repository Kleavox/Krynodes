package names

import (
	"errors"
	"log"
	"net"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	zone     = ".kry."
	ttl      = 60
	negative = 5
	port     = 53
	most     = 512
)

var apex = dnsmessage.MustNewName("kry.")

func absent() []dnsmessage.Resource {
	return []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: apex, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: negative},
		Body:   &dnsmessage.SOAResource{NS: apex, MBox: apex, Serial: 1, Refresh: 30, Retry: 30, Expire: 120, MinTTL: negative},
	}}
}

func lower(name string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, name)
}

func Answer(query []byte, from, own netip.Addr, names map[string]netip.Addr) ([]byte, bool) {
	if !own.IsValid() || from.Unmap() != own.Unmap() {
		return nil, false
	}
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil || header.Response {
		return nil, false
	}
	reply := dnsmessage.Message{Header: dnsmessage.Header{ID: header.ID, Response: true, RecursionDesired: header.RecursionDesired}}
	question, err := parser.Question()
	_, more := parser.Question()
	if header.OpCode != 0 || err != nil || !errors.Is(more, dnsmessage.ErrSectionDone) {
		reply.RCode = dnsmessage.RCodeFormatError
		return pack(reply)
	}
	reply.Questions = []dnsmessage.Question{question}
	name := lower(question.Name.String())
	if !strings.HasSuffix(name, zone) || question.Class != dnsmessage.ClassINET {
		reply.RCode = dnsmessage.RCodeRefused
		return pack(reply)
	}
	reply.Authoritative = true
	address, found := names[strings.TrimSuffix(name, ".")]
	if found && question.Type == dnsmessage.TypeA && address.Is4() {
		reply.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: question.Class, TTL: ttl},
			Body:   &dnsmessage.AResource{A: address.As4()},
		}}
		return pack(reply)
	}
	reply.Authorities = absent()
	if !found {
		reply.RCode = dnsmessage.RCodeNameError
	}
	return pack(reply)
}

func pack(reply dnsmessage.Message) ([]byte, bool) {
	packed, err := reply.Pack()
	return packed, err == nil && len(packed) <= most
}

type Server struct {
	conn *net.UDPConn
	done chan struct{}
}

func Listen(own netip.Addr, names func() map[string]netip.Addr) (*Server, error) {
	if !own.Is4() || own.IsUnspecified() {
		return nil, errors.New("the resolver needs the laptop's IPv4 tunnel address")
	}
	return listen(netip.AddrPortFrom(own, port), own, names)
}

func listen(at netip.AddrPort, own netip.Addr, names func() map[string]netip.Addr) (*Server, error) {
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(at))
	if err != nil {
		return nil, err
	}
	s := &Server{conn: conn, done: make(chan struct{})}
	go s.serve(own, names)
	return s, nil
}

func (s *Server) serve(own netip.Addr, names func() map[string]netip.Addr) {
	defer close(s.done)
	var packet [most]byte
	failures := 0
	for {
		n, from, err := s.conn.ReadFromUDPAddrPort(packet[:])
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil && n > 0 {
			continue
		}
		if err != nil {
			if failures++; failures == 1 {
				log.Printf("names: %v", err)
			}
			time.Sleep(backoff(failures))
			continue
		}
		failures = 0
		if from.Addr().Unmap() != own.Unmap() {
			continue
		}
		if reply, ok := Answer(packet[:n], from.Addr(), own, names()); ok {
			_, _ = s.conn.WriteToUDPAddrPort(reply, from)
		}
	}
}

func backoff(failures int) time.Duration {
	if failures < 2 {
		return 0
	}
	return min(time.Duration(failures-1)*50*time.Millisecond, 250*time.Millisecond)
}

func (s *Server) Close() error {
	err := s.conn.Close()
	<-s.done
	return err
}
