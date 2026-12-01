package mesh

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"slices"
	"sync"

	"github.com/Kleavox/krynodes/agent/internal/network"
)

func (m *Mesh) Admit(ctx context.Context, from netip.Addr, port int) (func(), error) {
	if !from.Is4() || port < 1 || port > 65535 {
		return nil, errors.New("only an IPv4 address and a port from 1 to 65535 can be let in")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if held, ok := m.admits[port]; ok {
		return nil, fmt.Errorf("port %d is already open to %s", port, held)
	}
	current, err := m.load()
	if err != nil {
		return nil, err
	}
	document, dropped, ok := m.boot(current)
	if !ok {
		return nil, errors.New("this server is not in the private network")
	}
	if m.admits == nil {
		m.admits = map[int]netip.Addr{}
	}
	m.admits[port] = from
	if err := m.enforce(ctx, document, dropped); err != nil {
		delete(m.admits, port)
		if back := m.enforce(context.Background(), document, dropped); back != nil {
			err = fmt.Errorf("%w; putting the rules back: %v", err, back)
		}
		return nil, fmt.Errorf("let %s in on port %d: %w", from, port, err)
	}
	var once sync.Once
	return func() { once.Do(func() { m.unadmit(port) }) }, nil
}

func (m *Mesh) unadmit(port int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.admits, port)
	current, err := m.load()
	if err == nil {
		if document, dropped, ok := m.boot(current); ok {
			err = m.enforce(context.Background(), document, dropped)
		}
	}
	if err != nil {
		log.Printf("private network: closing port %d: %v; the guard closes it on its next round", port, err)
	}
}

func (m *Mesh) admitted() []network.Admit {
	var admits []network.Admit
	for port, from := range m.admits {
		admits = append(admits, network.Admit{From: from, Port: port})
	}
	slices.SortFunc(admits, func(a, b network.Admit) int { return cmp.Compare(a.Port, b.Port) })
	return admits
}
