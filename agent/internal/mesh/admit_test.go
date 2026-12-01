package mesh

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/Kleavox/krynodes/agent/internal/network"
)

const admitLine = "-A KRY-IN -s 10.88.0.1/32 -p tcp --dport 20250 -j ACCEPT"

func admitted(n *testNet, tool string) bool {
	in := n.tables.chain(tool, "filter", network.InChain)
	at := slices.Index(in, admitLine)
	return at >= 0 && at == len(in)-2 && in[len(in)-1] == "-A KRY-IN -j DROP"
}

func TestAnAdmitSurvivesTheGuardAndADocumentChangeUntilReleased(t *testing.T) {
	n := joinedNet(t)
	peer := netip.MustParseAddr("10.88.0.1")
	release, err := n.m.Admit(t.Context(), peer, 20250)
	if err != nil {
		t.Fatal(err)
	}
	if !admitted(n, "iptables") || slices.Contains(n.tables.chain("ip6tables", "filter", network.InChain), admitLine) {
		t.Fatalf("v4 %q\nv6 %q", n.tables.chain("iptables", "filter", network.InChain), n.tables.chain("ip6tables", "filter", network.InChain))
	}
	if _, err := n.m.Admit(t.Context(), netip.MustParseAddr("10.88.0.3"), 20250); err == nil || !strings.Contains(err.Error(), "20250") {
		t.Fatalf("a second admit on the port: %v", err)
	}
	n.m.keep(t.Context(), map[string]string{})
	if !admitted(n, "iptables") {
		t.Fatalf("the guard dropped the admit: %q", n.tables.chain("iptables", "filter", network.InChain))
	}
	n.apply(t)
	if !admitted(n, "iptables") {
		t.Fatalf("a document change dropped the admit: %q", n.tables.chain("iptables", "filter", network.InChain))
	}
	release()
	release()
	if slices.Contains(n.tables.chain("iptables", "filter", network.InChain), admitLine) {
		t.Fatal("release left the admit")
	}
	n.m.keep(t.Context(), map[string]string{})
	if slices.Contains(n.tables.chain("iptables", "filter", network.InChain), admitLine) {
		t.Fatal("the guard put a released admit back")
	}
	again, err := n.m.Admit(t.Context(), peer, 20250)
	if err != nil {
		t.Fatalf("the port is still held after release: %v", err)
	}
	again()
}

func TestTheGuardStripsAnAdmitNoDaemonHolds(t *testing.T) {
	n := joinedNet(t)
	key := "iptables filter " + network.InChain
	in := n.tables.rules[key]
	n.tables.rules[key] = slices.Insert(slices.Clone(in), len(in)-1, admitLine)
	n.m.keep(t.Context(), map[string]string{})
	if slices.Contains(n.tables.chain("iptables", "filter", network.InChain), admitLine) {
		t.Fatal("the guard kept an admit left over from before a restart")
	}
}

func TestAnAdmitIsIPv4OnAJoinedServer(t *testing.T) {
	n := joinedNet(t)
	if _, err := n.m.Admit(t.Context(), netip.MustParseAddr("fd88:88::1"), 20250); err == nil {
		t.Fatal("an IPv6 admit was taken")
	}
	if _, err := n.m.Admit(t.Context(), netip.MustParseAddr("10.88.0.1"), 0); err == nil {
		t.Fatal("port 0 was taken")
	}
	m, _ := networkMesh(t)
	if _, err := m.Admit(t.Context(), netip.MustParseAddr("10.88.0.1"), 20250); err == nil {
		t.Fatal("a server outside the network took an admit")
	}
	if len(m.admits) != 0 || len(n.m.admits) != 0 {
		t.Fatalf("a refused admit was kept: %v %v", m.admits, n.m.admits)
	}
}
