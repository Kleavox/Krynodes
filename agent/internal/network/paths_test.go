package network

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

const nodeStranger = "55555555-5555-4555-8555-555555555555"

func laptopsNetwork() Document {
	document := laptopNetwork()
	document.Members = append(document.Members, Member{Node: nodeM, Name: "laptop-2", Address: "10.88.0.10", Key: "key-m", Port: 51820, NAT: true, Kind: "laptop", Relay: Relays{nodeC: 51921}})
	return document
}

func TestUsableEndpointRefusesPrivateNetworkAndLocalAddresses(t *testing.T) {
	for text, want := range map[string]bool{
		"10.88.0.5:51820":         false,
		"[::ffff:10.88.0.5]:1234": false,
		"[fd88:88::5]:51820":      false,
		"127.0.0.1:1":             false,
		"0.0.0.0:51820":           false,
		"0.1.2.3:51820":           false,
		"255.255.255.255:51820":   false,
		"[::]:51820":              false,
		"[::1]:51820":             false,
		"224.0.0.1:51820":         false,
		"[ff02::1]:51820":         false,
		"169.254.1.1:51820":       false,
		"[fe80::1]:51820":         false,
		"203.0.113.7:0":           false,
		"203.0.113.7":             false,
		"nonsense":                false,
		"":                        false,
		"203.0.113.7:51820":       true,
		"203.0.113.7:65535":       true,
		"[2001:db8::1]:51920":     true,
		"10.89.0.5:51820":         true,
	} {
		endpoint, got := UsableEndpoint(text)
		if got != want {
			t.Errorf("%q: %v, want %v", text, got, want)
		}
		if !got && endpoint != (netip.AddrPort{}) {
			t.Errorf("%q: an unusable endpoint came back as %v", text, endpoint)
		}
	}
	if endpoint, ok := UsableEndpoint("203.0.113.7:51820"); !ok || endpoint.String() != "203.0.113.7:51820" {
		t.Errorf("endpoint %v", endpoint)
	}
}

func TestCheckPathsKeepsOnlyLinkablePeers(t *testing.T) {
	document := laptopsNetwork()
	document.Members[1].Cut = true
	paths := []Path{
		{nodeM, "198.51.100.10:51820"},
		{nodeL, "198.51.100.9:51820"},
		{nodeB, "198.51.100.2:51820"},
		{nodeStranger, "198.51.100.5:51820"},
		{nodeA, "198.51.100.1:51820"},
		{nodeA, "198.51.100.77:51820"},
		{nodeC, "10.88.0.3:51820"},
	}
	got := CheckPaths(document, nodeL, paths)
	if len(got) != 1 || got[nodeA] != "198.51.100.1:51820" {
		t.Fatalf("a laptop keeps only its path to a server: %v", got)
	}
	if got := CheckPaths(document, nodeL, []Path{{nodeC, "198.51.100.3:51821"}}); len(got) != 1 || got[nodeC] != "198.51.100.3:51821" {
		t.Fatalf("a path with a usable endpoint is kept: %v", got)
	}
	if got := CheckPaths(document, nodeA, []Path{{nodeL, "198.51.100.9:51820"}, {nodeC, "198.51.100.3:51821"}, {nodeA, "198.51.100.1:51820"}}); len(got) != 2 {
		t.Fatalf("a server keeps laptops and servers, never itself: %v", got)
	}
	if got := CheckPaths(document, nodeStranger, paths); len(got) != 0 {
		t.Fatalf("a stranger keeps nothing: %v", got)
	}
	if got := CheckPaths(document, nodeL, nil); got == nil || len(got) != 0 {
		t.Fatalf("no paths: %v", got)
	}
}

func TestPathListGivesBackEverySavedPath(t *testing.T) {
	document := laptopsNetwork()
	saved := CheckPaths(document, nodeA, []Path{{nodeL, "198.51.100.9:51820"}, {nodeC, "198.51.100.3:51821"}})
	if len(saved) != 2 {
		t.Fatalf("two paths saved: %v", saved)
	}
	if got := CheckPaths(document, nodeA, PathList(saved)); !maps.Equal(got, saved) {
		t.Fatalf("the saved paths do not come back: %v", got)
	}
	if got := PathList(nil); len(got) != 0 {
		t.Fatalf("no saved paths: %v", got)
	}
}

func TestCheckPathsKeepsOneEntryPerNodeAndAtMost32(t *testing.T) {
	document := laptopNetwork()
	var paths []Path
	for range 40 {
		paths = append(paths, Path{nodeA, "198.51.100.1:51820"})
	}
	if got := CheckPaths(document, nodeC, paths); len(got) != 1 {
		t.Fatalf("one entry per node: %v", got)
	}
	paths = nil
	for index := range 40 {
		node := fmt.Sprintf("%08d-0000-4000-8000-000000000000", index)
		document.Members = append(document.Members, Member{Node: node})
		paths = append(paths, Path{node, fmt.Sprintf("198.51.100.%d:51820", index+1)})
	}
	if got := CheckPaths(document, nodeC, paths); len(got) != 32 {
		t.Fatalf("%d paths kept", len(got))
	}
}

func TestCheckCarriesOnlyOnAMeetingPointAndOutsideSignedPorts(t *testing.T) {
	document := laptopsNetwork()
	document.Members = append(document.Members, Member{Node: nodeN, Name: "server-5", Address: "10.88.0.11", Key: "key-n", Port: 51820, NAT: true})
	nat := []Carry{{51930, nodeA, nodeN}}
	if got := CheckCarries(document, nodeC, nat); len(got) != 0 {
		t.Fatalf("a member behind NAT carries nothing: %v", got)
	}
	if got := CheckCarries(document, nodeL, nat); len(got) != 0 {
		t.Fatalf("a laptop carries nothing: %v", got)
	}
	if got := CheckCarries(document, nodeStranger, nat); len(got) != 0 {
		t.Fatalf("a stranger carries nothing: %v", got)
	}
	cut := laptopsNetwork()
	cut.Members[0].Cut = true
	if got := CheckCarries(cut, nodeA, []Carry{{51930, nodeB, nodeC}}); len(got) != 0 {
		t.Fatalf("a cut member carries nothing: %v", got)
	}

	cases := []struct {
		name  string
		carry Carry
	}{
		{"a port a laptop's signed relay uses", Carry{51920, nodeB, nodeC}},
		{"another laptop's signed relay port", Carry{51921, nodeB, nodeC}},
		{"port 51919", Carry{51919, nodeB, nodeC}},
		{"port 0", Carry{0, nodeB, nodeC}},
		{"a negative port", Carry{-1, nodeB, nodeC}},
		{"port 52176", Carry{52176, nodeB, nodeC}},
		{"a carry between a member and itself", Carry{51930, nodeB, nodeB}},
		{"a carry naming the meeting point as a", Carry{51930, nodeA, nodeB}},
		{"a carry naming the meeting point as b", Carry{51930, nodeB, nodeA}},
		{"two laptops", Carry{51930, nodeL, nodeM}},
		{"a stranger", Carry{51930, nodeB, nodeStranger}},
	}
	for _, entry := range cases {
		if got := CheckCarries(document, nodeA, []Carry{entry.carry}); len(got) != 0 {
			t.Errorf("%s was kept: %v", entry.name, got)
		}
	}
	document.Members[4].Cut = true
	if got := CheckCarries(document, nodeA, []Carry{{51930, nodeB, nodeM}}); len(got) != 0 {
		t.Errorf("a cut member was kept: %v", got)
	}
	document.Members[4].Cut = false

	valid := []Carry{
		{52175, nodeB, nodeC},
		{51935, nodeC, nodeN},
		{51930, nodeB, nodeN},
		{51930, nodeC, nodeB},
		{51931, nodeL, nodeB},
		{51919, nodeC, nodeN},
	}
	want := []Carry{
		{51930, nodeB, nodeN},
		{51931, nodeL, nodeB},
		{51935, nodeC, nodeN},
		{52175, nodeB, nodeC},
	}
	if got := CheckCarries(document, nodeA, valid); !slices.Equal(got, want) {
		t.Fatalf("carries %v, want %v", got, want)
	}
}

func TestCheckCarriesKeepsAtMost32SortedByPort(t *testing.T) {
	document := laptopNetwork()
	var carries []Carry
	for port := 52100; port >= 51930; port-- {
		carries = append(carries, Carry{port, nodeB, nodeC})
	}
	got := CheckCarries(document, nodeA, carries)
	if len(got) != 32 || got[0].Port != 51930 || !slices.IsSortedFunc(got, func(a, b Carry) int { return a.Port - b.Port }) {
		t.Fatalf("carries %v", got)
	}
}

func TestSignedRelayPortsAreEveryLaptopsRelayPort(t *testing.T) {
	document := laptopsNetwork()
	document.Members[3].Cut = true
	got := SignedRelayPorts(document)
	if len(got) != 2 || !got[51920] || !got[51921] {
		t.Fatalf("ports %v", got)
	}
	if got := SignedRelayPorts(Document{}); len(got) != 0 {
		t.Fatalf("ports %v", got)
	}
}

func peerSection(t *testing.T, config, key string) string {
	t.Helper()
	start := strings.Index(config, "PublicKey = "+key+"\n")
	if start < 0 {
		t.Fatalf("no peer %s:\n%s", key, config)
	}
	section := config[start:]
	if end := strings.Index(section, "\n[Peer]"); end >= 0 {
		section = section[:end+1]
	}
	return section
}

func TestRenderUsesThePathOverride(t *testing.T) {
	document := laptopNetwork()
	paths := map[string]string{nodeA: "198.51.100.9:51920"}
	config := Render(document, document.Members[2], "private", laptopPSK, nil, false, paths)
	if section := peerSection(t, config, "key-a"); !strings.Contains(section, "Endpoint = 198.51.100.9:51920\n") || strings.Contains(section, "203.0.113.1") || strings.Count(section, "Endpoint") != 1 {
		t.Fatalf("the override does not win over the signed endpoint:\n%s", section)
	}
	if section := peerSection(t, config, "key-b"); !strings.Contains(section, "Endpoint = 203.0.113.2:51820\n") {
		t.Fatalf("another peer lost its signed endpoint:\n%s", section)
	}
	if section := peerSection(t, config, "key-l"); !strings.Contains(section, "Endpoint = 203.0.113.1:51920\n") {
		t.Fatalf("the meeting endpoint changed:\n%s", section)
	}

	config = Render(document, document.Members[2], "private", laptopPSK, nil, false, map[string]string{nodeL: "198.51.100.9:51925"})
	if section := peerSection(t, config, "key-l"); !strings.Contains(section, "Endpoint = 198.51.100.9:51925\n") || strings.Contains(section, ":51920") {
		t.Fatalf("the override does not win over the meeting endpoint:\n%s", section)
	}

	config = Render(document, document.Members[0], "private", laptopPSK, nil, false, map[string]string{nodeC: "198.51.100.9:51920"})
	if section := peerSection(t, config, "key-c"); !strings.Contains(section, "Endpoint = 198.51.100.9:51920\n") {
		t.Fatalf("a peer behind NAT with no signed endpoint gets no line:\n%s", section)
	}
	if section := peerSection(t, config, "key-l"); strings.Contains(section, "Endpoint") {
		t.Fatalf("an unrelated laptop got a line:\n%s", section)
	}
}

func TestRenderWithoutPathsIsUnchanged(t *testing.T) {
	document := laptopNetwork()
	for index := range document.Members[:3] {
		bare := Render(document, document.Members[index], "private", laptopPSK, nil, false, nil)
		if empty := Render(document, document.Members[index], "private", laptopPSK, nil, false, map[string]string{}); bare != empty {
			t.Errorf("%s: nil and empty differ:\n%s\n%s", document.Members[index].Name, bare, empty)
		}
		if strings.Contains(bare, "198.51.100") {
			t.Errorf("%s:\n%s", document.Members[index].Name, bare)
		}
	}
}
