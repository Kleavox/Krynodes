package service

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kleavox/krynodes/agent/internal/network"
	"github.com/Kleavox/krynodes/agent/internal/reporter"
	"github.com/Kleavox/krynodes/agent/windows/internal/tunnel"
)

const (
	relayHost = "198.51.100.9"
	wifi      = 7
)

var (
	gateway = netip.MustParseAddr("192.168.1.1")
	home    = tunnel.System{
		Default4: tunnel.Gateway{Interface: wifi, Via: gateway},
		Links:    []tunnel.Link{{Interface: wifi, Prefix: netip.MustParsePrefix("192.168.1.0/24")}},
	}
)

func (f *fixture) serverA(version int, parent string, edit func(*network.Document)) []byte {
	f.t.Helper()
	return f.edited(f.document(version, parent, true), func(document *network.Document) {
		document.Members[0].PSK[server3] = "c2VhbGVk"
		document.Members[1].PSK[server3] = "c2VhbGVk"
		document.Members[2].PSK[server3] = f.psk()
		document.Members = append(document.Members, network.Member{Node: server3, Name: "server-a", Address: "10.88.0.3", Key: wgKey(3), Signer: wgKey(13), SealKey: otherSealKey, Port: network.FirstPort, Endpoint: endpoint("203.0.113.3:51820"), PSK: map[string]string{server1: "c2VhbGVk", server2: "c2VhbGVk", laptop1: "c2VhbGVk"}})
		if edit != nil {
			edit(document)
		}
	})
}

func (f *fixture) join(body []byte) {
	f.t.Helper()
	if got := f.deliver(1, f.sign(body)); !got.OK {
		f.t.Fatal(got.Message)
	}
}

func (f *fixture) next(version int, previous []byte, edit func(*network.Document)) []byte {
	f.t.Helper()
	body := f.serverA(version, network.BodyHash(previous), edit)
	if got := f.deliver(version, f.sign(body)); !got.OK {
		f.t.Fatal(got.Message)
	}
	return body
}

func (f *fixture) exitThrough(node string) {
	f.t.Helper()
	f.service.mu.Lock()
	f.service.exit = node
	f.service.refresh()
	f.service.mu.Unlock()
	f.service.push()
}

func (f *fixture) pinged() func() []string {
	var lock sync.Mutex
	var sent []string
	f.service.Ping = func(address string) (time.Duration, bool) {
		lock.Lock()
		defer lock.Unlock()
		sent = append(sent, address)
		return 0, true
	}
	return func() []string {
		f.service.kicks.Wait()
		lock.Lock()
		defer lock.Unlock()
		taken := slices.Sorted(slices.Values(sent))
		sent = nil
		return taken
	}
}

func paths(list ...reporter.HintPath) reporter.Hints {
	return reporter.Hints{Paths: &list}
}

func path(node, endpoint string) reporter.HintPath {
	return reporter.HintPath{Node: node, Endpoint: endpoint}
}

func planOf(wanted Wanted) tunnel.Plan {
	config := tunnel.Config{Key: wanted.Key, Address: wanted.Address, MTU: wanted.MTU, DNS: wanted.DNS, Exit: wanted.Exit != "", Local: wanted.Local}
	for _, peer := range wanted.Peers {
		config.Peers = append(config.Peers, tunnel.Peer{Key: peer.Key, PresharedKey: peer.PresharedKey, Endpoint: peer.Endpoint, Pin: peer.Pin, Relay: peer.Relay, AllowedIPs: peer.AllowedIPs, Keepalive: peer.PersistentKeepalive})
	}
	return tunnel.Build(config, home)
}

func pinned(plan tunnel.Plan, host string) bool {
	return slices.Contains(plan.Routes, tunnel.Route{Prefix: netip.MustParsePrefix(host + "/32"), Interface: wifi, Via: gateway})
}

func viaOf(t *testing.T, f *fixture, node string) string {
	t.Helper()
	for _, server := range f.service.Status(0).Servers {
		if server.Node == node {
			return server.Via
		}
	}
	t.Fatalf("no server %s in the tray", node)
	return ""
}

func TestAPathOverridesTheEndpointAndThePin(t *testing.T) {
	f := newFixture(t)
	f.join(f.serverA(1, "", nil))
	f.hint(reporter.Hints{Endpoints: []reporter.HintEndpoint{{Key: wgKey(3), Endpoint: relayHost + ":51820"}}})
	f.exitThrough(server1)
	pinged := f.pinged()
	before := planOf(f.last())
	if pinned(before, relayHost) {
		t.Fatalf("the seen host of a server is pinned before any path: %+v", before.Routes)
	}
	relayed, direct := relayHost+":51925", "198.51.100.20:51833"
	f.hint(paths(path(server2, relayed), path(server3, direct)))
	last := f.last()
	if behind := peerOf(t, last.Peers, server2); behind.Endpoint != relayed || behind.Pin != relayed || !behind.Relay {
		t.Fatalf("the member behind NAT is not on its path: %+v", behind)
	}
	if listed := peerOf(t, last.Peers, server3); listed.Endpoint != direct || listed.Pin != direct || listed.Relay {
		t.Fatalf("a listening server is not on its path: %+v", listed)
	}
	if last.Exit != server1 || !slices.Equal(peerOf(t, last.Peers, server1).AllowedIPs, []string{"10.88.0.1/32", "0.0.0.0/0", "::/0"}) {
		t.Fatalf("the exit node was lost: %+v", last)
	}
	plan := planOf(last)
	if !pinned(plan, relayHost) || !pinned(plan, "198.51.100.20") {
		t.Fatalf("a relay host or a punched address goes into the tunnel: %+v", plan.Routes)
	}
	if got := pinged(); !slices.Equal(got, []string{"10.88.0.2", "10.88.0.3"}) {
		t.Fatalf("pinged %v", got)
	}

	applied := len(f.applied)
	f.hint(paths(path(server2, relayed), path(server3, direct)))
	if got := pinged(); len(got) != 0 || len(f.applied) != applied {
		t.Fatalf("a path already in force was set again: pinged %v, applied %d more", got, len(f.applied)-applied)
	}

	f.hint(paths(path(server2, relayed), path(server3, "198.51.100.21:51834")))
	if got := pinged(); !slices.Equal(got, []string{"10.88.0.3"}) {
		t.Fatalf("only the path that moved is pinged: %v", got)
	}
	if listed := peerOf(t, f.last().Peers, server3); listed.Endpoint != "198.51.100.21:51834" || listed.Pin != listed.Endpoint {
		t.Fatalf("the moved path %+v", listed)
	}

	f.hint(paths())
	if got := pinged(); len(got) != 0 {
		t.Fatalf("clearing the paths pinged %v", got)
	}
	back := peerOf(t, f.last().Peers, server2)
	if back.Endpoint != "203.0.113.1:51920" || back.Pin != "203.0.113.1:51920" || pinned(planOf(f.last()), relayHost) {
		t.Fatalf("an empty set did not restore the signed meeting: %+v", back)
	}
	if again := peerOf(t, f.last().Peers, server3); again.Endpoint != relayHost+":51820" || again.Pin != "203.0.113.3:51820" {
		t.Fatalf("an empty set did not restore the listed server: %+v", again)
	}
}

func TestOnlyAMovedPathOnAnUpTunnelIsPinged(t *testing.T) {
	f := newFixture(t)
	f.join(f.serverA(1, "", nil))
	pinged := f.pinged()
	f.hint(reporter.Hints{Endpoints: []reporter.HintEndpoint{{Key: wgKey(3), Endpoint: "198.51.100.8:51820"}}})
	if got := pinged(); len(got) != 0 {
		t.Fatalf("a hint without paths pinged %v", got)
	}
	f.service.Connect(false)
	f.hint(paths(path(server3, "198.51.100.22:51833")))
	if got := pinged(); len(got) != 0 {
		t.Fatalf("a disconnected laptop pinged %v", got)
	}
	if record := f.record(); record.Paths[server3] != "198.51.100.22:51833" {
		t.Fatalf("a path hint while disconnected was not kept: %v", record.Paths)
	}
}

func TestALaptopIgnoresRelaysAndHostilePaths(t *testing.T) {
	f := newFixture(t)
	f.join(f.serverA(1, "", func(document *network.Document) {
		for _, index := range []int{0, 1, 3} {
			document.Members[index].PSK[laptop2] = "c2VhbGVk"
		}
		document.Members = append(document.Members, network.Member{Node: laptop2, Name: "laptop-2", Address: "10.88.0.11", Key: wgKey(11), Signer: wgKey(21), SealKey: otherSealKey, Port: network.FirstPort, Kind: "laptop", PSK: map[string]string{server1: "c2VhbGVk", server2: "c2VhbGVk", server3: "c2VhbGVk"}, Relay: map[string]int{server2: network.FirstRelayPort + 1}})
	}))
	pinged := f.pinged()
	before := f.last()
	hostile := []reporter.HintPath{
		path("99999999-9999-4999-8999-999999999999", "203.0.113.50:51820"),
		path(laptop1, "203.0.113.50:51820"),
		path(laptop2, "203.0.113.50:51820"),
	}
	for _, endpoint := range []string{"10.88.0.2:51820", "10.88.255.255:51820", "[fd88:88::2]:51820", "127.0.0.1:51820", "[::1]:51820", "0.0.0.0:51820", "[::]:51820", "0.1.2.3:51820", "224.0.0.1:51820", "[ff02::1]:51820", "169.254.1.1:51820", "[fe80::1]:51820", "255.255.255.255:51820", "203.0.113.50:0", "203.0.113.50", "not an endpoint", ""} {
		hostile = append(hostile, path(server2, endpoint), path(server3, endpoint))
	}
	for _, one := range hostile {
		f.hint(paths(one))
		if now := f.last(); !reflect.DeepEqual(now, before) || len(f.record().Paths) != 0 {
			t.Fatalf("%+v changed the tunnel: %+v, record %v", one, now, f.record().Paths)
		}
	}
	f.hint(paths(hostile...))
	if now := f.last(); !reflect.DeepEqual(now, before) || len(f.record().Paths) != 0 || len(pinged()) != 0 {
		t.Fatalf("a hostile set changed the tunnel: %+v", now)
	}

	f.hint(paths(append([]reporter.HintPath{path(server3, "198.51.100.20:51833")}, hostile...)...))
	if record := f.record(); !reflect.DeepEqual(record.Paths, map[string]string{server3: "198.51.100.20:51833"}) {
		t.Fatalf("a mixed hint kept %v", record.Paths)
	}
	if got := pinged(); !slices.Equal(got, []string{"10.88.0.3"}) {
		t.Fatalf("pinged %v", got)
	}

	relays := []reporter.HintRelay{{Port: 51930, A: server2, B: server3}}
	f.hint(reporter.Hints{Relays: &relays})
	f.hint(reporter.Hints{Paths: &[]reporter.HintPath{path(server3, "198.51.100.20:51833")}, Relays: &relays})
	raw, err := os.ReadFile(filepath.Join(f.service.Dir, stateFile))
	if err != nil {
		t.Fatal(err)
	}
	if text := string(raw); strings.Contains(text, "relays") || strings.Contains(text, "carries") || strings.Contains(text, "51930") {
		t.Fatalf("a laptop kept a relay: %s", text)
	}
	if got := pinged(); len(got) != 0 {
		t.Fatalf("a relays hint pinged %v", got)
	}
}

func TestAPathToACutServerIsIgnored(t *testing.T) {
	f := newFixture(t)
	first := f.serverA(1, "", nil)
	f.join(first)
	f.next(2, first, func(document *network.Document) { document.Members[3].Cut = true })
	before := f.last()
	if len(before.Peers) != 2 {
		t.Fatalf("a cut server is still a peer: %+v", before.Peers)
	}
	f.hint(paths(path(server3, "198.51.100.20:51833")))
	if now := f.last(); !reflect.DeepEqual(now, before) || len(f.record().Paths) != 0 {
		t.Fatalf("a path to a cut server: %+v %v", now, f.record().Paths)
	}
}

func TestTheTrayNamesTheRelayServer(t *testing.T) {
	f := newFixture(t)
	f.join(f.serverA(1, "", nil))
	if via := viaOf(t, f, server2); via != "server-1" {
		t.Fatalf("a member behind NAT with no path is shown via %q", via)
	}
	f.hint(paths(path(server2, "203.0.113.3:51925")))
	if via, other := viaOf(t, f, server2), viaOf(t, f, server3); via != "server-a" || other != "" {
		t.Fatalf("relayed through its signed host: %q, and %q for the relay itself", via, other)
	}
	f.hint(paths(path(server2, relayHost+":51926")))
	if via := viaOf(t, f, server2); via != "" {
		t.Fatalf("an unknown relay host is named %q", via)
	}
	f.hint(reporter.Hints{Endpoints: []reporter.HintEndpoint{{Key: wgKey(3), Endpoint: relayHost + ":51820"}}})
	f.hint(paths(path(server2, relayHost+":51926")))
	if via := viaOf(t, f, server2); via != "server-a" {
		t.Fatalf("relayed through its seen host: %q", via)
	}
	f.hint(paths(path(server2, "203.0.113.3:52175"), path(server3, "203.0.113.1:51920")))
	if via, second := viaOf(t, f, server2), viaOf(t, f, server3); via != "server-a" || second != "server-1" {
		t.Fatalf("both ends of the range: %q and %q", via, second)
	}
	f.hint(paths(path(server2, "203.0.113.3:52176"), path(server3, "203.0.113.1:51919")))
	if via, second := viaOf(t, f, server2), viaOf(t, f, server3); via != "" || second != "" {
		t.Fatalf("a port outside the relay range is named: %q and %q", via, second)
	}
	f.hint(paths(path(server2, "198.51.100.30:51833")))
	if via := viaOf(t, f, server2); via != "" {
		t.Fatalf("a punched path is shown via %q", via)
	}
	f.hint(paths(path(server2, "203.0.113.1:51820")))
	if via := viaOf(t, f, server2); via != "" {
		t.Fatalf("a path in the listen range is shown via %q", via)
	}
	f.hint(paths())
	if via := viaOf(t, f, server2); via != "server-1" {
		t.Fatalf("with its path gone the member behind NAT is shown via %q", via)
	}
}

func TestAPathReachesAServerWithNoSignedEndpoint(t *testing.T) {
	f := newFixture(t)
	f.join(f.serverA(1, "", func(document *network.Document) { document.Members[3].Endpoint = nil }))
	pinged := f.pinged()
	if len(f.last().Peers) != 2 {
		t.Fatalf("a server with no endpoint and no path is a peer: %+v", f.last().Peers)
	}
	f.hint(paths(path(server3, "198.51.100.20:51833")))
	peers := f.last().Peers
	if len(peers) != 3 {
		t.Fatalf("peers %+v", peers)
	}
	if reached := peerOf(t, peers, server3); reached.Endpoint != "198.51.100.20:51833" || reached.Pin != reached.Endpoint || reached.Key != wgKey(3) || !slices.Equal(reached.AllowedIPs, []string{"10.88.0.3/32"}) || reached.PersistentKeepalive != network.Keepalive || reached.PresharedKey == "" {
		t.Fatalf("the server reached only by its path: %+v", reached)
	}
	if got := pinged(); !slices.Equal(got, []string{"10.88.0.3"}) {
		t.Fatalf("pinged %v", got)
	}
	f.hint(paths())
	if len(f.last().Peers) != 2 {
		t.Fatalf("a dropped path left its peer: %+v", f.last().Peers)
	}

	document, self, psk := reach()
	document.Members[2].Endpoint = nil
	without := laptopPeers(document, document, self, server1, "", psk, nil)
	with := laptopPeers(document, document, self, server1, "", psk, map[string]string{server3: "198.51.100.20:51833"})
	if len(with) != len(without)+1 || peerOf(t, with, server3).Endpoint != "198.51.100.20:51833" {
		t.Fatalf("without %+v, with %+v", without, with)
	}
}

func TestAPathBeatsTheMeetingAndASeenEndpoint(t *testing.T) {
	document, self, psk := reach()
	hinted := current(document, nil, map[string]string{wgKey(3): "198.51.100.3:51821"})
	peers := laptopPeers(hinted, document, self, server3, "", psk, map[string]string{server2: "198.51.100.40:51930", server3: "198.51.100.41:51833"})
	if behind := peerOf(t, peers, server2); behind.Endpoint != "198.51.100.40:51930" || behind.Pin != behind.Endpoint || !behind.Relay {
		t.Fatalf("the member behind NAT %+v", behind)
	}
	if meeting := peerOf(t, peers, server3); meeting.Endpoint != "198.51.100.41:51833" || meeting.Pin != meeting.Endpoint {
		t.Fatalf("the meeting point %+v", meeting)
	}
	if listed := peerOf(t, peers, server1); listed.Endpoint != "203.0.113.1:51820" || listed.Pin != listed.Endpoint {
		t.Fatalf("a server with no path %+v", listed)
	}
	ignored := laptopPeers(document, document, self, server3, "", psk, map[string]string{server4: "198.51.100.42:51820", laptop2: "198.51.100.43:51820", "no-such-node": "198.51.100.44:51820"})
	if !reflect.DeepEqual(ignored, laptopPeers(document, document, self, server3, "", psk, nil)) {
		t.Fatalf("a path for a cut server, a laptop or a stranger changed the peers: %+v", ignored)
	}
}

func TestASeenEndpointNeverOverridesAPath(t *testing.T) {
	f := newFixture(t)
	f.join(f.serverA(1, "", nil))
	f.hint(paths(path(server3, "198.51.100.20:51833")))
	before := f.last()
	f.hint(reporter.Hints{Endpoints: []reporter.HintEndpoint{{Key: wgKey(3), Endpoint: "198.51.100.77:51830"}, {Key: f.server.Public, Endpoint: "198.51.100.78:51831"}}})
	now := f.last()
	if peer := peerOf(t, now.Peers, server3); peer.Endpoint != "198.51.100.20:51833" || peer.Pin != "198.51.100.20:51833" {
		t.Fatalf("a seen endpoint moved a path in force: %+v", peer)
	}
	if peer := peerOf(t, now.Peers, server1); peer.Endpoint != "198.51.100.78:51831" {
		t.Fatalf("a seen endpoint for a server with no path was dropped: %+v", peer)
	}
	if record := f.record(); record.Endpoints[wgKey(3)] != "" || record.Paths[server3] != "198.51.100.20:51833" {
		t.Fatalf("record endpoints %v, paths %v", record.Endpoints, record.Paths)
	}
	if peerOf(t, before.Peers, server1).Endpoint == peerOf(t, now.Peers, server1).Endpoint {
		t.Fatalf("the unrelated endpoint did not change")
	}

	f.hint(reporter.Hints{Paths: &[]reporter.HintPath{path(server3, "198.51.100.25:51835")}, Endpoints: []reporter.HintEndpoint{{Key: wgKey(3), Endpoint: "198.51.100.79:51832"}}})
	if peer := peerOf(t, f.last().Peers, server3); peer.Endpoint != "198.51.100.25:51835" || peer.Pin != peer.Endpoint {
		t.Fatalf("one hint carrying both: the path did not win: %+v", peer)
	}
	if record := f.record(); record.Endpoints[wgKey(3)] != "" {
		t.Fatalf("the seen endpoint was kept under a path: %v", record.Endpoints)
	}

	f.hint(reporter.Hints{Paths: &[]reporter.HintPath{}, Endpoints: []reporter.HintEndpoint{{Key: wgKey(3), Endpoint: "198.51.100.79:51832"}}})
	if peer := peerOf(t, f.last().Peers, server3); peer.Endpoint != "198.51.100.79:51832" || peer.Pin != "203.0.113.3:51820" {
		t.Fatalf("a path dropped in the same hint should leave the seen endpoint: %+v", peer)
	}
}

func TestPathsSurviveAServiceRestart(t *testing.T) {
	f := newFixture(t)
	f.join(f.serverA(1, "", nil))
	f.hint(paths(path(server2, "203.0.113.3:51925"), path(server3, "198.51.100.20:51833")))
	before := f.last()
	raw, err := os.ReadFile(filepath.Join(f.service.Dir, stateFile))
	if err != nil {
		t.Fatal(err)
	}
	var kept struct {
		Paths map[string]string `json:"paths"`
	}
	if err := json.Unmarshal(raw, &kept); err != nil || !reflect.DeepEqual(kept.Paths, map[string]string{server2: "203.0.113.3:51925", server3: "198.51.100.20:51833"}) {
		t.Fatalf("the saved state says %s (%v)", raw, err)
	}

	var restarted []Wanted
	again := &Service{Dir: f.service.Dir, Secrets: f.secrets, Now: f.service.Now, Apply: func(wanted Wanted) error { restarted = append(restarted, wanted); return nil }, hub: f.hub}
	again.mu.Lock()
	again.refresh()
	again.mu.Unlock()
	again.push()
	if len(restarted) != 1 || !reflect.DeepEqual(restarted[0], before) {
		t.Fatalf("a restart did not bring the paths back:\n%+v\nwant\n%+v", restarted, before)
	}

	hint := func(hints reporter.Hints) {
		hints.Type, hints.Held, hints.Connected = "hints", []string{}, []string{}
		again.receive(hints)
	}
	hint(reporter.Hints{})
	if len(restarted) != 1 {
		t.Fatalf("a hint without paths changed the tunnel: %+v", restarted[1:])
	}
	hint(paths(path(server3, "198.51.100.21:51834")))
	now := restarted[len(restarted)-1]
	if peer := peerOf(t, now.Peers, server3); peer.Endpoint != "198.51.100.21:51834" {
		t.Fatalf("the full hint did not replace the path: %+v", peer)
	}
	if behind := peerOf(t, now.Peers, server2); behind.Endpoint != "203.0.113.1:51920" {
		t.Fatalf("the full hint left a stale path: %+v", behind)
	}
	hint(paths())
	if now := restarted[len(restarted)-1]; peerOf(t, now.Peers, server3).Endpoint != "203.0.113.3:51820" || len(again.last.Peers) != 3 {
		t.Fatalf("an empty hint left a path: %+v", now)
	}
}

func TestANewDocumentDropsAPathItNoLongerAllows(t *testing.T) {
	f := newFixture(t)
	first := f.serverA(1, "", nil)
	f.join(first)
	f.hint(paths(path(server2, "203.0.113.3:51925"), path(server3, "198.51.100.20:51833")))
	same := f.next(2, first, nil)
	if record := f.record(); len(record.Paths) != 2 || peerOf(t, f.last().Peers, server3).Endpoint != "198.51.100.20:51833" {
		t.Fatalf("a document that changes nothing for the paths dropped them: %v", record.Paths)
	}
	cut := f.next(3, same, func(document *network.Document) { document.Members[3].Cut = true })
	if record := f.record(); !reflect.DeepEqual(record.Paths, map[string]string{server2: "203.0.113.3:51925"}) {
		t.Fatalf("a path to a cut server survived: %v", record.Paths)
	}
	if peers := f.last().Peers; len(peers) != 2 || peerOf(t, peers, server2).Endpoint != "203.0.113.3:51925" {
		t.Fatalf("peers %+v", peers)
	}
	f.next(4, cut, func(document *network.Document) {
		document.Members[3].Cut = true
		document.Members = slices.DeleteFunc(document.Members, func(entry network.Member) bool { return entry.Node == server2 })
		for index := range document.Members {
			delete(document.Members[index].PSK, server2)
			delete(document.Members[index].Relay, server2)
		}
	})
	if record := f.record(); len(record.Paths) != 0 {
		t.Fatalf("a path to a removed server survived: %v", record.Paths)
	}
	if peers := f.last().Peers; len(peers) != 1 || peers[0].Node != server1 {
		t.Fatalf("peers %+v", peers)
	}
	raw, err := os.ReadFile(filepath.Join(f.service.Dir, stateFile))
	if err != nil || strings.Contains(string(raw), `"paths"`) {
		t.Fatalf("the saved state still names paths: %s (%v)", raw, err)
	}
}

func TestALeavingLaptopForgetsItsPaths(t *testing.T) {
	f := newFixture(t)
	first := f.serverA(1, "", nil)
	f.join(first)
	f.hint(paths(path(server3, "198.51.100.20:51833")))
	left := f.edited(f.serverA(2, network.BodyHash(first), nil), func(document *network.Document) { document.Deleted = true })
	if got := f.deliver(2, f.sign(left)); !got.OK {
		t.Fatal(got.Message)
	}
	if record := f.record(); len(record.Paths) != 0 {
		t.Fatalf("a laptop that left kept %v", record.Paths)
	}
}

func TestAMissThroughAPathedServerNeverMovesTheMeetingPoint(t *testing.T) {
	f := newFixture(t)
	f.join(f.serverA(1, "", nil))
	f.hint(reporter.Hints{Connected: []string{server2}, Paths: &[]reporter.HintPath{path(server2, "198.51.100.40:51833")}})
	f.natRound(0, 21, false)
	if f.service.meet != server3 {
		t.Fatalf("the meeting point is %q", f.service.meet)
	}
	f.hub.sent = nil
	f.natRound(22, 300, false)
	if f.service.meet != server3 || len(sentOf[reporter.Meet](f.hub)) != 0 {
		t.Fatalf("a member behind NAT with a path moved the laptop to %q: %+v", f.service.meet, sentOf[reporter.Meet](f.hub))
	}
	if behind := peerOf(t, f.last().Peers, server2); behind.Endpoint != "198.51.100.40:51833" {
		t.Fatalf("the path was lost: %+v", behind)
	}
	f.hint(reporter.Hints{Connected: []string{server2}, Paths: &[]reporter.HintPath{}})
	f.natRound(301, 330, false)
	if f.service.meet != server1 {
		t.Fatalf("with the path gone a broken relay is left again, still on %q", f.service.meet)
	}
}

func TestHintsLeaveTheLockFreeWhenTakingThemPanics(t *testing.T) {
	f := newFixture(t)
	f.join(f.serverA(1, "", nil))
	f.service.Secrets = nil
	panicked := func() (caught any) {
		defer func() { caught = recover() }()
		f.service.hints(reporter.Hints{Endpoints: []reporter.HintEndpoint{{Key: wgKey(3), Endpoint: "198.51.100.79:51832"}}})
		return nil
	}()
	if panicked == nil {
		t.Fatal("saving the hints without secrets did not panic")
	}
	if !f.service.mu.TryLock() {
		t.Fatal("a panic while taking hints left the service locked")
	}
	f.service.mu.Unlock()
}
