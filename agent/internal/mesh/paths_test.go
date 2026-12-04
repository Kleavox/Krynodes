package mesh

import (
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Kleavox/krynodes/agent/internal/network"
	"github.com/Kleavox/krynodes/agent/internal/reporter"
)

func pathsHint(paths ...reporter.HintPath) reporter.Hints {
	return reporter.Hints{Type: "hints", Paths: &paths}
}

func relaysHint(relays ...reporter.HintRelay) reporter.Hints {
	return reporter.Hints{Type: "hints", Relays: &relays}
}

func (n *testNet) hint(t *testing.T, hints reporter.Hints) {
	t.Helper()
	n.m.Hints(t.Context(), hints)
	n.m.kicks.Wait()
}

func (n *testNet) record(t *testing.T) record {
	t.Helper()
	current, err := n.m.load()
	if err != nil {
		t.Fatal(err)
	}
	return current
}

func cutThird(_ *network.Member, members []network.Member) []network.Member {
	members[1].Cut = true
	return members
}

func peerLines(t *testing.T, n *testNet, key string) string {
	t.Helper()
	config := readRoot(t, n.m, network.ConfigPath)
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

func TestAPathHintSetsTheEndpointAndKicksAHandshake(t *testing.T) {
	n := joinedNet(t)
	n.apply(t, asIs)
	n.run.calls = nil
	n.hint(t, pathsHint(reporter.HintPath{Node: laptopNode, Endpoint: "203.0.113.7:51820"}, reporter.HintPath{Node: behindNode, Endpoint: "198.51.100.8:51822"}))
	wantSet := []string{
		"wg set kry0 peer " + n.behind.Public + " endpoint 198.51.100.8:51822",
		"wg set kry0 peer " + n.laptop.Public + " endpoint 203.0.113.7:51820",
	}
	if got := n.run.called("wg set"); !slices.Equal(got, wantSet) {
		t.Fatalf("want %q, got %q", wantSet, got)
	}
	pings := n.run.called("ping")
	slices.Sort(pings)
	if want := []string{"ping -n -c 2 -W 1 -I kry0 10.88.0.4", "ping -n -c 2 -W 1 -I kry0 10.88.0.9"}; !slices.Equal(pings, want) {
		t.Fatalf("want %q, got %q", want, pings)
	}
	if current := n.record(t); !slices.Equal(slices.Sorted(maps.Keys(current.Paths)), []string{behindNode, laptopNode}) || current.Paths[laptopNode] != "203.0.113.7:51820" || current.Paths[behindNode] != "198.51.100.8:51822" {
		t.Fatalf("record %v", current.Paths)
	}
	if peer := peerLines(t, n, n.laptop.Public); !strings.Contains(peer, "Endpoint = 203.0.113.7:51820\n") {
		t.Fatalf("kry0.conf forgets the path:\n%s", peer)
	}

	n.run.calls = nil
	n.hint(t, pathsHint(reporter.HintPath{Node: laptopNode, Endpoint: "203.0.113.7:51820"}, reporter.HintPath{Node: behindNode, Endpoint: "198.51.100.8:51822"}))
	if len(n.run.calls) != 0 {
		t.Fatalf("a path already in force was set again: %v", n.run.calls)
	}

	n.hint(t, pathsHint(reporter.HintPath{Node: laptopNode, Endpoint: "203.0.113.9:51833"}, reporter.HintPath{Node: behindNode, Endpoint: "198.51.100.8:51822"}))
	if want := []string{"wg set kry0 peer " + n.laptop.Public + " endpoint 203.0.113.9:51833"}; !slices.Equal(n.run.called("wg set"), want) || len(n.run.called("ping")) != 1 {
		t.Fatalf("only the path that moved is set and kicked: %v", n.run.calls)
	}
	if n.record(t).Paths[laptopNode] != "203.0.113.9:51833" {
		t.Fatalf("record %v", n.record(t).Paths)
	}
}

func TestAFailedEndpointIsNotRecordedAndIsTriedAgain(t *testing.T) {
	n := joinedNet(t)
	n.apply(t, asIs)
	set := "wg set kry0 peer " + n.laptop.Public + " endpoint 203.0.113.7:51820"
	n.run.failing[set] = "Unable to modify interface\n"
	n.run.calls = nil
	n.hint(t, pathsHint(reporter.HintPath{Node: laptopNode, Endpoint: "203.0.113.7:51820"}))
	if current := n.record(t); len(current.Paths) != 0 || len(n.run.called("ping")) != 0 {
		t.Fatalf("a refused endpoint was recorded or kicked: %v %v", current.Paths, n.run.calls)
	}
	delete(n.run.failing, set)
	n.run.calls = nil
	n.hint(t, pathsHint(reporter.HintPath{Node: laptopNode, Endpoint: "203.0.113.7:51820"}))
	if len(n.run.called("wg set")) != 1 || n.record(t).Paths[laptopNode] != "203.0.113.7:51820" {
		t.Fatalf("the same hint, sent again, did not set the path: %v", n.run.calls)
	}
}

func TestAnAbsentPathsFieldChangesNothingAndAnEmptyOneClearsThem(t *testing.T) {
	n := joinedNet(t)
	n.apply(t, asIs)
	n.run.calls = nil
	n.hint(t, pathsHint())
	if len(n.run.calls) != 0 {
		t.Fatalf("an empty set with nothing in force ran %v", n.run.calls)
	}
	n.hint(t, pathsHint(reporter.HintPath{Node: laptopNode, Endpoint: "203.0.113.7:51820"}, reporter.HintPath{Node: thirdNode, Endpoint: "203.0.113.8:51830"}))
	if len(n.record(t).Paths) != 2 {
		t.Fatalf("record %v", n.record(t).Paths)
	}
	n.run.calls = nil
	n.hint(t, reporter.Hints{Type: "hints", Meetings: []reporter.HintMeeting{}, Held: []string{}})
	n.hint(t, relaysHint())
	if len(n.run.calls) != 0 || len(n.record(t).Paths) != 2 {
		t.Fatalf("a hint without paths changed them: %v %v", n.run.calls, n.record(t).Paths)
	}
	n.hint(t, pathsHint())
	if want := []string{"wg set kry0 peer " + n.third.Public + " endpoint 203.0.113.23:51820"}; !slices.Equal(n.run.called("wg set"), want) {
		t.Fatalf("a dropped path sets the signed endpoint back, and a peer with none is left to roaming: want %q, got %q", want, n.run.calls)
	}
	if len(n.run.called("ping")) != 0 {
		t.Fatalf("a dropped path kicked a handshake: %v", n.run.calls)
	}
	if current := n.record(t); len(current.Paths) != 0 {
		t.Fatalf("record %v", current.Paths)
	}
	config := readRoot(t, n.m, network.ConfigPath)
	if strings.Contains(config, "203.0.113.7:") || strings.Contains(config, "203.0.113.8:") || !strings.Contains(config, "Endpoint = 203.0.113.23:51820\n") {
		t.Fatalf("kry0.conf keeps a dropped path:\n%s", config)
	}
}

func TestADroppedPathOnALaptopGoesBackToItsMeetingPoint(t *testing.T) {
	n := joinedNet(t)
	n.apply(t, behindNAT)
	n.hint(t, pathsHint(reporter.HintPath{Node: laptopNode, Endpoint: "198.51.100.8:51820"}))
	n.run.calls = nil
	n.hint(t, pathsHint())
	if want := []string{"wg set kry0 peer " + n.laptop.Public + " endpoint 203.0.113.21:51921"}; !slices.Equal(n.run.called("wg set"), want) {
		t.Fatalf("want %q, got %q", want, n.run.calls)
	}
}

func TestAHostilePathIsIgnored(t *testing.T) {
	n := joinedNet(t)
	n.apply(t, cutThird)
	n.run.calls = nil
	n.hint(t, pathsHint(
		reporter.HintPath{Node: laptopNode, Endpoint: "10.88.0.9:51820"},
		reporter.HintPath{Node: laptopNode, Endpoint: "[fd88:88::9]:51820"},
		reporter.HintPath{Node: laptopNode, Endpoint: "127.0.0.1:51820"},
		reporter.HintPath{Node: laptopNode, Endpoint: "0.0.0.0:51820"},
		reporter.HintPath{Node: laptopNode, Endpoint: "0.1.2.3:51820"},
		reporter.HintPath{Node: laptopNode, Endpoint: "224.0.0.1:51820"},
		reporter.HintPath{Node: laptopNode, Endpoint: "169.254.1.1:51820"},
		reporter.HintPath{Node: laptopNode, Endpoint: "203.0.113.7:0"},
		reporter.HintPath{Node: laptopNode, Endpoint: "laptop-1"},
		reporter.HintPath{Node: strangeNode, Endpoint: "203.0.113.7:51820"},
		reporter.HintPath{Node: selfNode, Endpoint: "203.0.113.7:51820"},
		reporter.HintPath{Node: thirdNode, Endpoint: "203.0.113.7:51820"},
	))
	if len(n.run.calls) != 0 {
		t.Fatalf("a hostile hint ran %v", n.run.calls)
	}
	if current := n.record(t); len(current.Paths) != 0 {
		t.Fatalf("record %v", current.Paths)
	}
	if strings.Contains(readRoot(t, n.m, network.ConfigPath), "203.0.113.7") {
		t.Fatal("a hostile endpoint reached kry0.conf")
	}

	n.hint(t, pathsHint(
		reporter.HintPath{Node: laptopNode, Endpoint: "10.88.0.9:51820"},
		reporter.HintPath{Node: behindNode, Endpoint: "203.0.113.7:51820"},
		reporter.HintPath{Node: peerNode, Endpoint: "127.0.0.1:51820"},
	))
	if want := []string{"wg set kry0 peer " + n.behind.Public + " endpoint 203.0.113.7:51820"}; !slices.Equal(n.run.called("wg set"), want) {
		t.Fatalf("a hostile value spoilt a good one: want %q, got %q", want, n.run.calls)
	}
	if got := n.record(t).Paths; len(got) != 1 || got[behindNode] != "203.0.113.7:51820" {
		t.Fatalf("record %v", got)
	}
}

func TestAPathHintBeforeJoiningChangesNothing(t *testing.T) {
	n := newNet(t)
	n.run.calls = nil
	n.m.Hints(t.Context(), pathsHint(reporter.HintPath{Node: peerNode, Endpoint: "203.0.113.7:51820"}))
	if len(n.run.calls) != 0 {
		t.Fatalf("a server outside the network ran %v", n.run.calls)
	}
}

func TestCarriedRelaysOpenTheirPortsAndJoinTheRelay(t *testing.T) {
	n := joinedNet(t)
	n.apply(t, asIs)
	opened := func(port string) string { return "ufw allow " + port + "/udp comment krynodes-network" }
	n.run.calls = nil
	n.hint(t, relaysHint(
		reporter.HintRelay{Port: 51930, A: behindNode, B: thirdNode},
		reporter.HintRelay{Port: 51931, A: laptopNode, B: behindNode},
	))
	current := n.record(t)
	if !slices.Contains(n.run.calls, opened("51930")) || !slices.Contains(n.run.calls, opened("51931")) || !slices.Equal(current.Relays, []int{51920, 51930, 51931}) {
		t.Fatalf("a carried port is opened like a signed one: %v %v", n.run.calls, current.Relays)
	}
	if len(current.Carries) != 2 || current.Carries[0] != (network.Carry{Port: 51930, A: behindNode, B: thirdNode}) {
		t.Fatalf("record %+v", current.Carries)
	}
	view := n.m.view(current)
	pairs := relayPairs(view, member1(t, view), current.Carries)
	if len(pairs) != 3 || pairs[0].Port != 51920 || pairs[1].Port != 51930 || pairs[1].Sides != [2]string{n.behind.Public, n.third.Public} || pairs[1].Host.String() != "203.0.113.30" || pairs[2].Sides != [2]string{n.laptop.Public, n.behind.Public} {
		t.Fatalf("pairs %+v", pairs)
	}
	if ports := relayPorts(view, member1(t, view), current.Carries); !slices.Equal(ports, []int{51920, 51930, 51931}) {
		t.Fatalf("ports %v", ports)
	}
	n.run.calls = nil
	if kept, ok := n.m.keep(t.Context(), map[string]string{}); !ok || len(kept) != 3 || kept[1].Port != 51930 || len(n.run.called("ufw")) != 0 {
		t.Fatalf("the guard, reading the record after a restart, carries %v %v", kept, n.run.calls)
	}

	n.run.calls = nil
	n.hint(t, relaysHint(reporter.HintRelay{Port: 51930, A: behindNode, B: thirdNode}, reporter.HintRelay{Port: 51931, A: laptopNode, B: behindNode}))
	if len(n.run.calls) != 0 {
		t.Fatalf("a carry already held touched the firewall: %v", n.run.calls)
	}

	n.run.respond["ufw status numbered"] = "[ 1] 51821/udp ALLOW IN Anywhere # krynodes-network\n[ 2] 51920/udp ALLOW IN Anywhere # krynodes-network\n[ 3] 51930/udp ALLOW IN Anywhere # krynodes-network\n[ 4] 51931/udp ALLOW IN Anywhere # krynodes-network\n"
	n.hint(t, relaysHint(reporter.HintRelay{Port: 51931, A: laptopNode, B: behindNode}))
	if current = n.record(t); !slices.Contains(n.run.calls, "ufw --force delete 3") || slices.Contains(n.run.calls, "ufw --force delete 4") || slices.Contains(n.run.calls, "ufw --force delete 2") || !slices.Equal(current.Relays, []int{51920, 51931}) || len(current.Carries) != 1 {
		t.Fatalf("a carry the hub dropped closes its port, and only that one: %v %v", n.run.calls, current.Relays)
	}

	n.run.respond["ufw status numbered"] = "[ 1] 51821/udp ALLOW IN Anywhere # krynodes-network\n[ 2] 51920/udp ALLOW IN Anywhere # krynodes-network\n[ 3] 51931/udp ALLOW IN Anywhere # krynodes-network\n"
	n.run.calls = nil
	n.hint(t, relaysHint())
	current = n.record(t)
	view = n.m.view(current)
	if !slices.Contains(n.run.calls, "ufw --force delete 3") || len(current.Carries) != 0 || !slices.Equal(current.Relays, []int{51920}) || len(relayPairs(view, member1(t, view), current.Carries)) != 1 {
		t.Fatalf("an empty relays closes the carried ports: %v %v", n.run.calls, current)
	}
}

func TestAnAbsentRelaysFieldKeepsTheCarries(t *testing.T) {
	n := joinedNet(t)
	n.apply(t, asIs)
	n.hint(t, relaysHint(reporter.HintRelay{Port: 51930, A: behindNode, B: thirdNode}))
	n.run.calls = nil
	n.hint(t, pathsHint(reporter.HintPath{Node: thirdNode, Endpoint: "203.0.113.8:51830"}))
	n.hint(t, reporter.Hints{Type: "hints"})
	if current := n.record(t); len(current.Carries) != 1 || !slices.Equal(current.Relays, []int{51920, 51930}) || len(n.run.called("ufw")) != 0 {
		t.Fatalf("%v %+v", n.run.calls, current)
	}
}

func TestAHostileRelayIsIgnored(t *testing.T) {
	n := joinedNet(t)
	n.apply(t, cutThird)
	n.run.calls = nil
	n.hint(t, relaysHint(
		reporter.HintRelay{Port: 51919, A: behindNode, B: laptopNode},
		reporter.HintRelay{Port: 52176, A: behindNode, B: laptopNode},
		reporter.HintRelay{Port: 0, A: behindNode, B: laptopNode},
		reporter.HintRelay{Port: -51930, A: behindNode, B: laptopNode},
		reporter.HintRelay{Port: 51920, A: behindNode, B: peerNode},
		reporter.HintRelay{Port: 51930, A: behindNode, B: behindNode},
		reporter.HintRelay{Port: 51930, A: behindNode, B: selfNode},
		reporter.HintRelay{Port: 51930, A: behindNode, B: strangeNode},
		reporter.HintRelay{Port: 51930, A: behindNode, B: thirdNode},
	))
	if len(n.run.calls) != 0 || len(n.record(t).Carries) != 0 || len(n.record(t).Relays) != 1 {
		t.Fatalf("a hostile relay ran %v, record %+v", n.run.calls, n.record(t))
	}

	n.hint(t, relaysHint(
		reporter.HintRelay{Port: 51920, A: behindNode, B: peerNode},
		reporter.HintRelay{Port: 51932, A: behindNode, B: peerNode},
		reporter.HintRelay{Port: 51932, A: laptopNode, B: peerNode},
	))
	if current := n.record(t); len(current.Carries) != 1 || current.Carries[0] != (network.Carry{Port: 51932, A: behindNode, B: peerNode}) {
		t.Fatalf("a hostile entry spoilt a good one: %+v", current.Carries)
	}
}

func TestAMemberThatIsNoMeetingPointCarriesNothing(t *testing.T) {
	n := joinedNet(t)
	n.apply(t, behindNAT)
	n.run.calls = nil
	n.hint(t, relaysHint(reporter.HintRelay{Port: 51930, A: behindNode, B: thirdNode}))
	if current := n.record(t); len(n.run.called("ufw")) != 0 || len(current.Carries) != 0 || len(current.Relays) != 0 {
		t.Fatalf("a member behind NAT carried a relay: %v %+v", n.run.calls, current)
	}
}

func TestANewDocumentDropsCarriesAndPathsItNoLongerAllows(t *testing.T) {
	n := joinedNet(t)
	n.apply(t, asIs)
	n.hint(t, relaysHint(reporter.HintRelay{Port: 51930, A: behindNode, B: thirdNode}, reporter.HintRelay{Port: 51931, A: laptopNode, B: peerNode}))
	n.hint(t, pathsHint(reporter.HintPath{Node: thirdNode, Endpoint: "203.0.113.8:51830"}, reporter.HintPath{Node: laptopNode, Endpoint: "203.0.113.7:51820"}))

	n.apply(t, cutThird)
	current := n.record(t)
	if len(current.Carries) != 1 || current.Carries[0].Port != 51931 || len(current.Paths) != 1 || current.Paths[laptopNode] == "" {
		t.Fatalf("a cut member stays in a carry or a path: %+v %v", current.Carries, current.Paths)
	}
	if config := readRoot(t, n.m, network.ConfigPath); strings.Contains(config, "203.0.113.8") || !strings.Contains(config, "Endpoint = 203.0.113.7:51820\n") {
		t.Fatalf("kry0.conf after the document:\n%s", config)
	}
	if !slices.Equal(current.Relays, []int{51920, 51931}) {
		t.Fatalf("relays %v", current.Relays)
	}

	n.apply(t, cutThird, behindNAT)
	if current = n.record(t); len(current.Carries) != 0 || len(current.Relays) != 0 {
		t.Fatalf("a member that is no meeting point keeps carries: %+v", current)
	}
}

func TestAPathWinsOverTheSignedMeeting(t *testing.T) {
	n := joinedNet(t)
	n.apply(t, behindNAT)
	n.hint(t, pathsHint(reporter.HintPath{Node: laptopNode, Endpoint: "198.51.100.8:51820"}))
	sets := func(endpoint string) []string {
		t.Helper()
		n.run.respond["wg show kry0 dump"] = "cHJpdmF0ZQ==\tcHVibGlj\t51820\toff\n" + n.laptop.Public + "\t(none)\t" + endpoint + "\t10.88.0.9/32\t0\t0\t0\t25\n"
		n.run.calls = nil
		n.m.holdMeetings(t.Context())
		return n.run.called("wg set")
	}
	for _, endpoint := range []string{"198.51.100.8:51820", "203.0.113.21:51921", "(none)"} {
		if got := sets(endpoint); len(got) != 0 {
			t.Fatalf("the meeting point undid the path from %s: %q", endpoint, got)
		}
	}
	if wanted := n.m.meetingEndpoints(n.record(t)); len(wanted) != 0 {
		t.Fatalf("meeting endpoints %v", wanted)
	}

	n.run.calls = nil
	n.hint(t, meetings(reporter.HintMeeting{Laptop: laptopNode, Via: thirdNode}))
	if len(n.run.called("wg set")) != 0 || n.record(t).Meetings[laptopNode] != thirdNode {
		t.Fatalf("a meeting hint moved a laptop that has a path, or was not kept for later: %v %v", n.run.calls, n.record(t).Meetings)
	}
	if peer := peerLines(t, n, n.laptop.Public); !strings.Contains(peer, "Endpoint = 198.51.100.8:51820\n") {
		t.Fatalf("kry0.conf:\n%s", peer)
	}

	n.run.calls = nil
	n.hint(t, pathsHint())
	if want := []string{"wg set kry0 peer " + n.laptop.Public + " endpoint 203.0.113.23:51921"}; !slices.Equal(n.run.called("wg set"), want) {
		t.Fatalf("want %q, got %q", want, n.run.calls)
	}
	if got, want := sets("198.51.100.8:51820"), []string{"wg set kry0 peer " + n.laptop.Public + " endpoint 203.0.113.23:51921"}; !slices.Equal(got, want) {
		t.Fatalf("without a path the meeting point holds again: want %q, got %q", want, got)
	}
}

func TestRenderAfterRestartKeepsPaths(t *testing.T) {
	n := joinedNet(t)
	n.apply(t, asIs)
	n.hint(t, pathsHint(reporter.HintPath{Node: laptopNode, Endpoint: "203.0.113.7:51820"}, reporter.HintPath{Node: thirdNode, Endpoint: "203.0.113.8:51830"}))
	want := func(when string) {
		t.Helper()
		if peer := peerLines(t, n, n.laptop.Public); !strings.Contains(peer, "Endpoint = 203.0.113.7:51820\n") {
			t.Fatalf("%s: the laptop's override is gone:\n%s", when, peer)
		}
		if peer := peerLines(t, n, n.third.Public); !strings.Contains(peer, "Endpoint = 203.0.113.8:51830\n") || strings.Contains(peer, "203.0.113.23") {
			t.Fatalf("%s: the override does not win over the signed endpoint:\n%s", when, peer)
		}
		if peer := peerLines(t, n, n.peer.Public); !strings.Contains(peer, "Endpoint = "+peerEndpoint+"\n") {
			t.Fatalf("%s: another peer lost its endpoint:\n%s", when, peer)
		}
	}
	want("after the hint")
	if err := os.Remove(n.m.path(network.ConfigPath)); err != nil {
		t.Fatal(err)
	}
	if err := n.m.reconfigure(t.Context(), n.record(t), false); err != nil {
		t.Fatal(err)
	}
	want("after a restart renders the record")
	n.apply(t, asIs)
	want("after a newer document")
	n.hint(t, pathsHint(reporter.HintPath{Node: laptopNode, Endpoint: "203.0.113.7:51820"}))
	if peer := peerLines(t, n, n.third.Public); strings.Contains(peer, "203.0.113.8") || !strings.Contains(peer, "Endpoint = 203.0.113.23:51820\n") {
		t.Fatalf("a full hint did not replace the set:\n%s", peer)
	}
}

func TestPathsAndCarriesSurviveTheRecord(t *testing.T) {
	n := joinedNet(t)
	n.apply(t, asIs)
	n.hint(t, pathsHint(reporter.HintPath{Node: laptopNode, Endpoint: "203.0.113.7:51820"}))
	n.hint(t, relaysHint(reporter.HintRelay{Port: 51930, A: behindNode, B: thirdNode}))
	raw, err := os.ReadFile(n.m.statePath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"paths":{"`+laptopNode+`":"203.0.113.7:51820"}`) || !strings.Contains(string(raw), `"carries":[{"port":51930,"a":"`+behindNode+`","b":"`+thirdNode+`"}]`) {
		t.Fatalf("record %s", raw)
	}
	n.hint(t, pathsHint())
	n.hint(t, relaysHint())
	raw, _ = os.ReadFile(n.m.statePath())
	if strings.Contains(string(raw), `"paths"`) || strings.Contains(string(raw), `"carries"`) {
		t.Fatalf("an empty set stays in the record: %s", raw)
	}
}

func TestLinksAreSentWhenAnEndpointMoves(t *testing.T) {
	n := joinedNet(t)
	n.sent = nil
	dump := func(endpoint string, handshake int64) {
		n.run.respond["wg show kry0 dump"] = "cHJpdmF0ZQ==\tcHVibGlj\t51821\toff\n" + n.peer.Public + "\t(none)\t" + endpoint + "\t10.88.0.1/32\t" + strconv.FormatInt(handshake, 10) + "\t100\t200\t25\n"
	}
	dump("203.0.113.21:51820", testNow.Unix()-10)
	last := n.m.flip(t.Context(), nil)
	if len(n.messages()) != 1 {
		t.Fatalf("the first look sends the links: %d", len(n.messages()))
	}
	if last = n.m.flip(t.Context(), last); len(n.messages()) != 1 {
		t.Fatal("links were sent while nothing moved")
	}
	dump("203.0.113.99:40000", testNow.Unix()-10)
	if last = n.m.flip(t.Context(), last); len(n.messages()) != 2 {
		t.Fatalf("a peer that still answers from another endpoint was not sent: %d", len(n.messages()))
	}
	if sent := n.messages()[1].(reporter.Links); len(sent.Links) != 1 || sent.Links[0].Endpoint == nil || *sent.Links[0].Endpoint != "203.0.113.99:40000" {
		t.Fatalf("sent %+v", sent)
	}
	if last = n.m.flip(t.Context(), last); len(n.messages()) != 2 {
		t.Fatal("the same endpoint was sent twice")
	}
	dump("203.0.113.99:40000", testNow.Unix()-600)
	if last = n.m.flip(t.Context(), last); len(n.messages()) != 3 {
		t.Fatal("a peer that stopped answering was not sent")
	}
	dump("203.0.113.55:40001", testNow.Unix()-600)
	if n.m.flip(t.Context(), last); len(n.messages()) != 3 {
		t.Fatal("a silent peer's endpoint sent links")
	}
}

func seenAt(key, endpoint string) []reporter.HintEndpoint {
	return []reporter.HintEndpoint{{Key: key, Endpoint: endpoint}}
}

func TestASeenEndpointNeverOverridesAPathInForce(t *testing.T) {
	n := joinedNet(t)
	n.apply(t, asIs)
	n.hint(t, pathsHint(reporter.HintPath{Node: thirdNode, Endpoint: "203.0.113.8:51830"}))
	n.run.calls = nil
	n.hint(t, reporter.Hints{Type: "hints", Endpoints: append(seenAt(n.third.Public, "203.0.113.77:51830"), seenAt(n.peer.Public, "203.0.113.78:51831")...)})
	if want := []string{"wg set kry0 peer " + n.peer.Public + " endpoint 203.0.113.78:51831"}; !slices.Equal(n.run.called("wg set"), want) {
		t.Fatalf("a seen endpoint moved a peer that has a path, or a peer without one was not moved: want %q, got %q", want, n.run.calls)
	}
	if got := n.record(t).Paths[thirdNode]; got != "203.0.113.8:51830" {
		t.Fatalf("record %v", got)
	}
	if peer := peerLines(t, n, n.third.Public); !strings.Contains(peer, "Endpoint = 203.0.113.8:51830\n") {
		t.Fatalf("kry0.conf:\n%s", peer)
	}
}

func TestAPathAndASeenEndpointInOneHintLeaveThePathInForce(t *testing.T) {
	n := joinedNet(t)
	n.apply(t, asIs)
	n.run.calls = nil
	paths := []reporter.HintPath{{Node: thirdNode, Endpoint: "203.0.113.8:51830"}}
	n.hint(t, reporter.Hints{Type: "hints", Paths: &paths, Endpoints: seenAt(n.third.Public, "203.0.113.77:51830")})
	if want := []string{"wg set kry0 peer " + n.third.Public + " endpoint 203.0.113.8:51830"}; !slices.Equal(n.run.called("wg set"), want) {
		t.Fatalf("the seen endpoint came after the path: want %q, got %q", want, n.run.calls)
	}

	n.run.calls = nil
	none := []reporter.HintPath{}
	n.hint(t, reporter.Hints{Type: "hints", Paths: &none, Endpoints: seenAt(n.third.Public, "203.0.113.77:51830")})
	if want := []string{"wg set kry0 peer " + n.third.Public + " endpoint 203.0.113.23:51820", "wg set kry0 peer " + n.third.Public + " endpoint 203.0.113.77:51830"}; !slices.Equal(n.run.called("wg set"), want) {
		t.Fatalf("a path dropped in the same hint leaves the seen endpoint last: want %q, got %q", want, n.run.calls)
	}
}
