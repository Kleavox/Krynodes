package web

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Kleavox/krynodes/agent/internal/stacks"
)

const edgeInspect = "docker network inspect --format " + edgeFormat + " krynodes-edge"

func TestTheEdgeNetworkIsMadeWithItsBridgeNameWhenMissing(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	made := false
	f.when(edgeInspect, func() (string, error) {
		if !made {
			return "Error response from daemon: network krynodes-edge not found", errors.New("exit status 1")
		}
		return "bridge\tkrc-edge\t" + testEdge + " \n", nil
	})
	f.when("network create", func() (string, error) {
		made = true
		return "", nil
	})
	e.opened(t, blogHost, openArgs("blog", "web", "everyone"))
	calls := f.all()
	guard, create, run := slices.Index(calls, "guard"), slices.Index(calls, "docker network create --driver bridge -o com.docker.network.bridge.name=krc-edge krynodes-edge"), slices.Index(calls, tunnelRun(t, e))
	if guard < 0 || create < guard || run < create {
		t.Fatalf("calls:\n%s", strings.Join(calls, "\n"))
	}
}

func TestAnEdgeNetworkKrynodesDidNotMakeIsRefused(t *testing.T) {
	cases := map[string]string{
		"another bridge name": "bridge\tbr-other\t" + testEdge + " \n",
		"no bridge name":      "bridge\t<no value>\t" + testEdge + " \n",
		"another driver":      "macvlan\tkrc-edge\t" + testEdge + " \n",
	}
	for name, answer := range cases {
		f := newFake()
		e := testEnv(t, f)
		f.on(edgeInspect, answer)
		_, err := e.do(t, "open", blogHost, openArgs("blog", "web", "allow"))
		if err == nil || err.Error() != "a network named krynodes-edge is on this server but Krynodes did not make it; remove it with: sudo docker network rm krynodes-edge; the web addresses are as they were." {
			t.Errorf("%s: %v", name, err)
		}
		if f.called("docker run") != 0 || f.called("network create") != 0 || f.called("network rm") != 0 {
			t.Errorf("%s: Docker ran something: %v", name, f.all())
		}
	}
}

func TestNoGuardNoAddress(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	f.refuse = errors.New("iptables: not found")
	_, err := e.do(t, "open", blogHost, openArgs("blog", "web", "everyone"))
	if err == nil || err.Error() != "the firewall guard for Krynodes' own network could not be put in place; the web addresses are as they were." {
		t.Fatalf("open without the guard: %v", err)
	}
	if f.called("docker run") != 0 || f.called("network") != 0 {
		t.Fatalf("Docker ran without the guard: %v", f.all())
	}
	e.Guard = nil
	f.refuse = nil
	if _, err := e.do(t, "open", blogHost, openArgs("blog", "web", "everyone")); err == nil || f.called("docker run") != 0 {
		t.Fatalf("open with no guard at all: %v", err)
	}
}

func TestAGuardFailureDoesNotHoldACloseBack(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	e.opened(t, shopHost, openArgs("shop", "app", "everyone"))
	f.refuse = errors.New("iptables: not found")
	f.reset()
	message, err := e.do(t, "close", blogHost, nil)
	if err != nil || message != blogHost+" is closed." {
		t.Fatalf("close without the guard: %q %v", message, err)
	}
	if config := readFile(t, filepath.Join(e.live(), "config.yml")); strings.Contains(config, blogHost) || !strings.Contains(config, shopHost) {
		t.Fatalf("config.yml: %s", config)
	}
	if f.called("guard") != 1 || f.called(tunnelRun(t, e)) != 1 || f.called(gateRun(t, e)) != 1 {
		t.Fatalf("calls:\n%s", strings.Join(f.all(), "\n"))
	}
	f.reset()
	if _, err := e.do(t, "open", blogHost, openArgs("blog", "web", "allow")); err == nil || f.called("docker run") != 0 {
		t.Fatalf("an open still needs the guard: %v", err)
	}
}

func TestKeepGuardsAndTakesTheTunnelOffAnyOtherNetwork(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	tunnel, gate := e.settled(t)
	f.on("--format "+inspectFormat+" "+gateName, gate)
	f.on("--format "+inspectFormat+" "+tunnelName, strings.Replace(tunnel, `{"krynodes-edge":`, `{"blog_default":{"NetworkID":"n-blog"},"krynodes-edge":`, 1))
	f.reset()
	e.keep(context.Background())
	calls := f.all()
	order := []string{"guard", "docker rm -f krynodes-gate", "docker rm -f krynodes-tunnel", tunnelRun(t, e), gateRun(t, e), "docker network connect n-blog krynodes-gate"}
	at := -1
	for _, want := range order {
		next := slices.Index(calls, want)
		if next <= at {
			t.Fatalf("a tunnel on a stack network is not made again:\n%s", strings.Join(calls, "\n"))
		}
		at = next
	}
	f.on("--format "+inspectFormat+" "+tunnelName, tunnel)
	f.refuse = errors.New("iptables: not found")
	f.reset()
	e.keep(context.Background())
	if f.called("guard") != 1 || f.called("docker") != 0 {
		t.Fatalf("Keep without the guard: %v", f.all())
	}
}

func TestKeepFollowsAnEdgeNetworkMadeAgain(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	f.on(edgeInspect, "bridge\tkrc-edge\t172.31.0.0/16 \n")
	f.reset()
	e.keep(context.Background())
	if gate := readFile(t, filepath.Join(e.live(), "gate.json")); !strings.HasPrefix(gate, `{"edge":"172.31.0.0/16",`) {
		t.Fatalf("gate.json: %s", gate)
	}
	if saved, err := load(e.web(stateFile)); err != nil || saved.Edge != "172.31.0.0/16" || len(saved.Addresses) != 1 {
		t.Fatalf("addresses.json: %+v %v", saved, err)
	}
	if f.called(tunnelRun(t, e)) != 1 || f.called(gateRun(t, e)) != 1 {
		t.Fatalf("calls:\n%s", strings.Join(f.all(), "\n"))
	}
}

func TestOpenOnANewTunnelForgetsTheOldTunnelsAddresses(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "everyone"))
	other := "00000000-0000-4000-8000-000000000000"
	e.Unseal = func(string) ([]byte, error) { return []byte(credentials(other, testSecret)), nil }
	args := openArgs("shop", "app", "everyone")
	args["tunnel"] = other
	e.opened(t, shopHost, args)
	saved, err := load(e.web(stateFile))
	if err != nil || saved.Tunnel != other || len(saved.Addresses) != 1 || saved.Addresses[shopHost].Container != "shop-app-1" {
		t.Fatalf("addresses.json: %+v %v", saved, err)
	}
	if config := readFile(t, filepath.Join(e.live(), "config.yml")); strings.Contains(config, blogHost) {
		t.Fatalf("config.yml: %s", config)
	}
	e.opened(t, blogHost, args)
	if saved, _ := load(e.web(stateFile)); len(saved.Addresses) != 2 {
		t.Fatalf("the same tunnel keeps its addresses: %+v", saved)
	}
	if _, err := os.Stat(e.web(oldDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the old directory is left")
	}
}

func TestKeepRemakesTheGateWhenTheAppsAddressChanges(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	tunnel, gate := e.settled(t)
	f.on("--format "+inspectFormat+" "+tunnelName, tunnel)
	f.on("--format "+inspectFormat+" "+gateName, gate)
	f.on("--format "+inspectFormat+" blog-web-1", strings.Replace(running("blog_default", map[string]string{"blog_default": "n-blog"}), "172.18.0.2", "172.18.0.7", 1))
	f.reset()
	e.keep(context.Background())
	if text := readFile(t, filepath.Join(e.live(), "gate.json")); !strings.Contains(text, `"target":"http://172.18.0.7:8080"`) || strings.Contains(text, "blog-web-1") {
		t.Fatalf("gate.json: %s", text)
	}
	if saved, _ := load(e.web(stateFile)); saved.Addresses[blogHost].IP != "172.18.0.7" || saved.Addresses[blogHost].Network != "blog_default" {
		t.Fatalf("addresses.json: %+v", saved)
	}
	if f.called(gateRun(t, e)) != 1 || f.called("docker network connect n-blog krynodes-gate") != 1 {
		t.Fatalf("calls:\n%s", strings.Join(f.all(), "\n"))
	}
	tunnel, gate = e.settled(t)
	f.on("--format "+inspectFormat+" "+tunnelName, tunnel)
	f.on("--format "+inspectFormat+" "+gateName, gate)
	f.reset()
	e.keep(context.Background())
	if f.called("docker run") != 0 || f.called("rm -f") != 0 {
		t.Fatalf("a settled address is left alone: %v", f.all())
	}
}

func TestAGoneAppGetsNoTargetUntilItIsBack(t *testing.T) {
	gone := map[string]func(*fake){
		"removed": func(f *fake) { f.fail("--format "+inspectFormat+" blog-web-1", "Error: No such object: blog-web-1") },
		"off its network": func(f *fake) {
			f.on("--format "+inspectFormat+" blog-web-1", running("other_net", map[string]string{"other_net": "n-other"}))
		},
	}
	for name, leave := range gone {
		f := newFake()
		e := testEnv(t, f)
		e.opened(t, blogHost, openArgs("blog", "web", "everyone"))
		leave(f)
		f.reset()
		e.keep(context.Background())
		text := readFile(t, filepath.Join(e.live(), "gate.json"))
		if !strings.Contains(text, `"target":"","mode":"everyone"`) || strings.Contains(text, "blog-web-1") {
			t.Fatalf("%s: gate.json: %s", name, text)
		}
		if f.called(gateRun(t, e)) != 1 || f.called("network connect") != 0 {
			t.Fatalf("%s: calls:\n%s", name, strings.Join(f.all(), "\n"))
		}
		f.on("--format "+inspectFormat+" blog-web-1", running("blog_default", map[string]string{"blog_default": "n-blog"}))
		e.keep(context.Background())
		if text := readFile(t, filepath.Join(e.live(), "gate.json")); !strings.Contains(text, `"target":"http://172.18.0.2:8080"`) {
			t.Fatalf("%s: back: %s", name, text)
		}
	}
}

func TestDockersNftablesBackendRefusesAnOpen(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.Guard = stacks.Env{Run: f.run}.Contain
	f.on("docker info --format {{json .FirewallBackend}}", `{"Driver":"nftables"}`+"\n")
	_, err := e.do(t, "open", blogHost, openArgs("blog", "web", "everyone"))
	if err == nil || err.Error() != `Docker on this server uses its nftables firewall backend, which Krynodes' firewall guard cannot work with; set "firewall-backend": "iptables" in /etc/docker/daemon.json and restart Docker.` {
		t.Fatalf("open on the nftables backend: %v", err)
	}
	if f.called("docker run") != 0 || f.called("network") != 0 || f.called("tables") != 0 {
		t.Fatalf("calls:\n%s", strings.Join(f.all(), "\n"))
	}
}

func TestACloseWithoutTheGuardNeverMakesTheEdgeNetwork(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	e.opened(t, shopHost, openArgs("shop", "app", "everyone"))
	f.refuse = errors.New("iptables: not found")
	f.fail(edgeInspect, "Error response from daemon: network krynodes-edge not found")
	f.reset()
	_, err := e.do(t, "close", blogHost, nil)
	if err == nil || err.Error() != "the firewall guard for Krynodes' own network could not be put in place; the web addresses are as they were." {
		t.Fatalf("close without the guard or the network: %v", err)
	}
	if f.called("network create") != 0 || f.called("docker run") != 0 {
		t.Fatalf("calls:\n%s", strings.Join(f.all(), "\n"))
	}
	if saved, _ := load(e.web(stateFile)); len(saved.Addresses) != 2 {
		t.Fatalf("addresses.json: %+v", saved)
	}
}

func TestAnIPChangeRestartsOnlyTheGate(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	tunnel, gate := e.settled(t)
	f.on("--format "+inspectFormat+" "+tunnelName, tunnel)
	f.on("--format "+inspectFormat+" "+gateName, gate)
	f.on("logs --since "+since+" "+tunnelName, "")
	f.on("--format "+inspectFormat+" blog-web-1", strings.Replace(running("blog_default", map[string]string{"blog_default": "n-blog"}), "172.18.0.2", "172.18.0.7", 1))
	f.reset()
	e.keep(context.Background())
	if text := readFile(t, filepath.Join(e.live(), "gate.json")); !strings.Contains(text, `"target":"http://172.18.0.7:8080"`) {
		t.Fatalf("gate.json: %s", text)
	}
	if f.called("docker run -d") != 1 || f.called(gateRun(t, e)) != 1 || f.called("rm -f krynodes-tunnel") != 0 || f.called("--name krynodes-tunnel") != 0 {
		t.Fatalf("calls:\n%s", strings.Join(f.all(), "\n"))
	}
	if saved, _ := load(e.web(stateFile)); saved.Addresses[blogHost].IP != "172.18.0.7" {
		t.Fatalf("addresses.json: %+v", saved)
	}
}

func TestAnIngressChangeRestartsTheTunnelAndTheGate(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	tunnel, gate := e.settled(t)
	f.on("--format "+inspectFormat+" "+tunnelName, tunnel)
	f.on("--format "+inspectFormat+" "+gateName, gate)
	f.reset()
	e.opened(t, shopHost, openArgs("shop", "app", "everyone"))
	if f.called("docker run -d") != 2 || f.called("rm -f krynodes-tunnel") != 1 || f.called(tunnelRun(t, e)) != 1 || f.called(gateRun(t, e)) != 1 {
		t.Fatalf("calls:\n%s", strings.Join(f.all(), "\n"))
	}
}
