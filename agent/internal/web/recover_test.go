package web

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Kleavox/krynodes/agent/internal/trust"
)

func copyDir(t *testing.T, from, to string) {
	t.Helper()
	if err := os.MkdirAll(to, 0o700); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(from)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if err := os.WriteFile(filepath.Join(to, entry.Name()), []byte(readFile(t, filepath.Join(from, entry.Name()))), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func rewrite(t *testing.T, path, text string) {
	t.Helper()
	os.Chmod(filepath.Dir(path), 0o700)
	os.Chmod(path, 0o600)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

type crash struct {
	e                 Env
	f                 *fake
	first, both       string
	firstSet, bothSet string
	keptFirst         string
}

func crashed(t *testing.T) crash {
	t.Helper()
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	c := crash{e: e, f: f, keptFirst: filepath.Join(t.TempDir(), "first")}
	copyDir(t, e.live(), c.keptFirst)
	c.first = readFile(t, filepath.Join(e.live(), "config.yml"))
	c.firstSet = readFile(t, filepath.Join(e.State, "web", stateFile))
	e.opened(t, shopHost, openArgs("shop", "app", "everyone"))
	c.both = readFile(t, filepath.Join(e.live(), "config.yml"))
	c.bothSet = readFile(t, filepath.Join(e.State, "web", stateFile))
	f.reset()
	return c
}

func TestACancelledChangeStillPutsTheOldOneBack(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	before := readFile(t, filepath.Join(e.live(), "config.yml"))
	f.reset()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f.when("logs --since "+since+" "+tunnelName, func() (string, error) {
		cancel()
		return "", nil
	})
	_, err := Handlers(e)["web/open"](ctx, trust.Command{V: 1, ID: "c-2", Kind: "web", Name: shopHost, Action: "open", Args: openArgs("shop", "app", "everyone")}, func(string) {})
	if err == nil {
		t.Fatal("a cancelled change reports success")
	}
	if readFile(t, filepath.Join(e.live(), "config.yml")) != before {
		t.Fatal("the old settings are not back")
	}
	calls := f.all()
	cut := slices.Index(calls, "docker logs --since "+since+" krynodes-tunnel")
	after := calls[cut+1:]
	for _, want := range []string{"docker rm -f krynodes-gate", "docker rm -f krynodes-tunnel", tunnelRun(t, e), gateRun(t, e)} {
		if !slices.Contains(after, want) {
			t.Fatalf("the put-back did not run %s:\n%s", want, strings.Join(after, "\n"))
		}
	}
}

func TestKeepStartsAgainWhatDoesNotRunTheLiveSettings(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	tunnel, gate := e.settled(t)
	f.on("--format "+inspectFormat+" "+tunnelName, strings.Replace(tunnel, sum(t, filepath.Join(e.live(), "config.yml")), "stale", 1))
	f.on("--format "+inspectFormat+" "+gateName, gate)
	f.reset()
	e.keep(context.Background())
	calls := f.all()
	order := []string{"docker rm -f krynodes-gate", "docker rm -f krynodes-tunnel", tunnelRun(t, e), gateRun(t, e)}
	at := -1
	for _, want := range order {
		next := slices.Index(calls, want)
		if next <= at {
			t.Fatalf("a tunnel on other settings is not started again:\n%s", strings.Join(calls, "\n"))
		}
		at = next
	}
	f.on("--format "+inspectFormat+" "+tunnelName, tunnel)
	f.on("--format "+inspectFormat+" "+gateName, strings.Replace(gate, sum(t, filepath.Join(e.live(), "gate.json")), "stale", 1))
	f.reset()
	e.keep(context.Background())
	if f.called("docker rm -f krynodes-gate") != 1 || f.called(gateRun(t, e)) != 1 || f.called("krynodes-tunnel --restart") != 0 || f.called("rm -f krynodes-tunnel") != 0 {
		t.Fatalf("a gate on other settings is not made again:\n%s", strings.Join(f.all(), "\n"))
	}
}

func TestSettleKeepsTheDirectoryThatMatchesTheAddresses(t *testing.T) {
	c := crashed(t)
	rewrite(t, filepath.Join(c.e.State, "web", stateFile), c.firstSet)
	copyDir(t, c.keptFirst, c.e.web(oldDir))
	c.e.keep(context.Background())
	if readFile(t, filepath.Join(c.e.live(), "config.yml")) != c.first || exists(c.e.web(oldDir)) {
		t.Fatal("the kept directory that matches the addresses is not the live one")
	}
	if c.f.called(tunnelRun(t, c.e)) != 1 {
		t.Fatalf("calls:\n%s", strings.Join(c.f.all(), "\n"))
	}

	c = crashed(t)
	copyDir(t, c.keptFirst, c.e.web(oldDir))
	c.e.keep(context.Background())
	if readFile(t, filepath.Join(c.e.live(), "config.yml")) != c.both || exists(c.e.web(oldDir)) {
		t.Fatal("the live directory that matches the addresses was replaced")
	}
}

func TestSettleWritesAgainFromTheAddressesOrStops(t *testing.T) {
	c := crashed(t)
	rewrite(t, filepath.Join(c.e.State, "web", stateFile), c.firstSet)
	c.e.keep(context.Background())
	if readFile(t, filepath.Join(c.e.live(), "config.yml")) != c.first || readFile(t, filepath.Join(c.e.live(), "credentials.json")) != credentials(testTunnel, testSecret) {
		t.Fatal("the settings are not written again from the addresses")
	}
	if c.f.called(tunnelRun(t, c.e)) != 1 {
		t.Fatalf("calls:\n%s", strings.Join(c.f.all(), "\n"))
	}

	c = crashed(t)
	rewrite(t, filepath.Join(c.e.State, "web", stateFile), c.firstSet)
	rewrite(t, filepath.Join(c.e.live(), "credentials.json"), credentials("00000000-0000-4000-8000-000000000000", testSecret))
	c.e.keep(context.Background())
	if exists(c.e.live()) || c.f.called("docker run") != 0 || c.f.first("docker rm -f krynodes-gate") < 0 || c.f.first("docker rm -f krynodes-tunnel") < c.f.first("docker rm -f krynodes-gate") {
		t.Fatalf("settings that match nothing still run:\n%s", strings.Join(c.f.all(), "\n"))
	}
	c.f.reset()
	c.e.keep(context.Background())
	if c.f.called("docker run") != 0 {
		t.Fatal("Keep starts settings that are not there")
	}
}

func TestRemoveTakesTheGateBeforeTheTunnelAndTheSecret(t *testing.T) {
	f := newFake()
	state := t.TempDir()
	writable(t, state)
	live := filepath.Join(state, "web", liveDir)
	if err := os.MkdirAll(live, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(live, "credentials.json"), []byte("secret"), 0o400); err != nil {
		t.Fatal(err)
	}
	os.Chmod(live, 0o500)
	problems := Remove(context.Background(), f.run, state)
	if calls := f.all(); len(calls) < 3 || calls[0] != "docker rm -f krynodes-gate" || calls[1] != "docker rm -f krynodes-tunnel" || calls[2] != "docker network rm krynodes-edge" || len(problems) != 0 {
		t.Fatalf("calls: %v problems: %v", calls, problems)
	}
	if exists(filepath.Join(state, "web")) {
		t.Fatal("the tunnel secret is left")
	}
	f.on("ps -a --filter name=krynodes-", "krynodes-tunnel\n")
	if problems := Remove(context.Background(), f.run, state); len(problems) != 1 || !strings.HasPrefix(problems[0], "krynodes-tunnel still runs") {
		t.Fatalf("problems: %v", problems)
	}
	f.fail("ps -a --filter name=krynodes-", "Cannot connect to the Docker daemon")
	if problems := Remove(context.Background(), f.run, state); len(problems) != 1 || !strings.HasPrefix(problems[0], "Docker did not answer") {
		t.Fatalf("problems: %v", problems)
	}
	f.when("docker", func() (string, error) { return "", exec.ErrNotFound })
	if problems := Remove(context.Background(), f.run, state); len(problems) != 0 {
		t.Fatalf("no Docker is nothing to remove: %v", problems)
	}
}

func gateOnly(t *testing.T, change func(map[string]string)) crash {
	t.Helper()
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	c := crash{e: e, f: f, keptFirst: filepath.Join(t.TempDir(), "first")}
	copyDir(t, e.live(), c.keptFirst)
	c.first = readFile(t, filepath.Join(e.live(), "gate.json"))
	c.firstSet = readFile(t, filepath.Join(e.State, "web", stateFile))
	config := readFile(t, filepath.Join(e.live(), "config.yml"))
	args := openArgs("blog", "web", "allow")
	change(args)
	e.opened(t, blogHost, args)
	c.both = readFile(t, filepath.Join(e.live(), "gate.json"))
	if readFile(t, filepath.Join(e.live(), "config.yml")) != config || c.both == c.first {
		t.Fatal("the change is not in gate.json alone")
	}
	tunnel, gate := e.settled(t)
	f.on("--format "+inspectFormat+" "+tunnelName, tunnel)
	f.on("--format "+inspectFormat+" "+gateName, gate)
	rewrite(t, filepath.Join(e.State, "web", stateFile), c.firstSet)
	f.reset()
	return c
}

func TestSettleComparesTheGateSettingsToo(t *testing.T) {
	cases := map[string]func(map[string]string){
		"emails": func(args map[string]string) { args["emails"] = "owner@example.test,second@example.test" },
		"target": func(args map[string]string) { args["port"] = "9090" },
	}
	for name, change := range cases {
		for _, kept := range []bool{true, false} {
			c := gateOnly(t, change)
			if kept {
				copyDir(t, c.keptFirst, c.e.web(oldDir))
			}
			c.e.keep(context.Background())
			if readFile(t, filepath.Join(c.e.live(), "gate.json")) != c.first || exists(c.e.web(oldDir)) {
				t.Fatalf("%s, .old kept %v: the gate settings that do not match the addresses stay live", name, kept)
			}
			if rm := c.f.first("docker rm -f krynodes-gate"); rm < 0 || c.f.first(gateRun(t, c.e)) < rm || c.f.called("--name krynodes-tunnel") != 0 {
				t.Fatalf("%s, .old kept %v: the gate is not made again alone:\n%s", name, kept, strings.Join(c.f.all(), "\n"))
			}
		}
	}
}

func TestAPutBackThatDoesNotStartSaysTheAddressesAreDown(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	f.reset()
	f.on("logs --since "+since+" "+tunnelName, "INF Starting tunnel\n")
	runs := 0
	f.when("run -d --name krynodes-tunnel", func() (string, error) {
		if runs++; runs == 2 {
			return "Error response from daemon: Conflict", errors.New("exit status 125")
		}
		return "", nil
	})
	_, err := e.do(t, "open", shopHost, openArgs("shop", "app", "everyone"))
	if err == nil || err.Error() != "cloudflared did not reach Cloudflare within 1 seconds; the web addresses are down for now, and Krynodes keeps trying to start them again." {
		t.Fatalf("a put-back that did not start: %v", err)
	}
	f.reset()
	e.keep(context.Background())
	if f.called(tunnelRun(t, e)) != 1 || f.called(gateRun(t, e)) != 1 {
		t.Fatalf("Keep does not start the old settings:\n%s", strings.Join(f.all(), "\n"))
	}
}
