package web

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kleavox/krynodes/agent/internal/daemon"
	"github.com/Kleavox/krynodes/agent/internal/trust"
)

const (
	testTunnel  = "3f1c9a52-6e0b-4d7a-8c21-5b9d0e7a4f13"
	testAccount = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
	testAud     = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	blogHost    = "blog-server-1.example.test"
	shopHost    = "shop-server-1.example.test"
	started     = "2026-11-28T09:00:00Z"
	testEdge    = "172.30.0.0/16"
	limited     = " --log-driver local --log-opt max-size=1m --log-opt max-file=3 --memory 256m --pids-limit 256"
)

var (
	testSecret = base64.StdEncoding.EncodeToString([]byte("tunnel-secret-for-tests-32-bytes"))
	testNow    = time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	since      = strconv.FormatInt(testNow.Unix(), 10)
)

type reply struct {
	has    string
	answer func() (string, error)
}

type fake struct {
	mu      sync.Mutex
	calls   []string
	replies []reply
	refuse  error
}

func (f *fake) guarded() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "guard")
	return f.refuse
}

func newFake() *fake {
	f := &fake{}
	f.on("network inspect --format "+edgeFormat+" krynodes-edge", "bridge\tkrc-edge\t"+testEdge+" fd00:30::/64 \n")
	f.on("ingress validate", "Validating rules from /etc/cloudflared/config.yml\nOK\n")
	f.on("logs --since", "")
	f.on("logs --since "+since+" "+tunnelName, "INF Registered tunnel connection connIndex=0 location=sin01\n")
	f.on("logs --since "+since+" "+gateName, "gate ready\n")
	f.fail("--format "+inspectFormat+" "+tunnelName, "Error: No such object: krynodes-tunnel")
	f.fail("--format "+inspectFormat+" "+gateName, "Error: No such object: krynodes-gate")
	f.on("--format "+inspectFormat+" blog-web-1", running("blog_default", map[string]string{"blog_default": "n-blog"}, ""))
	f.on("--format "+inspectFormat+" shop-app-1", running("shop_default", map[string]string{"shop_default": "n-shop"}, ""))
	f.on("--format "+inspectFormat+" blog-hostnet-1", running("host", map[string]string{"host": "n-host"}, ""))
	f.on("--format "+inspectFormat+" blog-sidecar-1", running("container:blog-web-1", map[string]string{}, ""))
	f.on("--format "+inspectFormat+" blog-fresh-1", running("blog_fresh", map[string]string{"blog_fresh": "n-fresh"}, ""))
	f.on("--format "+inspectFormat+" blog-bare-1", running("bridge", map[string]string{"bridge": "n-default"}, ""))
	return f
}

func running(mode string, networks map[string]string, labels ...string) string {
	nets := map[string]map[string]string{}
	ips := map[string]string{"blog_default": "172.18.0.2", "shop_default": "172.19.0.3", "krynodes-edge": "172.30.0.2"}
	for name, id := range networks {
		nets[name] = map[string]string{"NetworkID": id, "IPAddress": ips[name]}
	}
	raw, _ := json.Marshal(nets)
	labels = append(labels, "", "")[:2]
	for index, label := range labels {
		if label == "" {
			labels[index] = "<no value>"
		}
	}
	return "true\t" + started + "\t" + labels[0] + "\t" + labels[1] + "\t" + mode + "\t" + string(raw) + "\n"
}

func (f *fake) when(has string, answer func() (string, error)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.replies = append(f.replies, reply{has, answer})
}

func (f *fake) on(has, output string) {
	f.when(has, func() (string, error) { return output, nil })
}

func (f *fake) fail(has, output string) {
	f.when(has, func() (string, error) { return output, errors.New("exit status 1") })
}

func (f *fake) run(ctx context.Context, name string, args ...string) ([]byte, int, error) {
	call := strings.Join(append([]string{name}, args...), " ")
	if ctx.Err() != nil {
		call = "cancelled " + call
	}
	f.mu.Lock()
	f.calls = append(f.calls, call)
	replies := slices.Clone(f.replies)
	f.mu.Unlock()
	if ctx.Err() != nil {
		return nil, -1, ctx.Err()
	}
	for index := len(replies) - 1; index >= 0; index-- {
		if strings.Contains(call, replies[index].has) {
			output, err := replies[index].answer()
			if err != nil {
				return []byte(output), 1, err
			}
			return []byte(output), 0, nil
		}
	}
	return nil, 0, nil
}

func (f *fake) all() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *fake) called(has string) int {
	count := 0
	for _, call := range f.all() {
		if strings.Contains(call, has) {
			count++
		}
	}
	return count
}

func (f *fake) first(has string) int {
	return slices.IndexFunc(f.all(), func(call string) bool { return strings.Contains(call, has) })
}

func (f *fake) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

func credentials(tunnel, secret string) string {
	raw, _ := json.Marshal(map[string]string{"AccountTag": testAccount, "TunnelID": tunnel, "TunnelSecret": secret})
	return string(raw)
}

func useChown(t *testing.T) *[]string {
	t.Helper()
	previous := chown
	t.Cleanup(func() { chown = previous })
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		return nil
	}
	var mu sync.Mutex
	owned := &[]string{}
	chown = func(path string, uid, gid int) error {
		mu.Lock()
		defer mu.Unlock()
		if uid != containerUser || gid != containerUser {
			return errors.New("wrong owner")
		}
		*owned = append(*owned, path)
		return nil
	}
	return owned
}

func writable(t *testing.T, dir string) {
	t.Helper()
	t.Cleanup(func() {
		filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
			if err == nil && entry.IsDir() {
				os.Chmod(path, 0o700)
			}
			return nil
		})
	})
}

func testEnv(t *testing.T, f *fake) Env {
	t.Helper()
	useChown(t)
	every := pollEvery
	t.Cleanup(func() { pollEvery = every })
	pollEvery = 5 * time.Millisecond
	state := t.TempDir()
	writable(t, state)
	executable := filepath.Join(t.TempDir(), "kry")
	if err := os.WriteFile(executable, []byte("binary-1"), 0o755); err != nil {
		t.Fatal(err)
	}
	containers := map[string]string{"blog/web": "blog-web-1", "shop/app": "shop-app-1", "blog/hostnet": "blog-hostnet-1", "blog/sidecar": "blog-sidecar-1", "blog/bare": "blog-bare-1", "blog/fresh": "blog-fresh-1"}
	return Env{
		Run:        f.run,
		State:      state,
		Executable: executable,
		Unseal: func(sealed string) ([]byte, error) {
			switch sealed {
			case "sealed-good":
				return []byte(credentials(testTunnel, testSecret)), nil
			case "sealed-other":
				return []byte(credentials("00000000-0000-4000-8000-000000000000", testSecret)), nil
			case "sealed-short":
				return []byte(credentials(testTunnel, base64.StdEncoding.EncodeToString([]byte("short")))), nil
			}
			return nil, errors.New("the sealed message is not for this server")
		},
		Stacks: Own{
			Stack: func(name string) bool { return name == "blog" || name == "shop" },
			Container: func(_ context.Context, project, service string) (string, error) {
				return containers[project+"/"+service], nil
			},
		},
		Now:   func() time.Time { return testNow },
		Wait:  time.Second,
		Name:  func() string { return "server-1" },
		Guard: func(context.Context) error { return f.guarded() },
	}
}

func openArgs(project, service, mode string) map[string]string {
	args := map[string]string{"project": project, "service": service, "port": "8080", "tunnel": testTunnel, "account": testAccount, "credentials": "sealed-good", "mode": mode}
	if mode == "allow" {
		args["team"], args["aud"], args["emails"] = "example", testAud, "owner@example.test"
	}
	return args
}

func (e Env) do(t *testing.T, action, host string, args map[string]string) (string, error) {
	t.Helper()
	ctx, output := daemon.WithOutput(context.Background())
	message, err := Handlers(e)["web/"+action](ctx, trust.Command{V: 1, ID: "c-1", Kind: "web", Name: host, Action: action, Args: args}, func(string) {})
	if output() != "" {
		t.Fatalf("web/%s wrote an output: %q", action, output())
	}
	return message, err
}

func (e Env) opened(t *testing.T, host string, args map[string]string) {
	t.Helper()
	if message, err := e.do(t, "open", host, args); err != nil || message != host+" is open." {
		t.Fatalf("open %s: %q %v", host, message, err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func sum(t *testing.T, path string) string {
	t.Helper()
	digest := sha256.Sum256([]byte(readFile(t, path)))
	return hex.EncodeToString(digest[:])
}

func (e Env) live() string { return filepath.Join(e.State, "web", "cloudflared") }

func tunnelRun(t *testing.T, e Env) string {
	return "docker run -d --name krynodes-tunnel --restart unless-stopped --read-only --cap-drop ALL --security-opt no-new-privileges --user 65532:65532 --network krynodes-edge" + limited +
		" --mount type=bind,source=" + e.live() + ",target=/etc/cloudflared,readonly --label krynodes.config=" + sum(t, filepath.Join(e.live(), "config.yml")) +
		" " + Image + " tunnel --no-autoupdate --management-hostname kry-off.invalid --management-diagnostics=false --metrics 127.0.0.1:20241 --config /etc/cloudflared/config.yml run"
}

func gateRun(t *testing.T, e Env) string {
	gate := filepath.Join(e.live(), "gate.json")
	return "docker run -d --name krynodes-gate --restart unless-stopped --read-only --cap-drop ALL --security-opt no-new-privileges --user 65532:65532 --network krynodes-edge --sysctl net.ipv4.ip_forward=0 --sysctl net.ipv4.conf.all.rp_filter=1" + limited +
		" --mount type=bind,source=" + e.Executable + ",target=/kry,readonly --mount type=bind,source=" + gate + ",target=/etc/krynodes-gate.json,readonly" +
		" --label krynodes.gate=" + sum(t, e.Executable) + " --label krynodes.config=" + sum(t, gate) +
		" --entrypoint /kry " + Image + " gate --config /etc/krynodes-gate.json"
}

func (e Env) settled(t *testing.T) (string, string) {
	t.Helper()
	return running("krynodes-edge", map[string]string{"krynodes-edge": "n-edge"}, "", sum(t, filepath.Join(e.live(), "config.yml"))),
		running("krynodes-edge", map[string]string{"krynodes-edge": "n-edge", "blog_default": "n-blog"}, sum(t, e.Executable), sum(t, filepath.Join(e.live(), "gate.json")))
}

func noSecret(t *testing.T, f *fake, texts ...string) {
	t.Helper()
	for _, text := range append(f.all(), texts...) {
		if strings.Contains(text, testSecret) {
			t.Fatalf("the tunnel secret leaked: %s", text)
		}
	}
}

func TestOpenRunsTheTunnelAndTheGateWithTheirExactFlags(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	calls := f.all()
	validate := "docker run --rm --network none --mount type=bind,source=" + filepath.Join(e.State, "web", "cloudflared.next") + ",target=/etc/cloudflared,readonly " + Image + " tunnel --config /etc/cloudflared/config.yml ingress validate"
	order := []string{"guard", "docker network inspect --format " + edgeFormat + " krynodes-edge", validate, "docker rm -f krynodes-gate", "docker rm -f krynodes-tunnel", tunnelRun(t, e), gateRun(t, e),
		"docker network connect n-blog krynodes-gate", "docker logs --since " + since + " krynodes-tunnel", "docker logs --since " + since + " krynodes-gate"}
	at := -1
	for _, want := range order {
		next := slices.Index(calls, want)
		if next <= at {
			t.Fatalf("missing or out of order: %s\ncalls:\n%s", want, strings.Join(calls, "\n"))
		}
		at = next
	}
	if tunnelJoined(f) || f.called("network create") != 0 {
		t.Fatalf("the tunnel joined more than krynodes-edge:\n%s", strings.Join(calls, "\n"))
	}
	noSecret(t, f)
	var saved state
	if err := json.Unmarshal([]byte(readFile(t, filepath.Join(e.State, "web", "addresses.json"))), &saved); err != nil {
		t.Fatal(err)
	}
	if gate := readFile(t, filepath.Join(e.live(), "gate.json")); !strings.HasPrefix(gate, `{"edge":"`+testEdge+`","listen":[{"port":20100,"host":"`+blogHost+`","target":"http://172.18.0.2:8080","mode":"allow"`) || strings.Contains(gate, "blog-web-1") {
		t.Fatalf("gate.json: %s", gate)
	}
	want := address{Project: "blog", Service: "web", Container: "blog-web-1", Network: "blog_default", IP: "172.18.0.2", Port: 8080, Mode: "allow", Team: "example", Aud: testAud, Emails: []string{"owner@example.test"}}
	if saved.Tunnel != testTunnel || saved.Account != testAccount || saved.Edge != testEdge || len(saved.Addresses) != 1 || !same(saved.Addresses[blogHost], want) {
		t.Fatalf("addresses.json: %+v", saved)
	}
	if text := readFile(t, filepath.Join(e.live(), "credentials.json")); text != credentials(testTunnel, testSecret) {
		t.Fatalf("credentials.json: %s", text)
	}
	if _, err := os.Stat(filepath.Join(e.State, "web", "cloudflared.next")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the next directory is left: %v", err)
	}
}

func tunnelJoined(f *fake) bool {
	return slices.ContainsFunc(f.all(), func(call string) bool {
		return strings.Contains(call, "network connect") && strings.HasSuffix(call, " krynodes-tunnel")
	})
}

func same(a, b address) bool {
	return a.Project == b.Project && a.Service == b.Service && a.Container == b.Container && a.Network == b.Network && a.IP == b.IP && a.Port == b.Port && a.Mode == b.Mode && a.Team == b.Team && a.Aud == b.Aud && slices.Equal(a.Emails, b.Emails)
}

func TestAnEveryoneAddressGoesThroughTheGateAndASecondConnectsItsNetwork(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, shopHost, openArgs("shop", "app", "everyone"))
	if f.called(gateRun(t, e)) != 1 || f.called("docker network connect n-shop krynodes-gate") != 1 || f.called("logs --since "+since+" krynodes-gate") != 1 {
		t.Fatalf("an everyone address runs the gate:\n%s", strings.Join(f.all(), "\n"))
	}
	f.reset()
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	calls := f.all()
	run, gate := slices.Index(calls, tunnelRun(t, e)), slices.Index(calls, gateRun(t, e))
	blog, shop := slices.Index(calls, "docker network connect n-blog krynodes-gate"), slices.Index(calls, "docker network connect n-shop krynodes-gate")
	if run < 0 || gate < run || blog < gate || shop < blog || tunnelJoined(f) {
		t.Fatalf("calls:\n%s", strings.Join(calls, "\n"))
	}
}

func TestTheConfigOfAMixedSet(t *testing.T) {
	s := state{Tunnel: testTunnel, Account: testAccount, Edge: testEdge, Addresses: map[string]address{
		"c.example.test": {Project: "shop", Service: "app", Container: "shop-app-1", Network: "shop_default", IP: "172.19.0.3", Port: 3000, Mode: "allow", Team: "example", Aud: testAud, Emails: []string{"owner@example.test", "second@example.test"}},
		"b.example.test": {Project: "blog", Service: "web", Container: "blog-web-1", Network: "blog_default", IP: "172.18.0.2", Port: 8080, Mode: "everyone"},
		"a.example.test": {Project: "blog", Service: "admin", Container: "blog-admin-1", Network: "blog_default", Port: 9000, Mode: "allow", Team: "example", Aud: testAud, Emails: []string{"owner@example.test"}},
	}}
	config, gate, err := render(s)
	if err != nil {
		t.Fatal(err)
	}
	access := `"originRequest":{"access":{"required":true,"teamName":"example","audTag":["` + testAud + `"]}}`
	wantConfig := `{"tunnel":"` + testTunnel + `","credentials-file":"/etc/cloudflared/credentials.json","ingress":[` +
		`{"hostname":"a.example.test","service":"http://krynodes-gate:20100",` + access + `},` +
		`{"hostname":"b.example.test","service":"http://krynodes-gate:20101"},` +
		`{"hostname":"c.example.test","service":"http://krynodes-gate:20102",` + access + `},` +
		`{"service":"http_status:404"}]}`
	if string(config) != wantConfig {
		t.Fatalf("config.yml:\n%s\nwant:\n%s", config, wantConfig)
	}
	wantGate := `{"edge":"` + testEdge + `","listen":[` +
		`{"port":20100,"host":"a.example.test","target":"","mode":"allow","team":"example","aud":"` + testAud + `","emails":["owner@example.test"]},` +
		`{"port":20101,"host":"b.example.test","target":"http://172.18.0.2:8080","mode":"everyone"},` +
		`{"port":20102,"host":"c.example.test","target":"http://172.19.0.3:3000","mode":"allow","team":"example","aud":"` + testAud + `","emails":["owner@example.test","second@example.test"]}]}`
	if string(gate) != wantGate {
		t.Fatalf("gate.json:\n%s\nwant:\n%s", gate, wantGate)
	}
	if strings.Contains(string(config), "path") {
		t.Fatal("a path key in the config")
	}
	var parsed struct {
		Ingress []map[string]any `json:"ingress"`
	}
	if err := json.Unmarshal(config, &parsed); err != nil {
		t.Fatal(err)
	}
	for _, entry := range parsed.Ingress {
		host, _ := entry["hostname"].(string)
		service := entry["service"].(string)
		if host == "" {
			if service != "http_status:404" {
				t.Fatalf("the catch-all is %v", entry)
			}
			continue
		}
		if !strings.HasPrefix(service, "http://krynodes-gate:201") || strings.Contains(service, s.Addresses[host].Container) || (entry["originRequest"] == nil) != (s.Addresses[host].Mode == "everyone") {
			t.Fatalf("an address routes past the gate: %v", entry)
		}
	}
	empty, gate, err := render(state{Tunnel: testTunnel, Edge: testEdge, Addresses: map[string]address{}})
	if err != nil || string(gate) != `{"edge":"`+testEdge+`","listen":[]}` || !strings.HasSuffix(string(empty), `"ingress":[{"service":"http_status:404"}]}`) {
		t.Fatalf("an empty set: %s %s %v", empty, gate, err)
	}
}

func TestAtMost64Addresses(t *testing.T) {
	s := state{Tunnel: testTunnel, Addresses: map[string]address{}}
	for index := range 64 {
		s.Addresses[string(rune('a'+index%26))+strings.Repeat("x", index)+".example.test"] = address{Container: "blog-web-1", Port: 80, Mode: "everyone"}
	}
	if _, _, err := render(s); err != nil {
		t.Fatal(err)
	}
	s.Addresses["last.example.test"] = address{Container: "blog-web-1", Port: 80, Mode: "allow", Team: "example", Aud: testAud, Emails: []string{"owner@example.test"}}
	if _, _, err := render(s); err == nil || err.Error() != "this server holds at most 64 web addresses" {
		t.Fatalf("65 addresses: %v", err)
	}
}

func TestOpenRefusesWhatIsNotThisServersStack(t *testing.T) {
	cases := []struct {
		host    string
		args    map[string]string
		message string
	}{
		{blogHost, openArgs("other", "web", "everyone"), "other is not a stack Krynodes runs here."},
		{blogHost, openArgs("blog", "api", "everyone"), "api of blog is not running."},
		{blogHost, openArgs("blog", "hostnet", "everyone"), "hostnet is on the server's own network; give it a bridge network for a web address."},
		{blogHost, openArgs("blog", "sidecar", "everyone"), "sidecar is on the server's own network; give it a bridge network for a web address."},
		{blogHost, openArgs("blog", "bare", "everyone"), "bare is on the server's own network; give it a bridge network for a web address."},
		{blogHost, openArgs("blog", "fresh", "everyone"), "fresh has no address on blog_fresh yet; try again when it runs."},
		{"Blog.example.test", openArgs("blog", "web", "everyone"), "Blog.example.test is not a web address this server can serve."},
		{blogHost, map[string]string{"project": "blog", "path": "/"}, "web open came with arguments this server does not take."},
	}
	for _, item := range cases {
		f := newFake()
		e := testEnv(t, f)
		if _, err := e.do(t, "open", item.host, item.args); err == nil || err.Error() != item.message {
			t.Errorf("%v: got %v, want %q", item.args, err, item.message)
		}
		if f.called("run") != 0 || f.called("rm -f") != 0 {
			t.Errorf("%v: Docker ran something: %v", item.args, f.all())
		}
		if _, err := os.Stat(filepath.Join(e.State, "web")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%v: the web state was made", item.args)
		}
	}
}

func TestCredentialsMustBeForThisTunnel(t *testing.T) {
	cases := map[string]string{
		"sealed-other":   "the credentials sent are for another tunnel.",
		"sealed-short":   "the credentials sent carry no usable tunnel secret.",
		"sealed-foreign": "the credentials sent do not open on this server.",
	}
	for sealed, message := range cases {
		f := newFake()
		e := testEnv(t, f)
		args := openArgs("blog", "web", "everyone")
		args["credentials"] = sealed
		_, err := e.do(t, "open", blogHost, args)
		if err == nil || err.Error() != message {
			t.Errorf("%s: %v", sealed, err)
		}
		if f.called("docker run") != 0 {
			t.Errorf("%s: Docker ran", sealed)
		}
		noSecret(t, f, err.Error())
	}
}

func TestAConfigCloudflaredRefusesSwapsNothing(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	before := readFile(t, filepath.Join(e.live(), "config.yml"))
	addresses := readFile(t, filepath.Join(e.State, "web", "addresses.json"))
	f.reset()
	f.fail("ingress validate", "Validating rules from /etc/cloudflared/config.yml\nERR the rule is not valid")
	_, err := e.do(t, "open", shopHost, openArgs("shop", "app", "everyone"))
	if err == nil || err.Error() != "cloudflared refused the new settings; the web addresses are as they were." {
		t.Fatalf("validate failure: %v", err)
	}
	if f.called("rm -f") != 0 || f.called("docker run -d") != 0 {
		t.Fatalf("a refused config touched the containers: %v", f.all())
	}
	if readFile(t, filepath.Join(e.live(), "config.yml")) != before || readFile(t, filepath.Join(e.State, "web", "addresses.json")) != addresses {
		t.Fatal("a refused config was swapped in")
	}
	if _, err := os.Stat(filepath.Join(e.State, "web", "cloudflared.next")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the refused directory is left")
	}
}

func TestATunnelThatDoesNotConnectBringsTheOldOneBack(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	before := readFile(t, filepath.Join(e.live(), "config.yml"))
	addresses := readFile(t, filepath.Join(e.State, "web", "addresses.json"))
	f.reset()
	f.on("logs --since "+since+" "+tunnelName, "INF Starting tunnel\nERR failed to dial\n")
	_, err := e.do(t, "open", shopHost, openArgs("shop", "app", "everyone"))
	if err == nil || err.Error() != "cloudflared did not reach Cloudflare within 1 seconds; the web addresses are as they were." {
		t.Fatalf("no registration: %v", err)
	}
	noSecret(t, f, err.Error())
	if readFile(t, filepath.Join(e.live(), "config.yml")) != before || readFile(t, filepath.Join(e.State, "web", "addresses.json")) != addresses {
		t.Fatal("the old settings are not back")
	}
	calls := f.all()
	failed := slices.Index(calls, "docker logs --since "+since+" krynodes-tunnel")
	if failed < 0 || !slices.Contains(calls[failed:], tunnelRun(t, e)) || f.called("--name krynodes-tunnel") != 2 || f.called("--name krynodes-gate") != 2 || !slices.Contains(calls[failed:], gateRun(t, e)) || calls[len(calls)-1] != "docker network connect n-blog krynodes-gate" {
		t.Fatalf("the old containers are not back:\n%s", strings.Join(calls, "\n"))
	}
	for _, left := range []string{"cloudflared.next", "cloudflared.old"} {
		if _, err := os.Stat(filepath.Join(e.State, "web", left)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s is left", left)
		}
	}
}

func TestAFirstAddressThatDoesNotConnectLeavesNothing(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	f.on("logs --since "+since+" "+gateName, "")
	_, err := e.do(t, "open", blogHost, openArgs("blog", "web", "allow"))
	if err == nil || err.Error() != "the gate did not start within 1 seconds; the web addresses are as they were." {
		t.Fatalf("no gate: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.State, "web")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the web state is left")
	}
	calls := f.all()
	if end := calls[len(calls)-3:]; !slices.Equal(end, []string{"docker rm -f krynodes-gate", "docker rm -f krynodes-tunnel", "docker network rm krynodes-edge"}) {
		t.Fatalf("the containers are left: %v", end)
	}
}

func TestClosingTheLastAddressRemovesTheContainersAndTheState(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	f.reset()
	noted := true
	f.when("docker rm -f krynodes-gate", func() (string, error) {
		noted = exists(filepath.Join(e.State, "web", "addresses.json"))
		return "", nil
	})
	message, err := e.do(t, "close", blogHost, nil)
	if err != nil || message != blogHost+" is closed." || noted {
		t.Fatalf("close: %q %v, addresses still noted when the containers went: %v", message, err, noted)
	}
	if gate, tunnel, edge := f.first("docker rm -f krynodes-gate"), f.first("docker rm -f krynodes-tunnel"), f.first("docker network rm krynodes-edge"); gate < 0 || tunnel < gate || edge < tunnel || f.called("docker run") != 0 {
		t.Fatalf("calls: %v", f.all())
	}
	if _, err := os.Stat(filepath.Join(e.State, "web")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the web state is left")
	}
	message, err = e.do(t, "close", blogHost, nil)
	if err != nil || message != blogHost+" was already closed." {
		t.Fatalf("close again: %q %v", message, err)
	}
	if _, err := e.do(t, "close", blogHost, map[string]string{"project": "blog"}); err == nil {
		t.Fatal("close takes no arguments")
	}
}

func TestClosingOneOfTwoRebuildsWithoutIt(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	e.opened(t, shopHost, openArgs("shop", "app", "everyone"))
	f.reset()
	message, err := e.do(t, "close", blogHost, nil)
	if err != nil || message != blogHost+" is closed." {
		t.Fatalf("close: %q %v", message, err)
	}
	config := readFile(t, filepath.Join(e.live(), "config.yml"))
	if strings.Contains(config, blogHost) || !strings.Contains(config, shopHost) {
		t.Fatalf("config.yml: %s", config)
	}
	if f.called(tunnelRun(t, e)) != 1 || f.called(gateRun(t, e)) != 1 || f.called("network connect") != 1 || f.called("docker network connect n-shop krynodes-gate") != 1 {
		t.Fatalf("calls:\n%s", strings.Join(f.all(), "\n"))
	}
	if text := readFile(t, filepath.Join(e.live(), "credentials.json")); text != credentials(testTunnel, testSecret) {
		t.Fatal("close keeps the credentials")
	}
}

func TestKeepFollowsANetworkMadeAgain(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	f.on("--format "+inspectFormat+" blog-web-1", running("blog_default", map[string]string{"blog_default": "n-blog-2"}, ""))
	tunnel, gate := e.settled(t)
	f.on("--format "+inspectFormat+" "+tunnelName, tunnel)
	f.on("--format "+inspectFormat+" "+gateName, gate)
	f.reset()
	e.keep(context.Background())
	calls := f.all()
	disconnect, connect := slices.Index(calls, "docker network disconnect -f n-blog krynodes-gate"), slices.Index(calls, "docker network connect n-blog-2 krynodes-gate")
	if disconnect < 0 || connect < disconnect || f.called("docker run") != 0 || f.called("rm -f") != 0 || tunnelJoined(f) {
		t.Fatalf("calls:\n%s", strings.Join(calls, "\n"))
	}
	f.on("--format "+inspectFormat+" "+gateName, strings.Replace(gate, `"n-blog"`, `"n-blog-2"`, 1))
	f.reset()
	e.keep(context.Background())
	if f.called("network connect") != 0 || f.called("network disconnect") != 0 || f.called("docker run") != 0 || f.called("rm -f") != 0 {
		t.Fatalf("a settled set is left alone: %v", f.all())
	}
}

func TestKeepStartsAMissingTunnel(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	f.reset()
	e.keep(context.Background())
	if f.called(tunnelRun(t, e)) != 1 || f.called(gateRun(t, e)) != 1 || f.first("--name krynodes-gate") < f.first("--name krynodes-tunnel") {
		t.Fatalf("calls:\n%s", strings.Join(f.all(), "\n"))
	}
}

func TestKeepRenewsTheGateAfterAnUpdateAndRemovesItWithoutAllow(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	tunnel, gate := e.settled(t)
	f.on("--format "+inspectFormat+" "+tunnelName, tunnel)
	f.on("--format "+inspectFormat+" "+gateName, gate)
	if err := os.WriteFile(e.Executable, []byte("binary-2"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.reset()
	e.keep(context.Background())
	if rm := f.first("docker rm -f krynodes-gate"); rm < 0 || f.first(gateRun(t, e)) < rm || f.called("--name krynodes-tunnel") != 0 || f.called("rm -f krynodes-tunnel") != 0 {
		t.Fatalf("calls:\n%s", strings.Join(f.all(), "\n"))
	}
	_, gate = e.settled(t)
	f.on("--format "+inspectFormat+" "+gateName, gate)
	f.reset()
	e.keep(context.Background())
	if f.called("rm -f") != 0 || f.called("docker run") != 0 {
		t.Fatalf("a renewed gate is left alone: %v", f.all())
	}
	f.on("--format "+inspectFormat+" "+gateName, running("bridge", map[string]string{"bridge": "n-default", "blog_default": "n-blog"}, sum(t, e.Executable), sum(t, filepath.Join(e.live(), "gate.json"))))
	f.reset()
	e.keep(context.Background())
	if f.called("docker rm -f krynodes-gate") != 1 || f.called(gateRun(t, e)) != 1 || f.called("rm -f krynodes-tunnel") != 0 {
		t.Fatalf("a gate off krynodes-edge is made again: %v", f.all())
	}
	e.opened(t, shopHost, openArgs("shop", "app", "everyone"))
	if _, err := e.do(t, "close", blogHost, nil); err != nil {
		t.Fatal(err)
	}
	tunnel, _ = e.settled(t)
	f.on("--format "+inspectFormat+" "+tunnelName, tunnel)
	f.on("--format "+inspectFormat+" "+gateName, running("krynodes-edge", map[string]string{"krynodes-edge": "n-edge", "shop_default": "n-shop"}, sum(t, e.Executable), sum(t, filepath.Join(e.live(), "gate.json"))))
	f.reset()
	e.keep(context.Background())
	if f.called("rm -f") != 0 || f.called("docker run") != 0 || f.called("network connect") != 0 {
		t.Fatalf("an everyone-only set keeps its gate: %v", f.all())
	}
}

func TestKeepWithoutAddressesRemovesLeftContainers(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	f.on("ps -a --filter name=krynodes- --format {{.Names}}", "krynodes-tunnel\nkrynodes-other\n")
	e.keep(context.Background())
	if calls := f.all(); !slices.Equal(calls[1:], []string{"docker rm -f krynodes-gate", "docker rm -f krynodes-tunnel", "docker network rm krynodes-edge"}) || f.called("rm -f krynodes-other") != 0 {
		t.Fatalf("calls: %v", f.all())
	}
	f.on("ps -a --filter name=krynodes- --format {{.Names}}", "")
	f.reset()
	e.keep(context.Background())
	if f.called("rm -f") != 0 {
		t.Fatalf("nothing to remove: %v", f.all())
	}
}

func TestPutOpensASetAndDropClosesIt(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	third := "admin-server-1.example.test"
	e.opened(t, third, openArgs("shop", "app", "everyone"))
	f.reset()
	plain := []byte(credentials(testTunnel, testSecret))
	entries := map[string]Wanted{
		blogHost: {Project: "blog", Service: "web", Port: 8080, Mode: "allow", Team: "example", Aud: testAud, Emails: []string{"owner@example.test", "second@example.test"}},
		shopHost: {Project: "shop", Service: "app", Port: 3000, Mode: "everyone", Team: "example", Aud: testAud, Emails: []string{"ignored@example.test"}},
	}
	if err := e.Put(context.Background(), testTunnel, testAccount, plain, entries); err != nil {
		t.Fatal(err)
	}
	if f.called("ingress validate") != 1 || f.called(tunnelRun(t, e)) != 1 {
		t.Fatalf("one change applies the set:\n%s", strings.Join(f.all(), "\n"))
	}
	saved, err := load(filepath.Join(e.State, "web", stateFile))
	if err != nil {
		t.Fatal(err)
	}
	blog := address{Project: "blog", Service: "web", Container: "blog-web-1", Network: "blog_default", IP: "172.18.0.2", Port: 8080, Mode: "allow", Team: "example", Aud: testAud, Emails: []string{"owner@example.test", "second@example.test"}}
	shop := address{Project: "shop", Service: "app", Container: "shop-app-1", Network: "shop_default", IP: "172.19.0.3", Port: 3000, Mode: "everyone"}
	if len(saved.Addresses) != 3 || !same(saved.Addresses[blogHost], blog) || !same(saved.Addresses[shopHost], shop) {
		t.Fatalf("addresses.json: %+v", saved.Addresses)
	}
	if got := e.Emails("blog"); len(got) != 1 || !slices.Equal(got[blogHost], blog.Emails) {
		t.Fatalf("emails of blog: %v", got)
	}
	if got := e.Emails("shop"); len(got) != 0 {
		t.Fatalf("an everyone address has emails: %v", got)
	}
	if got, want := e.Hosts("shop"), slices.Sorted(slices.Values([]string{third, shopHost})); !slices.Equal(got, want) {
		t.Fatalf("hosts of shop: %v", got)
	}
	if got := e.Hosts("ghost"); len(got) != 0 {
		t.Fatalf("hosts of a stack with none: %v", got)
	}
	f.reset()
	if err := e.Drop(context.Background(), []string{blogHost, shopHost, "gone.example.test"}); err != nil {
		t.Fatal(err)
	}
	config := readFile(t, filepath.Join(e.live(), "config.yml"))
	if strings.Contains(config, blogHost) || strings.Contains(config, shopHost) || !strings.Contains(config, third) || f.called("ingress validate") != 1 {
		t.Fatalf("config.yml: %s\n%s", config, strings.Join(f.all(), "\n"))
	}
	f.reset()
	if err := e.Drop(context.Background(), []string{third}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(e.State, "web")); !errors.Is(err, os.ErrNotExist) || f.called("docker network rm krynodes-edge") != 1 {
		t.Fatalf("the last address left its state or network: %v\n%s", err, strings.Join(f.all(), "\n"))
	}
	if err := e.Drop(context.Background(), []string{third}); err != nil {
		t.Fatalf("dropping what is gone: %v", err)
	}
}

func TestPutRefusesTheWholeSetWhenOneEntryIsNotRunning(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	plain := []byte(credentials(testTunnel, testSecret))
	err := e.Put(context.Background(), testTunnel, testAccount, plain, map[string]Wanted{
		blogHost: {Project: "blog", Service: "web", Port: 8080, Mode: "everyone"},
		shopHost: {Project: "blog", Service: "api", Port: 8080, Mode: "everyone"},
	})
	if err == nil || err.Error() != "api of blog is not running." || f.called("ingress validate") != 0 {
		t.Fatalf("put: %v", err)
	}
	if err := e.Put(context.Background(), "00000000-0000-4000-8000-000000000000", testAccount, plain, map[string]Wanted{blogHost: {Project: "blog", Service: "web", Port: 8080, Mode: "everyone"}}); err == nil || err.Error() != "the credentials sent are for another tunnel." {
		t.Fatalf("other tunnel: %v", err)
	}
}
