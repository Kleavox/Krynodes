package stacks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kleavox/krynodes/agent/internal/move"
	"github.com/Kleavox/krynodes/agent/internal/network"
	"github.com/Kleavox/krynodes/agent/internal/trust"
)

const (
	sourceNode      = "9b2d7c41-0a5e-4f68-b3d9-1e6a8c20f457"
	targetNode      = "3f1c9a52-6e0b-4d7a-8c21-5b9d0e7a4f13"
	sourceAddress   = "10.88.0.1"
	targetAddress   = "10.88.0.2"
	moveSecret      = "sealed-move-secret"
	moveCredentials = "sealed-move-credentials"
	allowHost       = "web-server-1.example.test"
	everyoneHost    = "www-server-1.example.test"
	moveAud         = "abababababababababababababababababababababababababababababababab"
	moveTunnel      = "1b2c3d4e-0000-4000-8000-000000000001"
	moveAccount     = "0123456789abcdef0123456789abcdef"
	sourceStop      = "compose.run.json stop"
	sourceStart     = "compose.run.json start"
	targetUp        = "up -d --remove-orphans --pull never"
	targetCreate    = "create --pull never"
)

func init() {
	sealed[moveSecret] = strings.Repeat("k", 32)
	sealed[moveCredentials] = `{"AccountTag":"` + moveAccount + `","TunnelID":"` + moveTunnel + `","TunnelSecret":"c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LXNlY3JldA=="}`
}

type transcript struct {
	mu    sync.Mutex
	lines []string
}

func (s *transcript) add(line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, line)
}

func (s *transcript) all() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.lines)
}

type ended struct {
	message string
	err     error
}

func (o ended) text() string {
	if o.err != nil {
		return o.err.Error()
	}
	return o.message
}

type pair struct {
	t          *testing.T
	sf, tf     *fake
	src, dst   Env
	dir        string
	data       string
	landed     string
	emails     map[string][]string
	hosts      []string
	srcSaid    transcript
	dstSaid    transcript
	stopTarget context.CancelFunc

	mu        sync.Mutex
	running   string
	admitted  int
	released  int
	puts      []map[string]Route
	drops     [][]string
	dropErr   error
	putErr    error
	peerAddr  string
	phaseSeen map[string]phase
}

func loopback(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	loop := netip.MustParseAddr("127.0.0.1")
	wasListen, wasDial := listen, dial
	t.Cleanup(func() { listen, dial = wasListen, wasDial })
	listen = func(ctx context.Context, _ netip.Addr, _ int, secret []byte, _ netip.Addr) (*move.Conn, error) {
		return move.Listen(ctx, loop, port, secret, loop)
	}
	dial = func(ctx context.Context, _, _ netip.Addr, _ int, secret []byte) (*move.Conn, error) {
		return move.Dial(ctx, loop, loop, port, secret)
	}
}

func onMachine(t *testing.T, platform string) {
	t.Helper()
	was := machine
	t.Cleanup(func() { machine = was })
	machine = platform
}

func runConfig(t *testing.T, dir string, image string, volume map[string]any, binds ...string) string {
	t.Helper()
	mounts := []any{map[string]any{"type": "volume", "source": "data", "target": "/data"}}
	for _, rel := range binds {
		mounts = append(mounts, map[string]any{"type": "bind", "source": filepath.Join(dir, filepath.FromSlash(rel)), "target": "/" + rel})
	}
	raw, err := json.Marshal(map[string]any{
		"name": "web",
		"services": map[string]any{"app": map[string]any{"image": image, "volumes": mounts,
			"ports": []any{map[string]any{"target": 80.0, "published": "8080", "protocol": "tcp"}}}},
		"volumes": map[string]any{"data": volume},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func newPair(t *testing.T, binds ...string) *pair {
	t.Helper()
	loopback(t)
	onMachine(t, "linux/arm64")
	p := &pair{t: t, sf: newFake(), tf: newFake(), peerAddr: sourceAddress, phaseSeen: map[string]phase{},
		emails: map[string][]string{allowHost: {"owner@example.test"}}, hosts: []string{allowHost, everyoneHost}}
	p.src, p.dst = testEnv(t, p.sf), testEnv(t, p.tf)
	p.src.Server, p.dst.Server = "server-1", "server-2"
	p.src.Own, p.dst.Own = func() string { return sourceAddress }, func() string { return targetAddress }
	p.src.Peer = func(node string) (network.Member, bool) {
		return network.Member{Node: node, Name: "server-2", Address: targetAddress}, node == targetNode
	}
	p.dst.Peer = func(node string) (network.Member, bool) {
		p.mu.Lock()
		defer p.mu.Unlock()
		return network.Member{Node: node, Name: "server-1", Address: p.peerAddr}, node == sourceNode
	}
	p.dst.Admit = func(_ context.Context, from netip.Addr, port int) (func(), error) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if from.String() != sourceAddress || port != move.MovePort {
			t.Errorf("admitted %s on %d", from, port)
		}
		p.admitted++
		return func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			p.released++
		}, nil
	}
	p.src.Web = Routes{
		Emails: func(string) map[string][]string { return p.emails },
		Hosts:  func(string) []string { return p.hosts },
		Drop: func(_ context.Context, hosts []string) error {
			p.saw("drop", p.src, "move-1")
			p.mu.Lock()
			defer p.mu.Unlock()
			p.drops = append(p.drops, hosts)
			return p.dropErr
		},
	}
	p.dst.Web = Routes{Put: func(_ context.Context, tunnel, account string, credentials []byte, entries map[string]Route) error {
		p.mu.Lock()
		defer p.mu.Unlock()
		if tunnel != moveTunnel || account != moveAccount || string(credentials) != sealed[moveCredentials] {
			t.Errorf("put with %s %s %s", tunnel, account, credentials)
		}
		p.puts = append(p.puts, entries)
		return p.putErr
	}}

	p.dir = managed(t, p.src, saving("full", ""))
	p.data = t.TempDir()
	put(t, filepath.Join(p.data, "a.txt"), "hello")
	put(t, filepath.Join(p.data, "sub", "b.txt"), "world")
	for _, rel := range binds {
		put(t, filepath.Join(p.dir, filepath.FromSlash(rel), "kept.txt"), "bind "+rel)
	}
	p.sf.config = runConfig(t, p.dir, "nginx:1.27", map[string]any{"name": "web_data"}, binds...)
	if err := os.WriteFile(filepath.Join(p.dir, runFile), []byte(p.sf.config), 0o600); err != nil {
		t.Fatal(err)
	}
	p.sf.on(namesOf, "web-app-1\n")
	p.sf.on("{{json .Mounts}}", "/web-app-1\tapp\t"+imageID+"\tunless-stopped\t0\t[]\n")
	p.sf.on("image inspect", `["`+nginxDigest+`"]`+"\tlinux\tamd64\n")
	p.sf.on("volume inspect", "web_data\tlocal\tnull\tweb\t"+p.data+"\n")
	p.sf.when("update --restart=no", func() (string, error) { p.saw("update", p.src, "move-1"); return "", nil })

	p.landed = t.TempDir()
	put(t, filepath.Join(p.landed, "copied-up.txt"), "from the image")
	p.tf.config = runConfig(t, p.dst.folder("web"), "nginx:1.27", map[string]any{"name": "web_data"}, binds...)
	p.tf.when(namesOf, func() (string, error) {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.running, nil
	})
	p.tf.on("info --format", "/var/lib/docker\n")
	p.tf.on("df -B1", "Avail Inodes IAvail\n900000000000 1000000 900000\n900000000000 0 0\n")
	p.tf.on("image inspect", `["`+nginxDigest+`"]`+"\tlinux\tarm64\n")
	p.tf.on("volume inspect", "web_data\tlocal\tnull\tweb\t"+p.landed+"\n")
	p.tf.when(targetCreate, func() (string, error) {
		p.saw("create", p.dst, "receive-1")
		p.set("web-app-1\n")
		return "", nil
	})
	p.tf.when("down --remove-orphans", func() (string, error) { p.set(""); return "", nil })
	return p
}

func (p *pair) set(running string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.running = running
}

func (p *pair) saw(at string, e Env, id string) {
	found, err := load[phase](e.phasePath(id))
	if err != nil {
		p.t.Errorf("the phase file at %s: %v", at, err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.phaseSeen[at] = found
}

func (p *pair) orders(change func(map[string]string)) (trust.Command, trust.Command) {
	sum := sha256.Sum256([]byte(plainCompose))
	moving := command("stack", "web", "move", map[string]string{"target": targetNode, "address": targetAddress, "secret": moveSecret})
	moving.ID = "move-1"
	args := map[string]string{"source": sourceNode, "address": sourceAddress, "secret": moveSecret, "access": "full",
		"compose": hex.EncodeToString(sum[:]), "network": "", "images": approved("nginx:1.27", nginxDigest),
		"addresses": allowHost + "|allow|app|80|" + moveAud + "," + everyoneHost + "|everyone|app|80|-",
		"tunnel":    moveTunnel, "account": moveAccount, "credentials": moveCredentials, "team": "example"}
	if change != nil {
		change(args)
	}
	receiving := command("stack", "web", "receive", args)
	receiving.ID = "receive-1"
	return moving, receiving
}

func approved(reference, digest string) string {
	return imagesHash([]Approved{{Service: "app", Reference: reference, Digest: digest}})
}

func (p *pair) admits() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.admitted
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !done(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("waited too long for %s", what)
		}
	}
}

func (p *pair) run(moving, receiving trust.Command) (ended, ended) {
	p.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	targetCtx, stopTarget := context.WithCancel(ctx)
	p.stopTarget = stopTarget
	got := make(chan ended, 1)
	go func() {
		message, err := p.dst.receive(targetCtx, receiving, p.dstSaid.add)
		got <- ended{message, err}
	}()
	waitFor(p.t, "the target to listen", func() bool { return p.admits() > 0 })
	message, err := p.src.move(ctx, moving, p.srcSaid.add)
	return ended{message, err}, <-got
}

func (p *pair) runAlone(receiving trust.Command) ended {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	message, err := p.dst.receive(ctx, receiving, p.dstSaid.add)
	return ended{message, err}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func (p *pair) noPhaseFiles() {
	p.t.Helper()
	for _, path := range []string{p.src.phasePath("move-1"), p.dst.phasePath("receive-1")} {
		if exists(path) {
			p.t.Errorf("%s is still there", path)
		}
	}
}

func (p *pair) sourceUntouched() {
	p.t.Helper()
	if p.sf.called("update --restart") != 0 || p.sf.called(sourceStop) != 0 || p.sf.called(sourceStart) != 0 {
		p.t.Errorf("the source was touched:\n%s", strings.Join(p.sf.calls, "\n"))
	}
}

func (p *pair) targetEmpty() {
	p.t.Helper()
	if exists(p.dst.folder("web")) {
		p.t.Errorf("the target kept its folder")
	}
	if p.released != p.admitted {
		p.t.Errorf("admitted %d, released %d", p.admitted, p.released)
	}
}

func readFileText(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestAMoveCopiesTheDataStopsTheSourceAndStartsTheTarget(t *testing.T) {
	p := newPair(t, "files")
	p.sf.when(sourceStop, func() (string, error) {
		file, err := os.OpenFile(filepath.Join(p.data, "a.txt"), os.O_APPEND|os.O_WRONLY, 0)
		if err == nil {
			_, err = file.WriteString("!")
			file.Close()
		}
		return "", err
	})
	moving, receiving := p.orders(nil)
	if !ArgsValid("stack", "move", moving.Args) || !ArgsValid("stack", "receive", receiving.Args) {
		t.Fatal("the test's commands are not ones the guard takes")
	}
	p.tf.when(targetUp, func() (string, error) {
		p.saw("up-source", p.src, "move-1")
		p.saw("up-target", p.dst, "receive-1")
		return "", nil
	})
	source, target := p.run(moving, receiving)
	if source.err != nil || source.message != "web runs on server-2 now. It stays stopped on server-1 and will not start by itself; delete it there when you are sure." {
		t.Fatalf("source: %q", source.text())
	}
	if target.err != nil || target.message != "web runs here now, moved from server-1." {
		t.Fatalf("target: %q", target.text())
	}
	if restart, stop := p.sf.first("update --restart=no -- web-app-1"), p.sf.first(sourceStop); restart < 0 || stop < restart {
		t.Fatalf("--restart=no comes before the stop: %d %d", restart, stop)
	}
	if p.sf.called(sourceStart) != 0 || p.sf.called("--restart=unless-stopped") != 0 {
		t.Fatal("the source started again after a hand-over")
	}
	pull := "docker pull --platform linux/arm64 " + nginxDigest
	if p.tf.called(pull) != 1 || p.tf.called("docker pull") != 1 || p.tf.called("docker tag "+nginxDigest+" nginx:1.27") != 1 ||
		p.tf.called(targetCreate) != 1 || p.tf.called(targetUp) != 1 {
		t.Fatalf("target calls:\n%s", strings.Join(p.tf.calls, "\n"))
	}
	if pulled, created := p.tf.first(pull), p.tf.first(targetCreate); created < pulled {
		t.Fatal("compose create ran before the pull")
	}
	if got := readFileText(t, filepath.Join(p.landed, "a.txt")); got != "hello!" {
		t.Fatalf("a.txt is %q", got)
	}
	if got := readFileText(t, filepath.Join(p.landed, "sub", "b.txt")); got != "world" {
		t.Fatalf("sub/b.txt is %q", got)
	}
	if exists(filepath.Join(p.landed, "copied-up.txt")) {
		t.Fatal("the new volume was not emptied before the copy")
	}
	if got := readFileText(t, filepath.Join(p.dst.folder("web"), "files", "kept.txt")); got != "bind files" {
		t.Fatalf("the bind root holds %q", got)
	}
	meta, err := ReadMeta(p.dst.folder("web"))
	if err != nil || meta.Access != "full" || meta.Home != "" || len(meta.Network) != 0 {
		t.Fatalf("the target's meta: %+v %v", meta, err)
	}
	if len(p.puts) != 1 || len(p.puts[0]) != 2 {
		t.Fatalf("puts: %+v", p.puts)
	}
	allow, everyone := p.puts[0][allowHost], p.puts[0][everyoneHost]
	if !slices.Equal(allow.Emails, []string{"owner@example.test"}) || allow.Mode != "allow" || allow.Team != "example" || allow.Aud != moveAud || allow.Project != "web" ||
		everyone.Mode != "everyone" || everyone.Emails != nil || everyone.Team != "" {
		t.Fatalf("put entries: %+v", p.puts[0])
	}
	if len(p.drops) != 1 || !slices.Equal(p.drops[0], p.hosts) {
		t.Fatalf("drops: %v", p.drops)
	}
	stopping := p.phaseSeen["update"]
	if stopping.Phase != phaseStopping || stopping.Policies["web-app-1"] != "unless-stopped" || stopping.Peer != "server-2" || stopping.Stack != "web" {
		t.Fatalf("the source's phase before --restart=no: %+v", stopping)
	}
	if created := p.phaseSeen["create"]; created.Phase != phaseCreated || !slices.Equal(created.Volumes, []string{"web_data"}) || created.Emails[allowHost] == nil {
		t.Fatalf("the target's phase before compose create: %+v", created)
	}
	if source, target := p.phaseSeen["up-source"].Phase, p.phaseSeen["up-target"].Phase; source != phaseCommitting || target != phaseCommitted {
		t.Fatalf("the phases when the target ran up: source %q, target %q", source, target)
	}
	if handed := p.phaseSeen["drop"].Phase; handed != phaseHanded {
		t.Fatalf("the source's phase when it dropped its routes: %q", handed)
	}
	lines := p.srcSaid.all()
	for _, want := range []string{stepStopping, stepChanges, stepCopyChanges, stepVerifying, "Starting on server-2"} {
		if !slices.Contains(lines, want) {
			t.Errorf("the source did not say %q: %v", want, lines)
		}
	}
	if !slices.ContainsFunc(lines, func(line string) bool { return strings.HasPrefix(line, "Copying ") && strings.Contains(line, " of ") }) {
		t.Errorf("no copying line: %v", lines)
	}
	if p.admitted != 1 || p.released != 1 {
		t.Fatalf("admitted %d, released %d", p.admitted, p.released)
	}
	p.noPhaseFiles()
}

func TestADigestWithNoBuildForTheTargetIsRefusedBeforeTheStop(t *testing.T) {
	for name, setup := range map[string]func(p *pair){
		"the pull finds none": func(p *pair) {
			p.tf.fail("docker pull", "no matching manifest for linux/arm64 in the manifest list entries")
		},
		"the pull takes the wrong": func(p *pair) { p.tf.on("image inspect", `["`+nginxDigest+`"]`+"\tlinux\tamd64\n") },
	} {
		t.Run(name, func(t *testing.T) {
			p := newPair(t)
			setup(p)
			source, target := p.run(p.orders(nil))
			reason := "app of web has no arm64 build of the image it runs, so it cannot run on server-2."
			if source.err == nil || source.err.Error() != reason+" web was not stopped." {
				t.Fatalf("source: %q", source.text())
			}
			if target.err == nil || target.err.Error() != reason {
				t.Fatalf("target: %q", target.text())
			}
			p.sourceUntouched()
			p.targetEmpty()
			if p.tf.called(targetCreate) != 0 || p.tf.called("volume rm") != 0 {
				t.Fatalf("target calls:\n%s", strings.Join(p.tf.calls, "\n"))
			}
			p.noPhaseFiles()
		})
	}
}

const approvedNot = "The images of web on server-1 differ from the ones you approved."

func TestTheTargetRefusesWhatWasNotSigned(t *testing.T) {
	for _, item := range []struct {
		name   string
		setup  func(p *pair)
		change func(map[string]string)
		reason string
	}{
		{"a different compose digest", nil, func(args map[string]string) { args["compose"] = strings.Repeat("0", 64) },
			"The compose file sent for web is not the one signed for this move."},
		{"a digest from another repository", func(p *pair) {
			p.tf.config = runConfig(t, p.dst.folder("web"), "registry.example.test/web:1", map[string]any{"name": "web_data"})
		}, func(args map[string]string) { args["images"] = approved("registry.example.test/web:1", nginxDigest) },
			"The image sent for app of web is not from registry.example.test/web."},
		{"an image the .env steers elsewhere", func(p *pair) {
			p.tf.config = runConfig(t, p.dst.folder("web"), "registry.example.test/web:1", map[string]any{"name": "web_data"})
		}, nil, approvedNot},
		{"a reference the .env steers to one with a tab, even when its hash was signed", func(p *pair) {
			p.tf.config = runConfig(t, p.dst.folder("web"), "nginx:1.27\tx", map[string]any{"name": "web_data"})
		}, func(args map[string]string) { args["images"] = approved("nginx:1.27\tx", nginxDigest) }, approvedNot},
		{"a digest the owner did not approve", nil, func(args map[string]string) {
			args["images"] = approved("nginx:1.27", "nginx@sha256:"+strings.Repeat("3", 64))
		}, approvedNot},
		{"a reference the owner did not approve", nil, func(args map[string]string) {
			args["images"] = approved("nginx:1.28", nginxDigest)
		}, approvedNot},
		{"an allow entry the command calls everyone", nil, func(args map[string]string) {
			args["addresses"] = allowHost + "|everyone|app|80|-"
			delete(args, "team")
		}, allowHost + " is open to everyone in this move, so it takes no emails."},
		{"an extra hostname", func(p *pair) { p.emails["extra.example.test"] = []string{"owner@example.test"} }, nil,
			`"extra.example.test" is not a web address of this move.`},
		{"emails that are not addresses", func(p *pair) { p.emails[allowHost] = []string{"Owner@Example.test"} }, nil,
			"The emails sent for " + allowHost + " are not 1 to 16 different lowercase addresses."},
		{"an allow entry without emails", func(p *pair) { p.emails = map[string][]string{} }, nil,
			allowHost + " lets in only the emails it lists, and none were sent."},
		{"full content for contained", func(p *pair) {
			var config map[string]any
			json.Unmarshal([]byte(plainConfig), &config)
			appOf(config)["privileged"] = true
			raw, _ := json.Marshal(config)
			p.tf.config = string(raw)
		}, func(args map[string]string) { args["access"] = "contained" }, "Service app asks for privileged mode."},
		{"a used port", func(p *pair) { p.tf.on("ss -Hltun", "tcp   LISTEN 0      4096       0.0.0.0:8080      0.0.0.0:*\n") }, nil,
			"server-2 already uses port 8080."},
		{"too little room", func(p *pair) {
			p.tf.on("df -B1", "Avail Inodes IAvail\n900000000000 1000000 900000\n10 1000000 900000\n")
		}, nil,
			"server-2 has 10 B free, and web needs 24.6 kB, one and a half times its data."},
		{"too few files free", func(p *pair) { p.tf.on("df -B1", "Avail Inodes IAvail\n900000000000 1000000 1\n900000000000 0 0\n") }, nil,
			"server-2 has room for 1 more files, and web needs 5."},
	} {
		t.Run(item.name, func(t *testing.T) {
			p := newPair(t)
			if item.setup != nil {
				item.setup(p)
			}
			source, target := p.run(p.orders(item.change))
			if target.err == nil || target.err.Error() != item.reason {
				t.Fatalf("target: %q", target.text())
			}
			if source.err == nil || source.err.Error() != item.reason+" web was not stopped." {
				t.Fatalf("source: %q", source.text())
			}
			p.sourceUntouched()
			p.targetEmpty()
			pulls := p.tf.called("docker pull")
			if p.tf.called(targetCreate) != 0 || p.tf.called("volume rm") != 0 || p.tf.called("down") != 0 || pulls > 1 || item.reason == approvedNot && pulls != 0 {
				t.Fatalf("target calls:\n%s", strings.Join(p.tf.calls, "\n"))
			}
			p.noPhaseFiles()
		})
	}
}

func TestARefusalLeavesAnExistingStackAndVolumeAlone(t *testing.T) {
	t.Run("a stack of the same name", func(t *testing.T) {
		p := newPair(t)
		p.set("web-app-1\n")
		put(t, filepath.Join(p.dst.folder("web"), "compose.yaml"), "theirs")
		source, target := p.run(p.orders(nil))
		if target.err == nil || target.err.Error() != "A stack named web already runs on server-2." || source.err == nil || source.err.Error() != "A stack named web already runs on server-2. web was not stopped." {
			t.Fatalf("source %q target %q", source.text(), target.text())
		}
		if readFileText(t, filepath.Join(p.dst.folder("web"), "compose.yaml")) != "theirs" || p.tf.called("down") != 0 || p.tf.called(" rm") != 0 {
			t.Fatalf("the existing stack was touched:\n%s", strings.Join(p.tf.calls, "\n"))
		}
		p.sourceUntouched()
	})
	t.Run("a volume a full name: resolves to", func(t *testing.T) {
		p := newPair(t)
		p.tf.config = runConfig(t, p.dst.folder("web"), "nginx:1.27", map[string]any{"name": "shared_data"})
		p.tf.when("volume ls -q", func() (string, error) { return "shared_data\nother\n", nil })
		p.tf.on("volume ls -q --filter", "")
		source, target := p.run(p.orders(nil))
		reason := "A volume named shared_data already exists on server-2."
		if target.err == nil || target.err.Error() != reason || source.err == nil || source.err.Error() != reason+" web was not stopped." {
			t.Fatalf("source %q target %q", source.text(), target.text())
		}
		if p.tf.called("volume rm") != 0 || p.tf.called("down") != 0 || p.tf.called(targetCreate) != 0 {
			t.Fatalf("the existing volume was touched:\n%s", strings.Join(p.tf.calls, "\n"))
		}
		p.sourceUntouched()
		p.targetEmpty()
	})
}

func TestAPeerAddressNotInTheNetworkIsRefused(t *testing.T) {
	p := newPair(t)
	p.peerAddr = "10.88.0.9"
	_, receiving := p.orders(nil)
	got := p.runAlone(receiving)
	if got.err == nil || got.err.Error() != "10.88.0.1 is not server-1's address in the private network." || p.admitted != 0 || exists(p.dst.phasePath("receive-1")) {
		t.Fatalf("%q, admitted %d", got.text(), p.admitted)
	}
	p.src.Peer = func(string) (network.Member, bool) { return network.Member{}, false }
	moving, _ := p.orders(nil)
	message, err := p.src.move(context.Background(), moving, func(string) {})
	if err == nil || err.Error() != "10.88.0.2 is not "+targetNode+"'s address in the private network." || message != "" {
		t.Fatalf("%q %v", message, err)
	}
	p.sourceUntouched()
}

func TestASecondReceiveIsRefusedAndCancelStopsTheFirst(t *testing.T) {
	p := newPair(t)
	_, receiving := p.orders(nil)
	got := make(chan ended, 1)
	go func() { got <- p.runAlone(receiving) }()
	waitFor(t, "the first receive to listen", func() bool { return p.admits() > 0 })
	second := receiving
	second.Name, second.ID = "blog", "receive-2"
	if _, err := p.dst.receive(context.Background(), second, func(string) {}); err == nil || err.Error() != "A move of web already runs on server-2; one move runs at a time." {
		t.Fatalf("the second receive: %v", err)
	}
	if _, err := p.dst.cancel(context.Background(), command("stack", "blog", "cancel", nil), nil); err == nil || err.Error() != "No move of blog runs on server-2." {
		t.Fatalf("cancel of another stack: %v", err)
	}
	if message, err := p.dst.cancel(context.Background(), command("stack", "web", "cancel", nil), nil); err != nil || message != "The move of web is cancelled." {
		t.Fatalf("cancel: %q %v", message, err)
	}
	first := <-got
	if first.err == nil || first.err.Error() != "The move was cancelled." {
		t.Fatalf("the first receive: %q", first.text())
	}
	p.targetEmpty()
	p.noPhaseFiles()
}

func TestCancelBeforeTheStopFailsTheMoveWithTheSourceRunning(t *testing.T) {
	p := newPair(t)
	hold := make(chan struct{})
	p.tf.when(targetCreate, func() (string, error) {
		p.set("web-app-1\n")
		<-hold
		return "", nil
	})
	done := make(chan [2]ended, 1)
	go func() {
		source, target := p.run(p.orders(nil))
		done <- [2]ended{source, target}
	}()
	waitFor(t, "compose create on the target", func() bool { return p.tf.called(targetCreate) > 0 })
	if message, err := p.src.cancel(context.Background(), command("stack", "web", "cancel", nil), nil); err != nil || message != "The move of web is cancelled." {
		t.Fatalf("cancel: %q %v", message, err)
	}
	close(hold)
	got := <-done
	if got[0].err == nil || got[0].err.Error() != "The move was cancelled. web was not stopped." {
		t.Fatalf("source: %q", got[0].text())
	}
	if got[1].err == nil {
		t.Fatalf("target: %q", got[1].text())
	}
	p.sourceUntouched()
	p.targetEmpty()
	if p.tf.called("volume rm -f -- web_data") != 1 || p.tf.called("down --remove-orphans") != 1 {
		t.Fatalf("the target did not wipe what it created:\n%s", strings.Join(p.tf.calls, "\n"))
	}
	p.noPhaseFiles()
}

func TestCancelAfterTheStopSaysTheMoveFinishesOnItsOwn(t *testing.T) {
	p := newPair(t)
	hold := make(chan struct{})
	p.sf.when(sourceStop, func() (string, error) {
		<-hold
		return "", nil
	})
	done := make(chan [2]ended, 1)
	go func() {
		source, target := p.run(p.orders(nil))
		done <- [2]ended{source, target}
	}()
	waitFor(t, "the stop on the source", func() bool { return p.sf.called(sourceStop) > 0 })
	if _, err := p.src.cancel(context.Background(), command("stack", "web", "cancel", nil), nil); err == nil || err.Error() != "web is past its stop; the move finishes or puts it back on its own." {
		t.Fatalf("cancel: %v", err)
	}
	close(hold)
	got := <-done
	if got[0].err != nil || got[1].err != nil {
		t.Fatalf("source %q target %q", got[0].text(), got[1].text())
	}
}

func TestAFailureAfterTheStopStartsTheSourceAgain(t *testing.T) {
	for _, item := range []struct {
		name   string
		setup  func(p *pair)
		source string
	}{
		{"the stop fails", func(p *pair) { p.sf.fail(sourceStop, "cannot stop") },
			"Stop failed: cannot stop. web runs again on server-1."},
		{"the start again fails too", func(p *pair) {
			p.sf.fail(sourceStop, "cannot stop")
			p.sf.fail(sourceStart, "port is taken")
		}, "Stop failed: cannot stop. web did not start again on server-1: start failed: port is taken."},
		{"more data than announced after the stop", func(p *pair) {
			p.sf.when(sourceStop, func() (string, error) {
				put(p.t, filepath.Join(p.data, "late.txt"), strings.Repeat("x", 100))
				return "", nil
			})
		}, "The source sent more bytes than it announced. web runs again on server-1."},
	} {
		t.Run(item.name, func(t *testing.T) {
			p := newPair(t)
			item.setup(p)
			source, target := p.run(p.orders(nil))
			if source.err == nil || source.err.Error() != item.source {
				t.Fatalf("source: %q", source.text())
			}
			if target.err == nil {
				t.Fatalf("target: %q", target.text())
			}
			if restore := p.sf.first("update --restart=unless-stopped -- web-app-1"); restore < 0 || p.sf.first(sourceStart) < restore {
				t.Fatalf("the policies were not restored before the start:\n%s", strings.Join(p.sf.calls, "\n"))
			}
			if p.tf.called(targetUp) != 0 || len(p.puts) != 0 || len(p.drops) != 0 {
				t.Fatal("the target started or the routes moved")
			}
			p.targetEmpty()
			if p.tf.called("volume rm -f -- web_data") != 1 {
				t.Fatalf("the target did not wipe what it created:\n%s", strings.Join(p.tf.calls, "\n"))
			}
			p.noPhaseFiles()
		})
	}
}

func TestAStartThatFailsOnTheTargetIsFailedOnlyAfterDownLeavesNothing(t *testing.T) {
	p := newPair(t)
	p.tf.fail(targetUp, "no space left")
	started := make(chan struct{}, 1)
	p.sf.when(sourceStart, func() (string, error) {
		p.saw("start-target", p.dst, "receive-1")
		p.saw("start-source", p.src, "move-1")
		started <- struct{}{}
		return "", nil
	})
	p.tf.when("volume rm", func() (string, error) {
		select {
		case <-started:
		case <-time.After(10 * time.Second):
		}
		return "", nil
	})
	source, target := p.run(p.orders(nil))
	if source.err == nil || source.err.Error() != "web did not start on server-2 (up failed: no space left), so it was removed there. web runs again on server-1." {
		t.Fatalf("source: %q", source.text())
	}
	if target.err == nil || target.err.Error() != "web did not start here (up failed: no space left) and was removed; server-1 starts it again." {
		t.Fatalf("target: %q", target.text())
	}
	down := p.tf.first("down --remove-orphans")
	if down < p.tf.first(targetUp) || p.tf.first("volume rm -f -- web_data") < down {
		t.Fatalf("order on the target:\n%s", strings.Join(p.tf.calls, "\n"))
	}
	if p.sf.called("update --restart=unless-stopped -- web-app-1") != 1 || p.sf.called(sourceStart) != 1 || len(p.drops) != 0 {
		t.Fatalf("the source did not start again:\n%s", strings.Join(p.sf.calls, "\n"))
	}
	if target, source := p.phaseSeen["start-target"].Phase, p.phaseSeen["start-source"].Phase; target != phaseFailed || source != phaseStopped {
		t.Fatalf("the phases when the source started again: target %q, source %q", target, source)
	}
	p.targetEmpty()
	p.noPhaseFiles()
}

func TestADownThatFailsIsStuckAndTheSourceStaysStopped(t *testing.T) {
	for name, setup := range map[string]func(p *pair){
		"down fails":            func(p *pair) { p.tf.fail("down --remove-orphans", "daemon busy") },
		"down leaves container": func(p *pair) { p.tf.on("down --remove-orphans", "") },
	} {
		t.Run(name, func(t *testing.T) {
			p := newPair(t)
			p.tf.fail(targetUp, "no space left")
			setup(p)
			source, target := p.run(p.orders(nil))
			if source.err == nil || source.err.Error() != "web did not start on server-2 and Krynodes could not take it down there. web stays stopped on server-1; look at server-2 first." {
				t.Fatalf("source: %q", source.text())
			}
			if target.err == nil || target.err.Error() != "web did not start here (up failed: no space left) and Krynodes could not take it down. It stays stopped on server-1; look at it here first." {
				t.Fatalf("target: %q", target.text())
			}
			if p.sf.called(sourceStart) != 0 || p.sf.called("--restart=unless-stopped") != 0 {
				t.Fatal("the source started while the target may still run")
			}
			if p.tf.called("volume rm") != 0 || !exists(p.dst.folder("web")) {
				t.Fatal("a stuck target was wiped")
			}
			p.noPhaseFiles()
		})
	}
}

func TestLostContactAfterCommitKeepsTheSourceStoppedAndTheTargetResumes(t *testing.T) {
	p := newPair(t)
	p.tf.when(targetUp, func() (string, error) {
		p.stopTarget()
		return "killed", errors.New("signal: killed")
	})
	moving, receiving := p.orders(nil)
	source, target := p.run(moving, receiving)
	if source.err == nil || source.err.Error() != "server-2 did not say whether web started. web stays stopped on server-1; look at server-2 before starting it here again." {
		t.Fatalf("source: %q", source.text())
	}
	if !errors.Is(target.err, context.Canceled) {
		t.Fatalf("target: %q", target.text())
	}
	if p.sf.called(sourceStart) != 0 || p.tf.called("down") != 0 {
		t.Fatal("a side acted on lost contact after the commit")
	}
	notes, err := load[phase](p.dst.phasePath("receive-1"))
	if err != nil || notes.Phase != phaseCommitted || notes.Emails[allowHost] == nil {
		t.Fatalf("the target's phase file after its restart: %+v %v", notes, err)
	}
	p.tf.on(targetUp, "")
	message, err := p.dst.Resume(context.Background(), receiving)
	if err != nil || message != "web runs here now, moved from server-1." || len(p.puts) != 1 || !slices.Equal(p.puts[0][allowHost].Emails, []string{"owner@example.test"}) {
		t.Fatalf("resume: %q %v %+v", message, err, p.puts)
	}
	p.noPhaseFiles()
}

func (p *pair) note(e Env, id string, notes phase) {
	p.t.Helper()
	if err := e.enter(id, &notes, notes.Phase); err != nil {
		p.t.Fatal(err)
	}
}

func TestResumeFollowsThePhaseTable(t *testing.T) {
	stopped := map[string]string{"web-app-1": "on-failure:3"}
	for _, item := range []struct {
		name    string
		side    string
		notes   phase
		setup   func(p *pair)
		message string
		failure string
		check   func(p *pair)
	}{
		{name: "source copying", side: "move", notes: phase{Phase: phaseCopying, Peer: "server-2"},
			failure: "The agent restarted during the move. web runs again on server-1.",
			check:   func(p *pair) { p.sourceUntouched() }},
		{name: "source with no notes", side: "move", notes: phase{},
			failure: "The agent restarted during the move. web runs again on server-1.",
			check:   func(p *pair) { p.sourceUntouched() }},
		{name: "source crashed between stopping and stopped", side: "move", notes: phase{Phase: phaseStopping, Peer: "server-2", Policies: stopped},
			failure: "The agent restarted during the move. web runs again on server-1.",
			check: func(p *pair) {
				if restore := p.sf.first("update --restart=on-failure:3 -- web-app-1"); restore < 0 || p.sf.first(sourceStart) < restore {
					p.t.Fatalf("calls:\n%s", strings.Join(p.sf.calls, "\n"))
				}
			}},
		{name: "source stopped and the start fails", side: "move", notes: phase{Phase: phaseStopped, Peer: "server-2", Policies: stopped},
			setup:   func(p *pair) { p.sf.fail(sourceStart, "port is taken") },
			failure: "The agent restarted during the move. web did not start again on server-1: start failed: port is taken."},
		{name: "source committing", side: "move", notes: phase{Phase: phaseCommitting, Peer: "server-2", Policies: stopped},
			failure: "server-2 did not say whether web started. web stays stopped on server-1; look at server-2 before starting it here again.",
			check:   func(p *pair) { p.sourceUntouched() }},
		{name: "source handed", side: "move", notes: phase{Phase: phaseHanded, Peer: "server-2", Policies: stopped},
			setup:   func(p *pair) { p.dropErr = errors.New("cloudflared is down") },
			message: "web runs on server-2 now. It stays stopped on server-1 and will not start by itself; delete it there when you are sure. Its old web routes on server-1 could not be removed; they lead nowhere now.",
			check: func(p *pair) {
				p.sourceUntouched()
				if len(p.drops) != 1 {
					p.t.Fatalf("drops %v", p.drops)
				}
			}},
		{name: "target listening", side: "receive", notes: phase{Phase: phaseListening, Peer: "server-1"},
			failure: "The agent restarted during the move. Nothing of web had arrived here."},
		{name: "target created", side: "receive", notes: phase{Phase: phaseCreated, Peer: "server-1", Volumes: []string{"web_data"}},
			setup: func(p *pair) {
				managed(p.t, p.dst, saving("full", ""))
				p.set("web-app-1\n")
			},
			failure: "The agent restarted during the move. What had arrived of web was removed here.",
			check: func(p *pair) {
				if exists(p.dst.folder("web")) || p.tf.called("volume rm -f -- web_data") != 1 || p.tf.called("down --remove-orphans") != 1 {
					p.t.Fatalf("not wiped:\n%s", strings.Join(p.tf.calls, "\n"))
				}
			}},
		{name: "target committed and up fails again", side: "receive", notes: phase{Phase: phaseCommitted, Peer: "server-1", Volumes: []string{"web_data"}},
			setup: func(p *pair) {
				managed(p.t, p.dst, saving("full", ""))
				p.set("web-app-1\n")
				p.tf.fail(targetUp, "no space left")
			},
			failure: "web did not start here (up failed: no space left) and was removed. Start it again on server-1.",
			check: func(p *pair) {
				if exists(p.dst.folder("web")) || p.tf.called("volume rm -f -- web_data") != 1 {
					p.t.Fatalf("not wiped:\n%s", strings.Join(p.tf.calls, "\n"))
				}
			}},
		{name: "target committed and down fails", side: "receive", notes: phase{Phase: phaseCommitted, Peer: "server-1", Volumes: []string{"web_data"}},
			setup: func(p *pair) {
				managed(p.t, p.dst, saving("full", ""))
				p.tf.fail(targetUp, "no space left")
				p.tf.fail("down --remove-orphans", "daemon busy")
			},
			failure: "web did not start here (up failed: no space left) and Krynodes could not take it down. It stays stopped on server-1; look at it here first.",
			check: func(p *pair) {
				if !exists(p.dst.folder("web")) || p.tf.called("volume rm") != 0 {
					p.t.Fatal("a stuck target was wiped")
				}
			}},
		{name: "target created and down fails", side: "receive", notes: phase{Phase: phaseCreated, Peer: "server-1", Volumes: []string{"web_data"}},
			setup: func(p *pair) {
				managed(p.t, p.dst, saving("full", ""))
				p.set("web-app-1\n")
				p.tf.fail("down --remove-orphans", "daemon busy")
			},
			failure: "The agent restarted during the move. Not all of what had arrived of web could be removed here (down failed: daemon busy).",
			check: func(p *pair) {
				if !exists(p.dst.folder("web")) || p.tf.called("volume rm") != 0 {
					p.t.Fatal("the folder or the volumes went while containers still held them")
				}
			}},
		{name: "target failed", side: "receive", notes: phase{Phase: phaseFailed, Peer: "server-1", Reason: "up failed: no space left"},
			failure: "web did not start here (up failed: no space left) and was removed. Start it again on server-1."},
		{name: "target stuck", side: "receive", notes: phase{Phase: phaseStuck, Peer: "server-1", Reason: "up failed: no space left"},
			failure: "web did not start here (up failed: no space left) and Krynodes could not take it down. It stays stopped on server-1; look at it here first."},
	} {
		t.Run(item.name, func(t *testing.T) {
			p := newPair(t)
			moving, receiving := p.orders(nil)
			e, cmd := p.src, moving
			if item.side == "receive" {
				e, cmd = p.dst, receiving
			}
			if item.notes.Phase != "" {
				item.notes.Stack = "web"
				p.note(e, cmd.ID, item.notes)
			}
			if item.setup != nil {
				item.setup(p)
			}
			p.sf.reset()
			message, err := e.Resume(context.Background(), cmd)
			got := ended{message, err}
			if item.failure != "" && (err == nil || err.Error() != item.failure) || item.message != "" && (err != nil || message != item.message) {
				t.Fatalf("got %q", got.text())
			}
			if item.check != nil {
				item.check(p)
			}
			if exists(e.phasePath(cmd.ID)) {
				t.Fatal("the phase file is still there")
			}
		})
	}
}

func TestUnreadableNotesOnTheSourceSayTheStackMayBeStopped(t *testing.T) {
	p := newPair(t)
	moving, receiving := p.orders(nil)
	for _, item := range []struct {
		e    Env
		cmd  trust.Command
		tail string
	}{
		{p.src, moving, ". web may be stopped with its restart policies cleared; look at it on server-1."},
		{p.dst, receiving, "."},
	} {
		put(t, item.e.phasePath(item.cmd.ID), "not json")
		_, err := item.e.Resume(context.Background(), item.cmd)
		if err == nil || !strings.HasPrefix(err.Error(), restarted+" Its notes cannot be read: ") || !strings.HasSuffix(err.Error(), item.tail) || item.cmd.Action == "receive" && strings.Contains(err.Error(), "may be stopped") {
			t.Fatalf("%s: %v", item.cmd.Action, err)
		}
	}
}

func TestASymlinkArrivingWhereABindLiesIsRefusedBeforeTheCommit(t *testing.T) {
	p := newPair(t, "files", "files/sub")
	outside := t.TempDir()
	put(t, filepath.Join(outside, "key"), "secret")
	p.sf.when(sourceStop, func() (string, error) {
		sub := filepath.Join(p.dir, "files", "sub")
		if err := os.RemoveAll(sub); err != nil {
			return "", err
		}
		return "", os.Symlink(outside, sub)
	})
	probe := filepath.Join(t.TempDir(), "probe")
	if err := os.Symlink(outside, probe); err != nil {
		t.Skipf("symlinks cannot be made here: %v", err)
	}
	source, target := p.run(p.orders(nil))
	path := filepath.Join(p.dst.folder("web"), "files", "sub")
	if want := "web uses " + path + " from outside its folder, so it cannot move."; target.err == nil || target.err.Error() != want || source.err == nil || source.err.Error() != want+" web runs again on server-1." {
		t.Fatalf("source %q target %q", source.text(), target.text())
	}
	if p.tf.called(targetUp) != 0 || p.sf.called(sourceStart) != 1 {
		t.Fatal("the target started or the source did not")
	}
	p.targetEmpty()
}

func TestProgressLinesPassTheGuardByPrefix(t *testing.T) {
	e := testEnv(t, newFake())
	var passed []string
	handle := e.guarded(func(_ context.Context, _ trust.Command, progress func(string)) (string, error) {
		for _, line := range []string{"Copying 1.2 GB of 3.4 GB", "Stopping", "Checking changes", "Copying changes", "Checking", "Starting on server-2", "a stray line"} {
			progress(line)
		}
		return "", nil
	})
	if _, err := handle(context.Background(), command("stack", "web", "cancel", nil), func(line string) { passed = append(passed, line) }); err != nil {
		t.Fatal(err)
	}
	if len(passed) != 6 || slices.Contains(passed, "a stray line") {
		t.Fatalf("passed %v", passed)
	}
	for n, want := range map[int64]string{0: "0 B", 999: "999 B", 1000: "1.0 kB", 1_234_567_890: "1.2 GB", 999_990_000: "1.0 GB"} {
		if got := size(n); got != want {
			t.Errorf("size(%d) = %q, want %q", n, got, want)
		}
	}
}

func (p *pair) hostile(sent plan) (ended, move.Frame) {
	p.t.Helper()
	_, receiving := p.orders(nil)
	got := make(chan ended, 1)
	go func() { got <- p.runAlone(receiving) }()
	waitFor(p.t, "the target to listen", func() bool { return p.admits() > 0 })
	conn, err := dial(p.t.Context(), netip.Addr{}, netip.Addr{}, move.MovePort, []byte(sealed[moveSecret]))
	if err != nil {
		p.t.Fatal(err)
	}
	defer conn.Close()
	body, _ := json.Marshal(sent)
	if err := conn.WriteFrame(move.Frame{Op: move.OpPlan, Size: int64(len(body))}, bytes.NewReader(body)); err != nil {
		p.t.Fatal(err)
	}
	answered, err := answer(conn)
	if err != nil {
		p.t.Fatal(err)
	}
	conn.Close()
	return <-got, answered
}

func TestAPlanBeyondWhatAMoveTakesIsRefusedBeforeAnything(t *testing.T) {
	for name, sent := range map[string]plan{
		"bytes that overflow one and a half times": {Bytes: 7_000_000_000_000_000_000},
		"bytes just over the cap":                  {Bytes: maxMoveBytes + 1},
		"files over the cap":                       {Files: maxMoveFiles + 1},
	} {
		t.Run(name, func(t *testing.T) {
			p := newPair(t)
			target, answered := p.hostile(sent)
			want := "server-1 announced more than a move takes, 1.1 PB or 4294967296 files."
			if target.err == nil || target.err.Error() != want || answered.Op != move.OpRefuse || answered.Text != want {
				t.Fatalf("target %q, answer %+v", target.text(), answered)
			}
			if exists(p.dst.folder("web")) || p.tf.called("df") != 0 || p.tf.called("docker pull") != 0 {
				t.Fatalf("the target acted:\n%s", strings.Join(p.tf.calls, "\n"))
			}
			p.noPhaseFiles()
		})
	}
}

func TestAStoppedAgentDuringAReceiveLeavesTheWipeToResume(t *testing.T) {
	p := newPair(t)
	p.tf.when(targetCreate, func() (string, error) {
		p.set("web-app-1\n")
		p.stopTarget()
		return "", nil
	})
	moving, receiving := p.orders(nil)
	source, target := p.run(moving, receiving)
	if source.err == nil || !errors.Is(target.err, context.Canceled) {
		t.Fatalf("source %q, target %q", source.text(), target.text())
	}
	p.sourceUntouched()
	if !exists(p.dst.folder("web")) || p.tf.called("down --remove-orphans") != 0 || p.tf.called("volume rm") != 0 {
		t.Fatalf("the target wiped with a cancelled context:\n%s", strings.Join(p.tf.calls, "\n"))
	}
	notes, err := load[phase](p.dst.phasePath("receive-1"))
	if err != nil || notes.Phase != phaseCreated || !slices.Equal(notes.Volumes, []string{"web_data"}) {
		t.Fatalf("the phase file after the shutdown: %+v %v", notes, err)
	}
	message, err := p.dst.Resume(context.Background(), receiving)
	if err == nil || err.Error() != "The agent restarted during the move. What had arrived of web was removed here." || message != "" {
		t.Fatalf("resume: %q %v", message, err)
	}
	if exists(p.dst.folder("web")) || p.tf.called("down --remove-orphans") != 1 || p.tf.called("volume rm -f -- web_data") != 1 {
		t.Fatalf("resume did not finish the wipe:\n%s", strings.Join(p.tf.calls, "\n"))
	}
	p.noPhaseFiles()
}

func TestASlowDownAfterAFailedStartKeepsTheSourceListening(t *testing.T) {
	was := move.IdleLimit
	move.IdleLimit = time.Second
	t.Cleanup(func() { move.IdleLimit = was })
	p := newPair(t)
	p.tf.fail(targetUp, "no space left")
	p.tf.when("down --remove-orphans", func() (string, error) {
		time.Sleep(3 * time.Second)
		p.set("")
		return "", nil
	})
	source, target := p.run(p.orders(nil))
	if source.err == nil || source.err.Error() != "web did not start on server-2 (up failed: no space left), so it was removed there. web runs again on server-1." {
		t.Fatalf("source: %q", source.text())
	}
	if target.err == nil || target.err.Error() != "web did not start here (up failed: no space left) and was removed; server-1 starts it again." {
		t.Fatalf("target: %q", target.text())
	}
	p.noPhaseFiles()
}

func failPhases(t *testing.T, names ...string) {
	t.Helper()
	was := writePhase
	t.Cleanup(func() { writePhase = was })
	writePhase = func(path string, data []byte, mode os.FileMode) error {
		var got phase
		if json.Unmarshal(data, &got) == nil && slices.Contains(names, got.Phase) {
			return errors.New("disk is full")
		}
		return was(path, data, mode)
	}
}

func TestAPhaseThatCannotBeNotedAtTheCommitNeverRunsTwoCopies(t *testing.T) {
	t.Run("committed fails and failed is noted", func(t *testing.T) {
		p := newPair(t)
		failPhases(t, phaseCommitted)
		source, target := p.run(p.orders(nil))
		if source.err == nil || source.err.Error() != "web did not start on server-2 (Disk is full), so it was removed there. web runs again on server-1." {
			t.Fatalf("source: %q", source.text())
		}
		if target.err == nil || target.err.Error() != "web did not start here (Disk is full) and was removed; server-1 starts it again." {
			t.Fatalf("target: %q", target.text())
		}
		if p.tf.called(targetUp) != 0 || p.sf.called(sourceStart) != 1 {
			t.Fatalf("calls:\n%s\n%s", strings.Join(p.tf.calls, "\n"), strings.Join(p.sf.calls, "\n"))
		}
		p.targetEmpty()
		p.noPhaseFiles()
	})
	t.Run("neither can be noted", func(t *testing.T) {
		p := newPair(t)
		failPhases(t, phaseCommitted, phaseFailed)
		source, target := p.run(p.orders(nil))
		if source.err == nil || source.err.Error() != "web did not start on server-2 and Krynodes could not take it down there. web stays stopped on server-1; look at server-2 first." {
			t.Fatalf("source: %q", source.text())
		}
		if target.err == nil || target.err.Error() != "web could not note its progress here (Disk is full). It stays stopped on server-1; look at it here first." {
			t.Fatalf("target: %q", target.text())
		}
		if p.tf.called(targetUp) != 0 || p.sf.called(sourceStart) != 0 || !exists(p.dst.folder("web")) {
			t.Fatal("a side acted while the target could not note its phase")
		}
	})
}

func TestAVolumeMadeDuringThePullIsRefusedAndKept(t *testing.T) {
	p := newPair(t)
	p.tf.when("docker pull", func() (string, error) {
		p.tf.on("volume ls", "web_data\n")
		return "", nil
	})
	source, target := p.run(p.orders(nil))
	want := "A volume named web_data already exists on server-2."
	if target.err == nil || target.err.Error() != want || source.err == nil || source.err.Error() != want+" web was not stopped." {
		t.Fatalf("source %q, target %q", source.text(), target.text())
	}
	if p.tf.called(targetCreate) != 0 || p.tf.called("volume rm") != 0 {
		t.Fatalf("the target took over or removed a volume it did not make:\n%s", strings.Join(p.tf.calls, "\n"))
	}
	p.sourceUntouched()
	p.noPhaseFiles()
}

func TestAResumeThatStartedForgetsTheMoveEvenWhenStopped(t *testing.T) {
	p := newPair(t)
	_, receiving := p.orders(nil)
	managed(t, p.dst, saving("full", ""))
	p.note(p.dst, receiving.ID, phase{Phase: phaseCommitted, Stack: "web", Peer: "server-1", Volumes: []string{"web_data"}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	put := p.dst.Web.Put
	p.dst.Web.Put = func(ctx context.Context, tunnel, account string, credentials []byte, entries map[string]Route) error {
		cancel()
		return put(ctx, tunnel, account, credentials, entries)
	}
	message, err := p.dst.Resume(ctx, receiving)
	if err != nil || message != "web runs here now, moved from server-1." {
		t.Fatalf("resume: %q %v", message, err)
	}
	p.noPhaseFiles()
}

func TestRoomCountsABlockForEveryFile(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	e.Server = "server-2"
	f.on("info --format", "/var/lib/docker\n")
	f.on("df -B1", "Avail Inodes IAvail\n30000 1000000 900000\n900000000000 0 0\n")
	if err := e.room(context.Background(), "web", 10, 4); err != nil {
		t.Fatalf("10 bytes in 4 files: %v", err)
	}
	err := e.room(context.Background(), "web", 10, 5)
	if err == nil || err.Error() != "server-2 has 30.0 kB free, and web needs 30.7 kB, one and a half times its data." {
		t.Fatalf("10 bytes in 5 files: %v", err)
	}
}

func TestRoomSkipsTheInodesOnlyWhenTheFileSystemHasNone(t *testing.T) {
	for total, want := range map[string]string{
		"0":       "",
		"-":       "",
		"1000000": "server-2 has room for 1 more files, and web needs 5.",
		"x":       "df failed: Avail Inodes IAvail",
		"":        "df failed: Avail Inodes IAvail",
	} {
		f := newFake()
		e := testEnv(t, f)
		e.Server = "server-2"
		f.on("info --format", "/var/lib/docker\n")
		f.on("df -B1", "Avail Inodes IAvail\n900000000000 1000000 900000\n900000000000 "+total+" 1\n")
		err := e.room(context.Background(), "web", 10, 4)
		if want == "" && err != nil || want != "" && (err == nil || !strings.HasPrefix(err.Error(), want)) {
			t.Errorf("a total of %q: %v", total, err)
		}
	}
}
