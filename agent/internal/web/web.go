package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Kleavox/krynodes/agent/internal/argcheck"
	"github.com/Kleavox/krynodes/agent/internal/daemon"
	"github.com/Kleavox/krynodes/agent/internal/docker"
	"github.com/Kleavox/krynodes/agent/internal/safefile"
	"github.com/Kleavox/krynodes/agent/internal/stacks"
	"github.com/Kleavox/krynodes/agent/internal/trust"
)

const (
	Image         = "cloudflare/cloudflared:2026.11.2@sha256:55c7e3e8d89d5e8d20b75a82f3602cbf98e06db406e73e282073cfdc5a9a3af6"
	tunnelName    = "krynodes-tunnel"
	gateName      = "krynodes-gate"
	edgeNetwork   = "krynodes-edge"
	edgeBridge    = "krc-edge"
	bridgeOption  = "com.docker.network.bridge.name"
	edgeFormat    = "{{.Driver}}\t{{index .Options \"com.docker.network.bridge.name\"}}\t{{range .IPAM.Config}}{{.Subnet}} {{end}}"
	offHost       = "kry-off.invalid"
	gateLabel     = "krynodes.gate"
	configLabel   = "krynodes.config"
	runAs         = "65532:65532"
	inspectFormat = "{{.State.Running}}\t{{.State.StartedAt}}\t{{index .Config.Labels \"krynodes.gate\"}}\t{{index .Config.Labels \"krynodes.config\"}}\t{{.HostConfig.NetworkMode}}\t{{json .NetworkSettings.Networks}}"
	stateFile     = "addresses.json"
	liveDir       = "cloudflared"
	nextDir       = "cloudflared.next"
	oldDir        = "cloudflared.old"
	stepTimeout   = time.Minute
	pullTimeout   = 10 * time.Minute
	minSecret     = 32
	maxLogged     = 1500
	asWere        = "; the web addresses are as they were."
	asDown        = "; the web addresses are down for now, and Krynodes keeps trying to start them again."
)

var (
	pollEvery     = time.Second
	mu            sync.Mutex
	errNoOpen     = errors.New("the credentials sent do not open on this server.")
	errOther      = errors.New("the credentials sent are for another tunnel.")
	errNoSecret   = errors.New("the credentials sent carry no usable tunnel secret.")
	errRefused    = errors.New("cloudflared refused the new settings" + asWere)
	errWritten    = errors.New("the new settings could not be written" + asWere)
	errTunnelDown = errors.New("cloudflared did not start" + asWere)
	errGateDown   = errors.New("the gate did not start" + asWere)
	errGuard      = errors.New("the firewall guard for Krynodes' own network could not be put in place" + asWere)
	errEdge       = errors.New("Krynodes' own network krynodes-edge could not be made" + asWere)
	errEdgeOther  = errors.New("a network named krynodes-edge is on this server but Krynodes did not make it; remove it with: sudo docker network rm krynodes-edge" + asWere)
	offManagement = []string{"--management-hostname", offHost, "--management-diagnostics=false"}
	limits        = []string{"--log-driver", "local", "--log-opt", "max-size=1m", "--log-opt", "max-file=3", "--memory", "256m", "--pids-limit", "256"}
)

type Own struct {
	Stack     func(name string) bool
	Container func(ctx context.Context, project, service string) (string, error)
}

type Env struct {
	Run        docker.Runner
	State      string
	Executable string
	Unseal     func(string) ([]byte, error)
	Stacks     Own
	Now        func() time.Time
	Wait       time.Duration
	Name       func() string
	Guard      func(context.Context) error
}

type container struct {
	running  bool
	started  time.Time
	label    string
	config   string
	mode     string
	networks map[string]string
	ips      map[string]string
}

func Handlers(e Env) map[string]daemon.Handler {
	return map[string]daemon.Handler{"web/open": e.guarded(e.open), "web/close": e.guarded(e.close)}
}

func Remove(ctx context.Context, run docker.Runner, state string) []string {
	e := Env{Run: run, State: state}
	e.teardown(ctx)
	var problems []string
	left, err := e.left(ctx)
	if err != nil && !errors.Is(err, exec.ErrNotFound) {
		problems = append(problems, "Docker did not answer, so krynodes-gate and krynodes-tunnel may still run; remove them with: sudo docker rm -f krynodes-gate krynodes-tunnel")
	}
	for _, name := range left {
		problems = append(problems, fmt.Sprintf("%s still runs; remove it with: sudo docker rm -f %s", name, name))
	}
	if err := e.forget(); err != nil {
		problems = append(problems, fmt.Sprintf("remove %s: %v", e.web(), err))
	}
	return problems
}

func (e Env) guarded(handle func(context.Context, trust.Command) (string, error)) daemon.Handler {
	return func(ctx context.Context, cmd trust.Command, _ func(string)) (string, error) {
		switch {
		case !argcheck.Host(cmd.Name):
			return "", fmt.Errorf("%s is not a web address this server can serve.", cmd.Name)
		case !ArgsValid(cmd.Action, cmd.Args):
			return "", fmt.Errorf("web %s came with arguments this server does not take.", cmd.Action)
		}
		mu.Lock()
		defer mu.Unlock()
		e.settle(ctx)
		return handle(ctx, cmd)
	}
}

func (e Env) server() string {
	if e.Name != nil {
		if name := e.Name(); name != "" {
			return name
		}
	}
	return "this server"
}

func (e Env) web(name ...string) string {
	return filepath.Join(append([]string{e.State, "web"}, name...)...)
}

func (e Env) docker(ctx context.Context, timeout time.Duration, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	output, _, err := e.Run(ctx, "docker", args...)
	return output, err
}

func (e Env) logged(step string, output []byte, err error) {
	text := strings.TrimSpace(strings.ToValidUTF8(string(output), ""))
	if len(text) > maxLogged {
		text = text[len(text)-maxLogged:]
	}
	log.Printf("web: %s: %v %s", step, err, text)
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func (e Env) settle(ctx context.Context) {
	live, old, next := e.web(liveDir), e.web(oldDir), e.web(nextDir)
	wipe(next)
	if !exists(live) && !exists(old) {
		return
	}
	s, err := load(e.web(stateFile))
	if err != nil {
		e.logged("read the web addresses", nil, err)
		return
	}
	if len(s.Addresses) == 0 {
		if err := e.forget(); err != nil {
			e.logged("remove the web state", nil, err)
		}
		return
	}
	config, gate, err := render(s)
	matches := func(dir string) bool {
		tunnel, tunnelErr := safefile.Read(filepath.Join(dir, "config.yml"), maxState)
		gated, gateErr := safefile.Read(filepath.Join(dir, "gate.json"), maxState)
		return err == nil && tunnelErr == nil && gateErr == nil && bytes.Equal(tunnel, config) && bytes.Equal(gated, gate)
	}
	switch {
	case matches(live):
		wipe(old)
		return
	case matches(old):
		wipe(live)
		if os.Rename(old, live) == nil {
			return
		}
	case err == nil:
		for _, dir := range []string{live, old} {
			raw, readErr := safefile.Read(filepath.Join(dir, "credentials.json"), maxState)
			if readErr != nil {
				continue
			}
			credentials, wrong := checked(raw, s.Tunnel, s.Account)
			if wrong != nil || build(next, config, gate, credentials) != nil {
				wipe(next)
				continue
			}
			wipe(live)
			wipe(old)
			if os.Rename(next, live) == nil {
				log.Print("web: the settings did not match the web addresses, so they were written again from them")
				return
			}
			break
		}
	}
	for _, dir := range []string{next, live, old} {
		wipe(dir)
	}
	e.drop(ctx)
	log.Print("web: the settings on this server do not match its web addresses and cannot be written again, so cloudflared is stopped")
}

func (e Env) forget() error {
	for _, dir := range []string{liveDir, nextDir, oldDir} {
		wipe(e.web(dir))
	}
	return os.RemoveAll(e.web())
}

type Wanted = stacks.Route

func (e Env) open(ctx context.Context, cmd trust.Command) (string, error) {
	host, args := cmd.Name, cmd.Args
	plain, err := e.Unseal(args["credentials"])
	if err != nil {
		return "", errNoOpen
	}
	port, _ := strconv.Atoi(args["port"])
	entry := Wanted{Project: args["project"], Service: args["service"], Port: port, Mode: args["mode"], Team: args["team"], Aud: args["aud"], Emails: strings.Split(args["emails"], ",")}
	if err := e.put(ctx, args["tunnel"], args["account"], plain, map[string]Wanted{host: entry}); err != nil {
		return "", err
	}
	return host + " is open.", nil
}

func (e Env) Put(ctx context.Context, tunnel, account string, credentials []byte, entries map[string]Wanted) error {
	mu.Lock()
	defer mu.Unlock()
	e.settle(ctx)
	return e.put(ctx, tunnel, account, credentials, entries)
}

func (e Env) put(ctx context.Context, tunnel, account string, plain []byte, entries map[string]Wanted) error {
	resolved := map[string]address{}
	for _, host := range slices.Sorted(maps.Keys(entries)) {
		entry, err := e.resolve(ctx, entries[host])
		if err != nil {
			return err
		}
		resolved[host] = entry
	}
	credentials, err := checked(plain, tunnel, account)
	if err != nil {
		return err
	}
	old, err := load(e.web(stateFile))
	if err != nil {
		return fmt.Errorf("the web addresses on %s cannot be read.", e.server())
	}
	kept := old.Addresses
	if old.Tunnel != "" && old.Tunnel != tunnel {
		kept = map[string]address{}
	}
	next := state{Tunnel: tunnel, Account: account, Addresses: maps.Clone(kept)}
	maps.Copy(next.Addresses, resolved)
	return e.change(ctx, old, next, credentials, false)
}

func (e Env) resolve(ctx context.Context, wanted Wanted) (address, error) {
	project, service := wanted.Project, wanted.Service
	if e.Stacks.Stack == nil || !e.Stacks.Stack(project) {
		return address{}, fmt.Errorf("%s is not a stack Krynodes runs here.", project)
	}
	name, err := e.Stacks.Container(ctx, project, service)
	if err != nil {
		return address{}, err
	}
	found, err := e.inspect(ctx, name)
	if name == "" || err != nil || !found.running {
		return address{}, fmt.Errorf("%s of %s is not running.", service, project)
	}
	bridges := slices.Sorted(maps.Keys(found.bridges()))
	if len(bridges) == 0 {
		return address{}, fmt.Errorf("%s is on the server's own network; give it a bridge network for a web address.", service)
	}
	network := bridges[0]
	if found.ips[network] == "" {
		return address{}, fmt.Errorf("%s has no address on %s yet; try again when it runs.", service, network)
	}
	entry := address{Project: project, Service: service, Container: name, Network: network, IP: found.ips[network], Port: wanted.Port, Mode: wanted.Mode}
	if entry.Mode == "allow" {
		entry.Team, entry.Aud, entry.Emails = wanted.Team, wanted.Aud, wanted.Emails
	}
	return entry, nil
}

func (e Env) Emails(project string) map[string][]string {
	mu.Lock()
	defer mu.Unlock()
	s, err := load(e.web(stateFile))
	if err != nil {
		e.logged("read the web addresses", nil, err)
	}
	found := map[string][]string{}
	for host, entry := range s.Addresses {
		if entry.Project == project && len(entry.Emails) > 0 {
			found[host] = slices.Clone(entry.Emails)
		}
	}
	return found
}

func (e Env) Hosts(project string) []string {
	mu.Lock()
	defer mu.Unlock()
	s, err := load(e.web(stateFile))
	if err != nil {
		e.logged("read the web addresses", nil, err)
	}
	var found []string
	for _, host := range slices.Sorted(maps.Keys(s.Addresses)) {
		if s.Addresses[host].Project == project {
			found = append(found, host)
		}
	}
	return found
}

func checked(plain []byte, tunnel, account string) ([]byte, error) {
	var found struct {
		AccountTag   string
		TunnelID     string
		TunnelSecret string
	}
	if json.Unmarshal(plain, &found) != nil {
		return nil, errNoSecret
	}
	if found.TunnelID != tunnel || found.AccountTag != account {
		return nil, errOther
	}
	if secret, err := base64.StdEncoding.DecodeString(found.TunnelSecret); err != nil || len(secret) < minSecret {
		return nil, errNoSecret
	}
	return json.Marshal(found)
}

func (e Env) close(ctx context.Context, cmd trust.Command) (string, error) {
	host := cmd.Name
	old, err := load(e.web(stateFile))
	if err != nil {
		return "", fmt.Errorf("the web addresses on %s cannot be read.", e.server())
	}
	if _, found := old.Addresses[host]; !found {
		return host + " was already closed.", nil
	}
	if err := e.shut(ctx, []string{host}); err != nil {
		return "", err
	}
	return host + " is closed.", nil
}

func (e Env) Drop(ctx context.Context, hosts []string) error {
	mu.Lock()
	defer mu.Unlock()
	e.settle(ctx)
	return e.shut(ctx, hosts)
}

func (e Env) shut(ctx context.Context, hosts []string) error {
	old, err := load(e.web(stateFile))
	if err != nil {
		return fmt.Errorf("the web addresses on %s cannot be read.", e.server())
	}
	next := state{Tunnel: old.Tunnel, Account: old.Account, Addresses: maps.Clone(old.Addresses)}
	var gone []string
	for _, host := range hosts {
		if _, found := next.Addresses[host]; found {
			delete(next.Addresses, host)
			gone = append(gone, host)
		}
	}
	if len(gone) == 0 {
		return nil
	}
	named := strings.Join(gone, ", ")
	if len(next.Addresses) == 0 {
		if err := os.Remove(e.web(stateFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			e.logged("remove the web addresses", nil, err)
			return fmt.Errorf("the web addresses on %s cannot be changed, so %s stays open.", e.server(), named)
		}
		e.teardown(ctx)
		if left, err := e.left(ctx); err != nil || len(left) > 0 {
			return fmt.Errorf("Docker did not remove cloudflared yet, so %s may still answer; Krynodes keeps trying.", named)
		}
		if err := e.forget(); err != nil {
			e.logged("remove the web state", nil, err)
		}
		return nil
	}
	credentials, err := safefile.Read(e.web(liveDir, "credentials.json"), maxState)
	if err != nil {
		return errors.New("the tunnel credentials on this server cannot be read" + asWere)
	}
	return e.change(ctx, old, next, credentials, true)
}

func (e Env) change(ctx context.Context, old, next state, credentials []byte, closing bool) error {
	edge, err := e.edge(ctx, closing)
	if err != nil {
		return err
	}
	next.Edge = edge
	config, gate, err := render(next)
	if err != nil {
		return err
	}
	if err := build(e.web(nextDir), config, gate, credentials); err != nil {
		wipe(e.web(nextDir))
		e.logged("write the settings", nil, err)
		return errWritten
	}
	if !e.valid(ctx) {
		wipe(e.web(nextDir))
		return errRefused
	}
	live, previous := e.web(liveDir), e.web(oldDir)
	had := exists(live)
	keepTunnel := had && old.Edge == next.Edge && e.tunnelRuns(ctx, config)
	if had {
		if err := os.Rename(live, previous); err != nil {
			wipe(e.web(nextDir))
			e.logged("keep the settings", nil, err)
			return errWritten
		}
	}
	if err := os.Rename(e.web(nextDir), live); err != nil {
		e.logged("swap the settings", nil, err)
		return e.restore(context.WithoutCancel(ctx), old, had, errWritten)
	}
	since := strconv.FormatInt(e.Now().Unix(), 10)
	var failure error
	if keepTunnel {
		e.docker(ctx, stepTimeout, "rm", "-f", gateName)
		failure = e.runGate(ctx, ids(e.wanted(ctx, next)))
	} else {
		failure = e.launch(ctx, ids(e.wanted(ctx, next)))
	}
	if failure == nil {
		failure = e.ready(ctx, since, !keepTunnel)
	}
	if failure == nil {
		if err := save(e.web(stateFile), next); err != nil {
			e.logged("note the addresses", nil, err)
			failure = errWritten
		}
	}
	if failure != nil {
		return e.restore(context.WithoutCancel(ctx), old, had, failure)
	}
	wipe(previous)
	return nil
}

func (e Env) restore(ctx context.Context, old state, had bool, failure error) error {
	e.drop(ctx)
	if len(old.Addresses) == 0 {
		e.teardown(ctx)
		if err := e.forget(); err != nil {
			e.logged("remove the web state", nil, err)
		}
		return failure
	}
	wipe(e.web(liveDir))
	down := errors.New(strings.TrimSuffix(failure.Error(), asWere) + asDown)
	if !had {
		return down
	}
	if err := os.Rename(e.web(oldDir), e.web(liveDir)); err != nil {
		e.logged("put the settings back", nil, err)
		return down
	}
	if err := e.launch(ctx, ids(e.wanted(ctx, old))); err != nil {
		e.logged("start the previous settings", nil, err)
		return down
	}
	return failure
}

func (e Env) valid(ctx context.Context) bool {
	output, err := e.docker(ctx, pullTimeout, "run", "--rm", "--network", "none", "--mount", bind(e.web(nextDir), "/etc/cloudflared"), Image,
		"tunnel", "--config", "/etc/cloudflared/config.yml", "ingress", "validate")
	if err == nil && slices.Contains(strings.Fields(string(output)), "OK") {
		return true
	}
	e.logged("cloudflared ingress validate", output, err)
	return false
}

func (e Env) drop(ctx context.Context) {
	for _, name := range []string{gateName, tunnelName} {
		e.docker(ctx, stepTimeout, "rm", "-f", name)
	}
}

func (e Env) teardown(ctx context.Context) {
	e.drop(ctx)
	e.docker(ctx, stepTimeout, "network", "rm", edgeNetwork)
}

func (e Env) edge(ctx context.Context, closing bool) (string, error) {
	var unguarded error
	if e.Guard == nil {
		unguarded = errGuard
	} else if err := e.Guard(ctx); err != nil {
		e.logged("guard Krynodes' own network", nil, err)
		unguarded = errGuard
		if errors.Is(err, stacks.ErrNftables) {
			unguarded = stacks.ErrNftables
		}
	}
	if unguarded != nil && !closing {
		return "", unguarded
	}
	output, err := e.docker(ctx, stepTimeout, "network", "inspect", "--format", edgeFormat, edgeNetwork)
	if err != nil {
		if unguarded != nil {
			return "", unguarded
		}
		if made, err := e.docker(ctx, stepTimeout, "network", "create", "--driver", "bridge", "-o", bridgeOption+"="+edgeBridge, edgeNetwork); err != nil {
			e.logged("make "+edgeNetwork, made, err)
			return "", errEdge
		}
		if output, err = e.docker(ctx, stepTimeout, "network", "inspect", "--format", edgeFormat, edgeNetwork); err != nil {
			e.logged("read "+edgeNetwork, output, err)
			return "", errEdge
		}
	}
	fields := strings.Split(strings.TrimRight(string(output), "\r\n"), "\t")
	if len(fields) != 3 || fields[0] != "bridge" || fields[1] != edgeBridge {
		return "", errEdgeOther
	}
	for _, subnet := range strings.Fields(fields[2]) {
		if prefix, err := netip.ParsePrefix(subnet); err == nil && prefix.Addr().Is4() && prefix == prefix.Masked() && prefix.Bits() > 0 {
			return prefix.String(), nil
		}
	}
	e.logged("read the range of "+edgeNetwork, output, nil)
	return "", errEdge
}

func (e Env) left(ctx context.Context) ([]string, error) {
	output, err := e.docker(ctx, stepTimeout, "ps", "-a", "--filter", "name=krynodes-", "--format", "{{.Names}}")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, name := range []string{gateName, tunnelName} {
		if slices.Contains(strings.Fields(string(output)), name) {
			names = append(names, name)
		}
	}
	return names, nil
}

func bind(source, target string) string {
	return "type=bind,source=" + source + ",target=" + target + ",readonly"
}

func (e Env) launch(ctx context.Context, networks []string) error {
	e.drop(ctx)
	config, err := fileDigest(e.web(liveDir, "config.yml"))
	if err != nil {
		e.logged("read the settings", nil, err)
		return errTunnelDown
	}
	args := append([]string{"run", "-d", "--name", tunnelName, "--restart", "unless-stopped", "--read-only", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--user", runAs, "--network", edgeNetwork}, limits...)
	args = append(args, "--mount", bind(e.web(liveDir), "/etc/cloudflared"), "--label", configLabel+"="+config, Image, "tunnel", "--no-autoupdate")
	args = append(append(args, offManagement...), "--metrics", "127.0.0.1:20241", "--config", "/etc/cloudflared/config.yml", "run")
	if output, err := e.docker(ctx, pullTimeout, args...); err != nil {
		e.logged("start cloudflared", output, err)
		return errTunnelDown
	}
	return e.runGate(ctx, networks)
}

func (e Env) runGate(ctx context.Context, networks []string) error {
	digest, err := fileDigest(e.Executable)
	if err != nil {
		e.logged("read the agent", nil, err)
		return errGateDown
	}
	config, err := fileDigest(e.web(liveDir, "gate.json"))
	if err != nil {
		e.logged("read the gate settings", nil, err)
		return errGateDown
	}
	args := append([]string{"run", "-d", "--name", gateName, "--restart", "unless-stopped", "--read-only", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--user", runAs, "--network", edgeNetwork,
		"--sysctl", "net.ipv4.ip_forward=0", "--sysctl", "net.ipv4.conf.all.rp_filter=1"}, limits...)
	args = append(args, "--mount", bind(e.Executable, "/kry"), "--mount", bind(e.web(liveDir, "gate.json"), "/etc/krynodes-gate.json"),
		"--label", gateLabel+"="+digest, "--label", configLabel+"="+config,
		"--entrypoint", "/kry", Image, "gate", "--config", "/etc/krynodes-gate.json")
	if output, err := e.docker(ctx, stepTimeout, args...); err != nil {
		e.logged("start the gate", output, err)
		return errGateDown
	}
	for _, network := range networks {
		if output, err := e.docker(ctx, stepTimeout, "network", "connect", network, gateName); err != nil {
			e.logged("connect the gate to "+network, output, err)
			return errGateDown
		}
	}
	return nil
}

func fileDigest(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func (e Env) tunnelRuns(ctx context.Context, config []byte) bool {
	live, err := fileDigest(e.web(liveDir, "config.yml"))
	digest := sha256.Sum256(config)
	if err != nil || live != hex.EncodeToString(digest[:]) {
		return false
	}
	tunnel, err := e.inspect(ctx, tunnelName)
	return err == nil && tunnel.running && tunnel.config == live && tunnel.only(edgeNetwork)
}

func (e Env) ready(ctx context.Context, since string, tunnel bool) error {
	deadline := time.Now().Add(e.Wait)
	seconds := int(e.Wait / time.Second)
	if tunnel && !e.says(ctx, tunnelName, "Registered tunnel connection", since, deadline) {
		return fmt.Errorf("cloudflared did not reach Cloudflare within %d seconds%s", seconds, asWere)
	}
	if !e.says(ctx, gateName, "gate ready", since, deadline) {
		return fmt.Errorf("the gate did not start within %d seconds%s", seconds, asWere)
	}
	return nil
}

func (e Env) says(ctx context.Context, name, line, since string, deadline time.Time) bool {
	for {
		output, err := e.docker(ctx, stepTimeout, "logs", "--since", since, name)
		if err == nil && strings.Contains(string(output), line) {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(pollEvery):
		}
	}
}

func (e Env) inspect(ctx context.Context, name string) (container, error) {
	if name == "" {
		return container{}, errors.New("no container")
	}
	output, err := e.docker(ctx, stepTimeout, "inspect", "--format", inspectFormat, name)
	if err != nil {
		return container{}, err
	}
	fields := strings.Split(strings.TrimSpace(string(output)), "\t")
	if len(fields) != 6 {
		return container{}, fmt.Errorf("docker inspect %s answered in a shape Krynodes does not know", name)
	}
	var networks map[string]struct{ NetworkID, IPAddress string }
	if err := json.Unmarshal([]byte(fields[5]), &networks); err != nil {
		return container{}, err
	}
	found := container{running: fields[0] == "true", label: unset(fields[2]), config: unset(fields[3]), mode: fields[4], networks: map[string]string{}, ips: map[string]string{}}
	found.started, _ = time.Parse(time.RFC3339Nano, fields[1])
	for network, settings := range networks {
		found.networks[network] = settings.NetworkID
		if ip, err := netip.ParseAddr(settings.IPAddress); err == nil && ip.Is4() {
			found.ips[network] = ip.String()
		}
	}
	return found, nil
}

func unset(label string) string {
	if label == "<no value>" {
		return ""
	}
	return label
}

func (c container) bridges() map[string]string {
	if c.mode == "host" || c.mode == "none" || strings.HasPrefix(c.mode, "container:") {
		return nil
	}
	found := map[string]string{}
	for name, id := range c.networks {
		if name != "host" && name != "none" && name != "bridge" && id != "" {
			found[name] = id
		}
	}
	return found
}

func (e Env) wanted(ctx context.Context, s state) map[string]string {
	found := map[string]string{}
	for _, host := range s.hosts() {
		entry := s.Addresses[host]
		if running, err := e.inspect(ctx, entry.Container); err == nil && running.bridges()[entry.Network] != "" {
			found[entry.Network] = running.networks[entry.Network]
		}
	}
	return found
}

func (e Env) located(ctx context.Context, s state) (state, bool) {
	moved := false
	found := state{Tunnel: s.Tunnel, Account: s.Account, Edge: s.Edge, Addresses: maps.Clone(s.Addresses)}
	for host, entry := range s.Addresses {
		name, ip := entry.Container, ""
		if e.Stacks.Container != nil {
			name, _ = e.Stacks.Container(ctx, entry.Project, entry.Service)
		}
		if running, err := e.inspect(ctx, name); err == nil && running.running && running.bridges()[entry.Network] != "" {
			ip = running.ips[entry.Network]
		}
		if ip == "" {
			name = entry.Container
		}
		if ip != entry.IP || name != entry.Container {
			entry.IP, entry.Container, moved = ip, name, true
			found.Addresses[host] = entry
		}
	}
	return found, moved
}

func ids(networks map[string]string) []string {
	var listed []string
	for _, name := range slices.Sorted(maps.Keys(networks)) {
		if !slices.Contains(listed, networks[name]) {
			listed = append(listed, networks[name])
		}
	}
	return listed
}

func (e Env) Keep(ctx context.Context, every time.Duration) {
	for {
		e.keep(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

func (c container) only(network string) bool {
	return len(c.networks) == 1 && c.networks[network] != ""
}

func (e Env) keep(ctx context.Context) {
	mu.Lock()
	defer mu.Unlock()
	e.settle(ctx)
	s, err := load(e.web(stateFile))
	if err != nil {
		e.logged("read the web addresses", nil, err)
		return
	}
	if len(s.Addresses) == 0 {
		left, err := e.left(ctx)
		if err != nil || len(left) == 0 {
			return
		}
		e.teardown(ctx)
		return
	}
	edge, err := e.edge(ctx, false)
	if err != nil {
		e.logged("keep "+edgeNetwork, nil, err)
		return
	}
	if found, moved := e.located(ctx, s); edge != s.Edge || moved {
		credentials, err := safefile.Read(e.web(liveDir, "credentials.json"), maxState)
		if err == nil {
			err = e.change(ctx, s, found, credentials, false)
		}
		if err != nil {
			e.logged("follow the addresses' containers and "+edgeNetwork, nil, err)
		}
		return
	}
	config, err := fileDigest(e.web(liveDir, "config.yml"))
	if err != nil {
		e.logged("read the settings", nil, err)
		e.drop(ctx)
		return
	}
	wanted := e.wanted(ctx, s)
	tunnel, err := e.inspect(ctx, tunnelName)
	if err != nil || !tunnel.running || tunnel.config != config || !tunnel.only(edgeNetwork) {
		if err := e.launch(ctx, ids(wanted)); err != nil {
			e.logged("start cloudflared again", nil, err)
		}
		return
	}
	gate, gateErr := e.inspect(ctx, gateName)
	digest, err := fileDigest(e.Executable)
	settings, settingsErr := fileDigest(e.web(liveDir, "gate.json"))
	if gateErr != nil || !gate.running || err != nil || settingsErr != nil || gate.label != digest || gate.config != settings || gate.networks[edgeNetwork] == "" {
		e.docker(ctx, stepTimeout, "rm", "-f", gateName)
		if err := e.runGate(ctx, ids(wanted)); err != nil {
			e.logged("start the gate again", nil, err)
		}
		return
	}
	held := slices.Collect(maps.Values(gate.networks))
	for _, name := range slices.Sorted(maps.Keys(wanted)) {
		id := wanted[name]
		if slices.Contains(held, id) {
			continue
		}
		if stale, found := gate.networks[name]; found {
			e.docker(ctx, stepTimeout, "network", "disconnect", "-f", stale, gateName)
		}
		if output, err := e.docker(ctx, stepTimeout, "network", "connect", id, gateName); err != nil {
			e.logged("connect the gate to "+name, output, err)
		}
	}
}
