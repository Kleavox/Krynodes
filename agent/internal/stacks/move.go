package stacks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Kleavox/krynodes/agent/internal/argcheck"
	"github.com/Kleavox/krynodes/agent/internal/docker"
	"github.com/Kleavox/krynodes/agent/internal/move"
	"github.com/Kleavox/krynodes/agent/internal/network"
	"github.com/Kleavox/krynodes/agent/internal/safefile"
	"github.com/Kleavox/krynodes/agent/internal/trust"
)

const (
	sessionLimit    = 24 * time.Hour
	drainLimit      = 5 * time.Second
	secretSize      = 32
	maxMoveBytes    = int64(1) << 50
	maxMoveFiles    = int64(1) << 32
	blockSize       = 4096
	stepCopying     = "Copying "
	stepStopping    = "Stopping"
	stepChanges     = "Checking changes"
	stepCopyChanges = "Copying changes"
	stepVerifying   = "Checking"
	stepStartingOn  = "Starting on "
	phaseCopying    = "copying"
	phaseStopping   = "stopping"
	phaseStopped    = "stopped"
	phaseCommitting = "committing"
	phaseHanded     = "handed"
	phaseListening  = "listening"
	phaseCreated    = "created"
	phaseCommitted  = "committed"
	phaseFailed     = "failed"
	phaseStuck      = "stuck"
	restarted       = "The agent restarted during the move."
)

var (
	writePhase   = safefile.WriteSynced
	listen       = move.Listen
	dial         = move.Dial
	machine      = "linux/" + runtime.GOARCH
	errCancelled = errors.New("The move was cancelled.")
	noBuild      = []string{"no matching manifest", "does not match the specified platform"}
	digested     = regexp.MustCompile(`^[^\s@]{1,255}@sha256:[0-9a-f]{64}$`)
	moving       = struct {
		sync.Mutex
		now map[string]*session
	}{now: map[string]*session{}}
)

type Route struct {
	Project, Service string
	Port             int
	Mode, Team, Aud  string
	Emails           []string
}

type Routes struct {
	Put    func(ctx context.Context, tunnel, account string, credentials []byte, entries map[string]Route) error
	Drop   func(ctx context.Context, hosts []string) error
	Emails func(project string) map[string][]string
	Hosts  func(project string) []string
}

type phase struct {
	Phase    string              `json:"phase"`
	Stack    string              `json:"stack"`
	Peer     string              `json:"peer"`
	Policies map[string]string   `json:"policies,omitempty"`
	Volumes  []string            `json:"volumes,omitempty"`
	Emails   map[string][]string `json:"emails,omitempty"`
	Reason   string              `json:"reason,omitempty"`
}

type titled struct {
	Title string            `json:"title"`
	Names map[string]string `json:"names"`
}

type plan struct {
	Compose string               `json:"compose"`
	Env     string               `json:"env"`
	Meta    titled               `json:"meta"`
	Roots   map[string]move.Item `json:"roots"`
	Images  []Image              `json:"images"`
	Bytes   int64                `json:"bytes"`
	Files   int64                `json:"files"`
	Emails  map[string][]string  `json:"emails"`
}

type session struct {
	mu     sync.Mutex
	stack  string
	ctx    context.Context
	cancel context.CancelCauseFunc
	past   bool
}

type watched struct {
	*move.Conn
	seen func(move.Frame)
}

func (w watched) WriteFrame(f move.Frame, body io.Reader) error {
	w.seen(f)
	return w.Conn.WriteFrame(f, body)
}

func (e Env) claim(ctx context.Context, stack string) (*session, func(), error) {
	moving.Lock()
	defer moving.Unlock()
	if held := moving.now[e.State]; held != nil {
		return nil, nil, fmt.Errorf("A move of %s already runs on %s; one move runs at a time.", held.stack, e.here())
	}
	inner, cancel := context.WithCancelCause(ctx)
	s := &session{stack: stack, ctx: inner, cancel: cancel}
	moving.now[e.State] = s
	return s, func() {
		cancel(nil)
		moving.Lock()
		delete(moving.now, e.State)
		moving.Unlock()
	}, nil
}

func (s *session) pass() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := context.Cause(s.ctx); err != nil {
		return err
	}
	s.past = true
	return nil
}

func (e Env) cancel(_ context.Context, cmd trust.Command, _ func(string)) (string, error) {
	moving.Lock()
	s := moving.now[e.State]
	moving.Unlock()
	if s == nil || s.stack != cmd.Name {
		return "", fmt.Errorf("No move of %s runs on %s.", cmd.Name, e.here())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.past {
		return "", fmt.Errorf("%s is past its stop; the move finishes or puts it back on its own.", cmd.Name)
	}
	s.cancel(errCancelled)
	return fmt.Sprintf("The move of %s is cancelled.", cmd.Name), nil
}

func cause(ctx context.Context, err error) error {
	if why := context.Cause(ctx); why != nil {
		return why
	}
	return err
}

func (e Env) here() string { return network.DNSName(e.server()) }

func (e Env) phasePath(id string) string { return filepath.Join(e.State, "moves", id+".json") }

func (e Env) enter(id string, p *phase, name string) error {
	p.Phase = name
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	dir := filepath.Dir(e.phasePath(id))
	_, missing := os.Stat(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if missing != nil {
		if err := safefile.SyncDir(e.State); err != nil {
			return err
		}
	}
	return writePhase(e.phasePath(id), raw, 0o600)
}

func (e Env) leave(ctx context.Context, id string) {
	if ctx.Err() == nil {
		e.forget(id)
	}
}

func (e Env) forget(id string) {
	if err := os.Remove(e.phasePath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("remove the notes of move %s: %v", id, err)
	}
}

func (e Env) meet(node, address, sealed string) (string, netip.Addr, netip.Addr, []byte, error) {
	var none netip.Addr
	var member network.Member
	found := false
	if e.Peer != nil {
		member, found = e.Peer(node)
	}
	if !found || member.Address != address {
		who := node
		if found {
			who = network.DNSName(member.Name)
		}
		return "", none, none, nil, fmt.Errorf("%s is not %s's address in the private network.", address, who)
	}
	local, err := netip.ParseAddr(e.Own())
	if err != nil {
		return "", none, none, nil, fmt.Errorf("%s is not in the private network, so it cannot move stacks.", e.here())
	}
	secret, err := e.Unseal(sealed)
	if err != nil || len(secret) != secretSize {
		return "", none, none, nil, fmt.Errorf("The secret of this move does not open on %s.", e.here())
	}
	return network.DNSName(member.Name), local, netip.MustParseAddr(address), secret, nil
}

func answer(conn *move.Conn) (move.Frame, error) {
	for {
		f, err := conn.ReadFrame()
		if err != nil || f.Op != move.OpWait {
			return f, err
		}
	}
}

func said(f move.Frame) string { return period(clip(sanitize([]byte(f.Text)), maxRefusal)) }

func unexpected(who string, f move.Frame) error {
	return fmt.Errorf("%s sent %q out of turn.", who, clip(sanitize([]byte(f.Op)), 32))
}

func heard(conn *move.Conn, err error) error {
	if _, broken := errors.AsType[*net.OpError](err); broken {
		if f, read := answer(conn); read == nil && f.Op == move.OpRefuse {
			return errors.New(said(f))
		}
	}
	return err
}

func period(text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return "The other server gave no reason."
	}
	if !strings.HasSuffix(text, ".") {
		text += "."
	}
	return text
}

func sentence(err error, names ...string) string {
	text := strings.TrimSpace(err.Error())
	word, _, _ := strings.Cut(text, " ")
	word = strings.TrimRight(word, ":,;")
	plain := word != "" && strings.IndexFunc(word, func(r rune) bool { return r < 'a' || r > 'z' }) < 0
	if !strings.HasSuffix(text, ".") && plain && !slices.Contains(names, word) {
		text = strings.ToUpper(text[:1]) + text[1:]
	}
	return period(text)
}

func phrase(text string) string { return strings.TrimRight(strings.TrimSpace(text), ".") }

func size(n int64) string {
	units := []string{"B", "kB", "MB", "GB", "TB", "PB"}
	if n < 1000 {
		return fmt.Sprintf("%d B", n)
	}
	value, unit := float64(n), 0
	for value >= 999.95 && unit < len(units)-1 {
		value, unit = value/1000, unit+1
	}
	return fmt.Sprintf("%.1f %s", value, units[unit])
}

func (e Env) move(ctx context.Context, cmd trust.Command, progress func(string)) (string, error) {
	name, here := cmd.Name, e.here()
	s, done, err := e.claim(ctx, name)
	if err != nil {
		return "", err
	}
	defer done()
	target, local, remote, secret, err := e.meet(cmd.Args["target"], cmd.Args["address"], cmd.Args["secret"])
	if err != nil {
		return "", err
	}
	notStopped := func(err error) error {
		return fmt.Errorf("%s %s was not stopped.", sentence(cause(s.ctx, err), name, here, target), name)
	}
	found, err := e.survey(s.ctx, name)
	if err != nil {
		return "", notStopped(err)
	}
	p := &phase{Stack: name, Peer: target}
	if err := e.enter(cmd.ID, p, phaseCopying); err != nil {
		return "", notStopped(err)
	}
	defer e.leave(ctx, cmd.ID)
	conn, err := dial(s.ctx, local, remote, move.MovePort, secret)
	if err != nil {
		return "", notStopped(err)
	}
	defer conn.Close()
	defer context.AfterFunc(s.ctx, func() { conn.Close() })()
	first, err := e.offer(conn, name, target, found, progress)
	if err == nil {
		err = s.pass()
	}
	if err != nil {
		return "", notStopped(err)
	}
	p.Policies = found.Policies
	if err := e.enter(cmd.ID, p, phaseStopping); err != nil {
		return "", notStopped(err)
	}
	undo := func(reason string) error { return e.undo(ctx, name, here, p.Policies, reason) }
	progress(stepStopping)
	busy := conn.Busy(s.ctx)
	err = e.halt(ctx, name, found.Policies)
	if err == nil {
		err = e.enter(cmd.ID, p, phaseStopped)
	}
	busy()
	if err != nil {
		return "", undo(sentence(err, name, here, target))
	}
	progress(stepChanges)
	var copying sync.Once
	sent := watched{conn, func(f move.Frame) {
		if f.Op == move.OpEntry || f.Op == move.OpTail || f.Op == move.OpDelete {
			copying.Do(func() { progress(stepCopyChanges) })
		}
	}}
	if _, err := move.Send(sent, found.Roots, first, nil); err != nil {
		return "", undo(sentence(heard(conn, err), name, here, target))
	}
	progress(stepVerifying)
	f, err := answer(conn)
	switch {
	case err != nil:
		return "", undo(fmt.Sprintf("%s did not answer after the copy (%v).", target, err))
	case f.Op == move.OpRefuse:
		return "", undo(said(f))
	case f.Op != move.OpVerified:
		return "", undo(sentence(unexpected(target, f), target))
	}
	if err := e.enter(cmd.ID, p, phaseCommitting); err != nil {
		return "", undo(sentence(err, name, here, target))
	}
	if err := conn.WriteFrame(move.Frame{Op: move.OpCommit}, nil); err != nil {
		return "", untold(name, here, target)
	}
	progress(stepStartingOn + target)
	f, err = answer(conn)
	switch {
	case err != nil:
		return "", untold(name, here, target)
	case f.Op == move.OpStarted:
		if err := e.enter(cmd.ID, p, phaseHanded); err != nil {
			log.Printf("note the move of %s as handed: %v", name, err)
		}
		return e.handOver(ctx, name, here, target), nil
	case f.Op == move.OpFailed:
		if err := e.enter(cmd.ID, p, phaseStopped); err != nil {
			log.Printf("note the move of %s as stopped: %v", name, err)
		}
		return "", undo(fmt.Sprintf("%s did not start on %s (%s), so it was removed there.", name, target, phrase(said(f))))
	case f.Op == move.OpStuck:
		return "", fmt.Errorf("%s did not start on %s and Krynodes could not take it down there. %s stays stopped on %s; look at %s first.", name, target, name, here, target)
	}
	return "", untold(name, here, target)
}

func untold(name, here, target string) error {
	return fmt.Errorf("%s did not say whether %s started. %s stays stopped on %s; look at %s before starting it here again.", target, name, name, here, target)
}

func (e Env) offer(conn *move.Conn, name, target string, found Survey, progress func(string)) (move.Manifest, error) {
	body, err := json.Marshal(plan{Compose: string(found.Compose), Env: string(found.Env), Meta: titled{found.Meta.Title, found.Meta.Names},
		Roots: found.Tops, Images: found.Images, Bytes: found.Bytes, Files: found.Files, Emails: e.Web.Emails(name)})
	if err != nil {
		return nil, err
	}
	if err := conn.WriteFrame(move.Frame{Op: move.OpPlan, Size: int64(len(body))}, bytes.NewReader(body)); err != nil {
		return nil, err
	}
	f, err := answer(conn)
	switch {
	case err != nil:
		return nil, err
	case f.Op == move.OpRefuse:
		return nil, errors.New(said(f))
	case f.Op != move.OpReady:
		return nil, unexpected(target, f)
	}
	var last time.Time
	first, err := move.Send(conn, found.Roots, nil, func(done, total int64) {
		if time.Since(last) >= time.Second {
			last = time.Now()
			progress(fmt.Sprintf("Copying %s of %s", size(done), size(total)))
		}
	})
	return first, heard(conn, err)
}

func (e Env) halt(ctx context.Context, name string, policies map[string]string) error {
	if containers := slices.Sorted(maps.Keys(policies)); len(containers) > 0 {
		if output, err := e.docker(ctx, stepTimeout, append([]string{"update", "--restart=no", "--"}, containers...)...); err != nil {
			return failed("update", output, err)
		}
	}
	_, err := e.lifecycle(ctx, trust.Command{Kind: "stack", Name: name, Action: "stop"}, nil)
	return err
}

func (e Env) again(ctx context.Context, name string, policies map[string]string) error {
	for _, container := range slices.Sorted(maps.Keys(policies)) {
		if output, err := e.docker(ctx, stepTimeout, "update", "--restart="+policies[container], "--", container); err != nil {
			return failed("update", output, err)
		}
	}
	if _, err := e.lifecycle(ctx, trust.Command{Kind: "stack", Name: name, Action: "start"}, nil); err != nil {
		return err
	}
	if _, _, err := e.healthy(ctx, name); err != nil {
		return fmt.Errorf("the health check failed: %w", err)
	}
	return nil
}

func (e Env) undo(ctx context.Context, name, here string, policies map[string]string, reason string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := e.again(ctx, name, policies); err != nil {
		return fmt.Errorf("%s %s did not start again on %s: %s.", reason, name, here, phrase(err.Error()))
	}
	return fmt.Errorf("%s %s runs again on %s.", reason, name, here)
}

func (e Env) handOver(ctx context.Context, name, here, target string) string {
	message := fmt.Sprintf("%s runs on %s now. It stays stopped on %s and will not start by itself; delete it there when you are sure.", name, target, here)
	if hosts := e.Web.Hosts(name); len(hosts) > 0 {
		if err := e.Web.Drop(ctx, hosts); err != nil {
			log.Printf("remove the old web routes of %s: %v", name, err)
			message += fmt.Sprintf(" Its old web routes on %s could not be removed; they lead nowhere now.", here)
		}
	}
	return message
}

func (e Env) receive(ctx context.Context, cmd trust.Command, progress func(string)) (string, error) {
	name, here := cmd.Name, e.here()
	s, done, err := e.claim(ctx, name)
	if err != nil {
		return "", err
	}
	defer done()
	source, local, remote, secret, err := e.meet(cmd.Args["source"], cmd.Args["address"], cmd.Args["secret"])
	if err != nil {
		return "", err
	}
	bounded, stop := context.WithTimeoutCause(s.ctx, sessionLimit, errors.New("The move took longer than 24 hours."))
	defer stop()
	p := &phase{Stack: name, Peer: source}
	if err := e.enter(cmd.ID, p, phaseListening); err != nil {
		return "", err
	}
	defer e.leave(ctx, cmd.ID)
	release, err := e.Admit(bounded, remote, move.MovePort)
	if err != nil {
		return "", errors.New(sentence(err, here))
	}
	defer release()
	conn, err := listen(bounded, local, move.MovePort, secret, remote)
	if err != nil {
		return "", errors.New(sentence(cause(bounded, err), here, source))
	}
	defer conn.Close()
	unwatch := context.AfterFunc(bounded, func() { conn.Close() })
	err = e.take(bounded, conn, cmd, p)
	if err == nil {
		err = s.pass()
	}
	if err == nil && !unwatch() {
		err = cause(bounded, net.ErrClosed)
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		err = fmt.Errorf("%s stopped sending, so the move did not finish.", source)
	}
	if err != nil {
		reason := sentence(cause(bounded, err), name, here, source)
		refuse(conn, reason)
		return "", e.cleared(ctx, p, reason, false)
	}
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	gone := fmt.Sprintf("%s did not finish the move.", source)
	if err := conn.WriteFrame(move.Frame{Op: move.OpVerified}, nil); err != nil {
		return "", e.cleared(ctx, p, gone, true)
	}
	if f, err := answer(conn); err != nil || f.Op != move.OpCommit {
		return "", e.cleared(ctx, p, gone, true)
	}
	if err := e.enter(cmd.ID, p, phaseCommitted); err != nil {
		p.Reason = phrase(sentence(err))
		if e.enter(cmd.ID, p, phaseFailed) != nil {
			conn.WriteFrame(move.Frame{Op: move.OpStuck, Text: p.Reason}, nil)
			return "", fmt.Errorf("%s could not note its progress here (%s). It stays stopped on %s; look at it here first.", name, p.Reason, source)
		}
		told := conn.WriteFrame(move.Frame{Op: move.OpFailed, Text: p.Reason}, nil) == nil
		return "", e.failedHere(ctx, p, source, told)
	}
	busy := conn.Busy(ctx)
	err = e.arrive(ctx, cmd, p.Emails, progress)
	op := move.OpStarted
	if err != nil && ctx.Err() == nil {
		op = e.fall(ctx, cmd.ID, p, err)
	}
	busy()
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if op == move.OpStarted {
		conn.WriteFrame(move.Frame{Op: move.OpStarted}, nil)
		e.forget(cmd.ID)
		return fmt.Sprintf("%s runs here now, moved from %s.", name, source), nil
	}
	told := conn.WriteFrame(move.Frame{Op: op, Text: p.Reason}, nil) == nil
	if op == move.OpStuck {
		return "", stuckHere(name, source, p.Reason)
	}
	return "", e.failedHere(ctx, p, source, told)
}

func (e Env) cleared(ctx context.Context, p *phase, said string, tell bool) error {
	err := e.drop(ctx, p)
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case err != nil:
		return fmt.Errorf("%s Not all of what had arrived of %s could be removed here (%s).", said, p.Stack, phrase(err.Error()))
	case tell:
		return fmt.Errorf("%s What had arrived of %s was removed here.", said, p.Stack)
	}
	return errors.New(said)
}

func (e Env) failedHere(ctx context.Context, p *phase, source string, told bool) error {
	err := e.drop(ctx, p)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	removed := "was removed"
	if err != nil {
		removed = fmt.Sprintf("was taken down, but not all of it could be removed (%s)", phrase(err.Error()))
	}
	if told {
		return fmt.Errorf("%s did not start here (%s) and %s; %s starts it again.", p.Stack, p.Reason, removed, source)
	}
	return fmt.Errorf("%s did not start here (%s) and %s. Start it again on %s.", p.Stack, p.Reason, removed, source)
}

func refuse(conn *move.Conn, reason string) {
	if conn.WriteFrame(move.Frame{Op: move.OpRefuse, Text: reason}, nil) != nil {
		return
	}
	drained := time.AfterFunc(drainLimit, func() { conn.Close() })
	defer drained.Stop()
	io.Copy(io.Discard, conn)
}

func stuckHere(name, source, reason string) error {
	return fmt.Errorf("%s did not start here (%s) and Krynodes could not take it down. It stays stopped on %s; look at it here first.", name, reason, source)
}

func (e Env) take(ctx context.Context, conn *move.Conn, cmd trust.Command, p *phase) error {
	got, err := readPlan(conn, p.Peer)
	if err != nil {
		return err
	}
	busy := conn.Busy(ctx)
	err = e.weigh(ctx, cmd, got)
	var roots move.Roots
	var limits move.Limits
	if err == nil {
		roots, limits, err = e.house(ctx, cmd, got, p)
	}
	busy()
	if err != nil {
		return err
	}
	if err := conn.WriteFrame(move.Frame{Op: move.OpReady}, nil); err != nil {
		return err
	}
	if _, err := move.Receive(conn, roots, limits); err != nil {
		return err
	}
	defer conn.Busy(ctx)()
	if err := move.Sync(roots); err != nil {
		return err
	}
	_, _, err = e.landing(cmd.Name, got)
	return err
}

func readPlan(conn *move.Conn, source string) (plan, error) {
	var got plan
	f, err := answer(conn)
	if err != nil {
		return got, err
	}
	if f.Op != move.OpPlan {
		return got, unexpected(source, f)
	}
	body := make([]byte, f.Size)
	if _, err := io.ReadFull(conn, body); err != nil {
		return got, err
	}
	if json.Unmarshal(body, &got) != nil || got.Bytes < 0 || got.Files < 0 {
		return got, fmt.Errorf("the plan %s sent cannot be read", source)
	}
	if got.Bytes > maxMoveBytes || got.Files > maxMoveFiles {
		return got, fmt.Errorf("%s announced more than a move takes, %s or %d files.", source, size(maxMoveBytes), maxMoveFiles)
	}
	return got, nil
}

func namesText(names map[string]string) string {
	var entries []string
	for _, service := range slices.Sorted(maps.Keys(names)) {
		entries = append(entries, service+"="+names[service])
	}
	return strings.Join(entries, ",")
}

func (e Env) weigh(ctx context.Context, cmd trust.Command, got plan) error {
	name, args := cmd.Name, cmd.Args
	sum := sha256.Sum256([]byte(got.Compose))
	if hex.EncodeToString(sum[:]) != args["compose"] {
		return fmt.Errorf("the compose file sent for %s is not the one signed for this move", name)
	}
	if err := CheckText(got.Compose, args["access"]); err != nil {
		return err
	}
	if len(got.Env) > maxEnvBytes || strings.IndexByte(got.Env, 0) >= 0 {
		return errors.New("the .env must be text of at most 16 KB")
	}
	if args["access"] == "contained" {
		if err := hostEnv([]byte(got.Env)); err != nil {
			return err
		}
	}
	if got.Meta.Title != "" && !docker.TitleValid(got.Meta.Title) || !namesValid(namesText(got.Meta.Names)) {
		return fmt.Errorf("the title or container names sent for %s cannot be used", name)
	}
	if err := signedRoutes(args, got.Emails); err != nil {
		return err
	}
	if err := e.vacant(ctx, name); err != nil {
		return err
	}
	if err := e.namesFree(ctx, name, namesText(got.Meta.Names)); err != nil {
		return err
	}
	return e.room(ctx, name, got.Bytes, got.Files)
}

func signedRoutes(args map[string]string, emails map[string][]string) error {
	signed := map[string]moveAddress{}
	if text, given := args["addresses"]; given {
		list, _ := parseMoveAddresses(text)
		for _, one := range list {
			signed[one.Hostname] = one
		}
	}
	for _, host := range slices.Sorted(maps.Keys(emails)) {
		one, known := signed[host]
		switch {
		case !known:
			return fmt.Errorf("%q is not a web address of this move", clip(sanitize([]byte(host)), 253))
		case one.Mode != "allow":
			return fmt.Errorf("%s is open to everyone in this move, so it takes no emails.", host)
		case !argcheck.Emails(emails[host]):
			return fmt.Errorf("the emails sent for %s are not 1 to 16 different lowercase addresses", host)
		}
	}
	for _, host := range slices.Sorted(maps.Keys(signed)) {
		if signed[host].Mode == "allow" && emails[host] == nil {
			return fmt.Errorf("%s lets in only the emails it lists, and none were sent.", host)
		}
	}
	return nil
}

func (e Env) room(ctx context.Context, name string, data, files int64) error {
	output, err := e.docker(ctx, stepTimeout, "info", "--format", "{{.DockerRootDir}}")
	root := strings.TrimSpace(string(output))
	if err != nil || !path.IsAbs(root) {
		return fmt.Errorf("Docker did not say where it keeps its data on %s", e.here())
	}
	measuring, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	output, _, err = e.Run(measuring, "df", "-B1", "--output=avail,itotal,iavail", root, e.State)
	rows := strings.Split(strings.TrimSpace(string(output)), "\n")
	if err != nil || len(rows) != 3 {
		return failed("df", output, err)
	}
	inodes := files + (files+9)/10
	need := data + files*blockSize
	for _, row := range rows[1:] {
		fields := strings.Fields(row)
		if len(fields) != 3 {
			return failed("df", output, nil)
		}
		free, err := strconv.ParseInt(fields[0], 10, 64)
		if err != nil {
			return failed("df", output, err)
		}
		if need > free/3*2 {
			return fmt.Errorf("%s has %s free, and %s needs %s, one and a half times its data.", e.here(), size(free), name, size(need+need/2))
		}
		total, err := strconv.ParseInt(fields[1], 10, 64)
		if fields[1] == "-" || err == nil && total == 0 {
			continue
		}
		if err != nil {
			return failed("df", output, err)
		}
		left, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil {
			return failed("df", output, err)
		}
		if left < inodes {
			return fmt.Errorf("%s has room for %d more files, and %s needs %d.", e.here(), left, name, inodes)
		}
	}
	return nil
}

func (e Env) house(ctx context.Context, cmd trust.Command, got plan, p *phase) (move.Roots, move.Limits, error) {
	name, args, dir := cmd.Name, cmd.Args, e.folder(cmd.Name)
	var limits move.Limits
	p.Emails = got.Emails
	if err := e.enter(cmd.ID, p, phaseCreated); err != nil {
		return nil, limits, err
	}
	if err := furnish(dir, args, got); err != nil {
		return nil, limits, err
	}
	if err := e.prepare(ctx, name); err != nil {
		return nil, limits, err
	}
	s, config, err := e.landing(name, got)
	if err != nil {
		return nil, limits, err
	}
	approved := resolved(config, got.Images)
	if slices.ContainsFunc(approved, func(one Approved) bool {
		return !carried.MatchString(one.Reference) || !digested.MatchString(one.Digest)
	}) || imagesHash(approved) != args["images"] {
		return nil, limits, fmt.Errorf("The images of %s on %s differ from the ones you approved.", name, p.Peer)
	}
	project := asText(config["name"])
	if project == "" {
		project = name
	}
	if _, err := s.resolve(asMap(config["volumes"]), project); err != nil {
		return nil, limits, err
	}
	volumes := declared(config, project)
	var own []string
	for key := range s.volumes {
		own = append(own, "volume:"+key)
	}
	for _, rel := range s.outermost() {
		own = append(own, "bind:"+filepath.ToSlash(rel))
	}
	if !slices.Equal(slices.Sorted(slices.Values(own)), slices.Sorted(maps.Keys(got.Roots))) {
		return nil, limits, fmt.Errorf("the data sent for %s does not match its compose file on %s", name, e.here())
	}
	if err := e.fetch(ctx, name, args["access"], config, got.Images); err != nil {
		return nil, limits, err
	}
	if err := e.unused(ctx, volumes, config); err != nil {
		return nil, limits, err
	}
	p.Volumes = volumes
	if err := e.enter(cmd.ID, p, phaseCreated); err != nil {
		return nil, limits, err
	}
	release := e.owned(ctx, name, upTimeout, e.planned(name)...)
	output, err := e.compose(ctx, upTimeout, name, "create", "--pull", "never")
	release()
	if err != nil {
		return nil, limits, e.composeFailed(name, "create", output, err)
	}
	roots, err := s.named(ctx, asMap(config["volumes"]), project)
	if err != nil {
		return nil, limits, err
	}
	for root, path := range roots {
		if err := empty(path); err != nil {
			return nil, limits, fmt.Errorf("%s could not be emptied: %w", root, err)
		}
	}
	for _, rel := range s.outermost() {
		roots["bind:"+filepath.ToSlash(rel)] = filepath.Join(dir, rel)
	}
	limits = move.Limits{Bytes: got.Bytes + (got.Bytes+9)/10, Files: got.Files + (got.Files+9)/10}
	return roots, limits, nil
}

func declared(config map[string]any, project string) []string {
	var names []string
	volumes := asMap(config["volumes"])
	for _, key := range sortedKeys(volumes) {
		volume := asMap(volumes[key])
		if volume["external"] == true {
			continue
		}
		name := asText(volume["name"])
		if name == "" {
			name = project + "_" + key
		}
		names = append(names, name)
	}
	return names
}

func (e Env) landing(name string, got plan) (*surveyor, map[string]any, error) {
	dir := e.folder(name)
	config, err := load[map[string]any](filepath.Join(dir, runFile))
	if err != nil || config == nil {
		return nil, nil, fmt.Errorf("the checked settings of %s cannot be read on %s", name, e.here())
	}
	s := &surveyor{e: e, name: name, home: dir, text: []byte(got.Compose + got.Env), binds: map[string]bool{}, volumes: map[string]string{}, services: asMap(config["services"])}
	return s, config, s.files(config)
}

func furnish(dir string, args map[string]string, got plan) error {
	ports, err := parseNetwork(args["network"])
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o750); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o750); err != nil {
		return err
	}
	if err := safefile.Write(filepath.Join(dir, composeFile), []byte(got.Compose), 0o640); err != nil {
		return err
	}
	if got.Env != "" {
		if err := safefile.Write(filepath.Join(dir, envFile), []byte(got.Env), 0o600); err != nil {
			return err
		}
	}
	if err := writeMeta(dir, Meta{Access: args["access"], Title: got.Meta.Title, Names: got.Meta.Names, Network: ports}); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, key := range slices.Sorted(maps.Keys(got.Roots)) {
		if rel, bind := strings.CutPrefix(key, "bind:"); bind {
			if err := pitch(root, rel, got.Roots[key]); err != nil {
				return err
			}
		}
	}
	return nil
}

func pitch(root *os.Root, slashed string, item move.Item) error {
	rel := filepath.FromSlash(slashed)
	if len(slashed) > 4096 || strings.ContainsRune(slashed, 0) || !filepath.IsLocal(rel) || slices.Contains(ownFiles, rel) {
		return fmt.Errorf("%q is not a place inside the folder", clip(sanitize([]byte(slashed)), 64))
	}
	if err := root.MkdirAll(filepath.Dir(rel), 0o750); err != nil {
		return err
	}
	switch item.Type {
	case "":
		return nil
	case move.TypeDir:
		if err := root.Mkdir(rel, 0o700); err != nil {
			return err
		}
	case move.TypeFile:
		file, err := root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if err := file.Close(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%s cannot be a %q.", rel, clip(sanitize([]byte(item.Type)), 16))
	}
	if os.Geteuid() == 0 {
		if err := root.Lchown(rel, item.UID, item.GID); err != nil {
			return err
		}
	}
	mode := fs.FileMode(item.Mode & 0o777)
	if item.Mode&0o1000 != 0 {
		mode |= fs.ModeSticky
	}
	if err := root.Chmod(rel, mode); err != nil {
		return err
	}
	when := time.Unix(0, item.MTime)
	return root.Chtimes(rel, when, when)
}

func publishedPorts(config map[string]any) []int {
	seen := map[int]bool{}
	services := asMap(config["services"])
	for _, service := range sortedKeys(services) {
		for _, raw := range asList(asMap(services[service])["ports"]) {
			port := asMap(raw)
			text := asText(port["published"])
			if value, ok := port["published"].(float64); ok {
				text = strconv.Itoa(int(value))
			}
			first, last, ranged := strings.Cut(text, "-")
			if !ranged {
				last = first
			}
			low, lowErr := strconv.Atoi(first)
			high, highErr := strconv.Atoi(last)
			for number := low; lowErr == nil && highErr == nil && number <= min(high, 65535); number++ {
				seen[number] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(seen))
}

func (e Env) unused(ctx context.Context, volumes []string, config map[string]any) error {
	output, err := e.docker(ctx, stepTimeout, "volume", "ls", "-q")
	if err != nil {
		return failed("volume ls", output, err)
	}
	existing := strings.Fields(string(output))
	for _, volume := range volumes {
		if slices.Contains(existing, volume) {
			return fmt.Errorf("A volume named %s already exists on %s.", volume, e.here())
		}
	}
	wanted := publishedPorts(config)
	if len(wanted) == 0 {
		return nil
	}
	listing, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()
	output, _, err = e.Run(listing, "ss", "-Hltun")
	if err != nil {
		return failed("ss", output, err)
	}
	used := map[int]bool{}
	for line := range strings.SplitSeq(string(output), "\n") {
		if fields := strings.Fields(line); len(fields) >= 5 {
			local := fields[4]
			if port, err := strconv.Atoi(local[strings.LastIndex(local, ":")+1:]); err == nil {
				used[port] = true
			}
		}
	}
	for _, port := range wanted {
		if used[port] {
			return fmt.Errorf("%s already uses port %d.", e.here(), port)
		}
	}
	return nil
}

func resolved(config map[string]any, images []Image) []Approved {
	services := asMap(config["services"])
	var list []Approved
	for _, service := range sortedKeys(services) {
		reference := asText(asMap(services[service])["image"])
		if reference == "" {
			continue
		}
		one := Approved{Service: service, Reference: reference}
		if at := slices.IndexFunc(images, func(sent Image) bool { return sent.Service == service }); at >= 0 {
			one.Digest = images[at].Digest
		}
		list = append(list, one)
	}
	return list
}

func (e Env) fetch(ctx context.Context, name, access string, config map[string]any, images []Image) error {
	services := asMap(config["services"])
	_, arch, _ := strings.Cut(machine, "/")
	var pulled []string
	for _, service := range sortedKeys(services) {
		reference := asText(asMap(services[service])["image"])
		at := slices.IndexFunc(images, func(one Image) bool { return one.Service == service })
		if at < 0 {
			return fmt.Errorf("%s of %s came without the digest of its image.", service, name)
		}
		digest := images[at].Digest
		repo, sum, pinned := strings.Cut(digest, "@sha256:")
		_, named, fixed := strings.Cut(reference, "@sha256:")
		switch {
		case !pinned || !argcheck.Hash(sum) || reference == "" || repository(repo) != repository(reference):
			return fmt.Errorf("the image sent for %s of %s is not from %s", service, name, repository(reference))
		case fixed && named != sum:
			return fmt.Errorf("the image sent for %s of %s is not the one its compose file names", service, name)
		}
		if access == "contained" {
			if err := checkRegistries(map[string]any{"services": map[string]any{service: map[string]any{"image": digest}}}); err != nil {
				return err
			}
		}
		absent := fmt.Errorf("%s of %s has no %s build of the image it runs, so it cannot run on %s.", service, name, arch, e.here())
		if !slices.Contains(pulled, digest) {
			output, err := e.docker(ctx, pullTimeout, "pull", "--platform", machine, digest)
			if err != nil && slices.ContainsFunc(noBuild, func(text string) bool { return strings.Contains(string(output), text) }) {
				return absent
			}
			if err != nil {
				return failed("pull", output, err)
			}
			pulled = append(pulled, digest)
		}
		output, err := e.docker(ctx, stepTimeout, "image", "inspect", "--format", pictureFormat, digest)
		fields := strings.Split(strings.TrimSpace(string(output)), "\t")
		var digests []string
		if err != nil || len(fields) != 3 || json.Unmarshal([]byte(fields[0]), &digests) != nil || !slices.ContainsFunc(digests, func(one string) bool {
			kept, keptSum, _ := strings.Cut(one, "@sha256:")
			return keptSum == sum && repository(kept) == repository(repo)
		}) {
			return fmt.Errorf("Docker on %s did not keep the digest of the image of %s", e.here(), service)
		}
		if fields[1]+"/"+fields[2] != machine {
			return absent
		}
		if !fixed {
			if output, err := e.docker(ctx, stepTimeout, "tag", digest, reference); err != nil {
				return failed("tag", output, err)
			}
		}
	}
	return nil
}

func empty(path string) error {
	root, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := root.RemoveAll(entry.Name()); err != nil {
			return err
		}
	}
	return nil
}

func (e Env) arrive(ctx context.Context, cmd trust.Command, emails map[string][]string, progress func(string)) error {
	name, args := cmd.Name, cmd.Args
	if _, err := e.up(ctx, name, progress, "--pull", "never"); err != nil {
		return err
	}
	text, given := args["addresses"]
	if !given {
		return nil
	}
	plain, err := e.Unseal(args["credentials"])
	if err != nil {
		return fmt.Errorf("the tunnel credentials do not open on %s", e.here())
	}
	list, _ := parseMoveAddresses(text)
	entries := map[string]Route{}
	for _, one := range list {
		route := Route{Project: name, Service: one.Service, Port: one.Port, Mode: one.Mode}
		if one.Mode == "allow" {
			route.Team, route.Aud, route.Emails = args["team"], one.Aud, emails[one.Hostname]
		}
		entries[one.Hostname] = route
	}
	return e.Web.Put(ctx, args["tunnel"], args["account"], plain, entries)
}

func (e Env) fall(ctx context.Context, id string, p *phase, failure error) string {
	p.Reason = phrase(failure.Error())
	release := e.owned(ctx, p.Stack, upTimeout)
	output, err := e.compose(ctx, upTimeout, p.Stack, "down", "--remove-orphans")
	release()
	if err != nil {
		err = e.composeFailed(p.Stack, "down", output, err)
	} else if left, listed := e.list(ctx, p.Stack); listed != nil {
		err = listed
	} else if len(left) > 0 {
		err = fmt.Errorf("%s still has %s", p.Stack, strings.Join(left, ", "))
	}
	if err == nil && e.enter(id, p, phaseFailed) == nil {
		return move.OpFailed
	}
	if err != nil {
		log.Printf("take %s down after it did not start: %v", p.Stack, err)
	}
	if err := e.enter(id, p, phaseStuck); err != nil {
		log.Printf("note the move of %s as stuck: %v", p.Stack, err)
	}
	return move.OpStuck
}

func (e Env) drop(ctx context.Context, p *phase) error {
	if p.Phase != phaseCreated && p.Phase != phaseFailed {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	name := p.Stack
	left, err := e.list(ctx, name)
	if err == nil && len(left) > 0 {
		release := e.owned(ctx, name, upTimeout)
		output, down := e.compose(ctx, upTimeout, name, "down", "--remove-orphans")
		release()
		if down != nil {
			err = e.composeFailed(name, "down", output, down)
		}
	}
	if err != nil {
		log.Printf("take down what had arrived of %s: %v", name, err)
		return err
	}
	var problems []error
	if len(p.Volumes) > 0 {
		if output, err := e.docker(ctx, upTimeout, append([]string{"volume", "rm", "-f", "--"}, p.Volumes...)...); err != nil {
			problems = append(problems, failed("volume rm", output, err))
		}
	}
	problems = append(problems, os.RemoveAll(e.folder(name)))
	err = errors.Join(problems...)
	if err != nil {
		log.Printf("remove what had arrived of %s: %v", name, err)
	}
	return err
}

func (e Env) Resume(ctx context.Context, cmd trust.Command) (string, error) {
	defer lock(cmd.Name)()
	p, err := load[phase](e.phasePath(cmd.ID))
	if err != nil {
		text := fmt.Sprintf("%s Its notes cannot be read: %v.", restarted, err)
		if cmd.Action == "move" {
			text += fmt.Sprintf(" %s may be stopped with its restart policies cleared; look at it on %s.", cmd.Name, e.here())
		}
		return "", errors.New(text)
	}
	defer e.leave(ctx, cmd.ID)
	name, here, peer := cmd.Name, e.here(), p.Peer
	p.Stack = name
	if cmd.Action == "move" {
		switch p.Phase {
		case phaseStopping, phaseStopped:
			return "", e.undo(ctx, name, here, p.Policies, restarted)
		case phaseCommitting:
			return "", untold(name, here, peer)
		case phaseHanded:
			return e.handOver(ctx, name, here, peer), nil
		}
		return "", fmt.Errorf("%s %s runs again on %s.", restarted, name, here)
	}
	switch p.Phase {
	case phaseCreated:
		return "", e.cleared(ctx, &p, restarted, true)
	case phaseFailed:
		return "", e.failedHere(ctx, &p, peer, false)
	case phaseStuck:
		return "", stuckHere(name, peer, p.Reason)
	case phaseCommitted:
		err := e.arrive(ctx, cmd, p.Emails, func(string) {})
		switch {
		case err == nil:
			e.forget(cmd.ID)
			return fmt.Sprintf("%s runs here now, moved from %s.", name, peer), nil
		case ctx.Err() != nil:
			return "", ctx.Err()
		case e.fall(ctx, cmd.ID, &p, err) == move.OpStuck:
			return "", stuckHere(name, peer, p.Reason)
		}
		return "", e.failedHere(ctx, &p, peer, false)
	}
	return "", fmt.Errorf("%s Nothing of %s had arrived here.", restarted, name)
}
