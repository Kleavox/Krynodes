package gate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Kleavox/krynodes/agent/internal/safefile"
)

const (
	firstPort      = 20100
	lastPort       = 20163
	maxConfig      = 1 << 20
	maxEmails      = 16
	dialLimit      = 10 * time.Second
	assertion      = "Cf-Access-Jwt-Assertion"
	verifiedHeader = "Cf-Access-Authenticated-User-Email"
	label          = `[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?`
)

var (
	bindHost      = "0.0.0.0"
	targetPattern = regexp.MustCompile(`^http://([0-9.]{7,15}):([1-9][0-9]{0,4})$`)
	hostPattern   = regexp.MustCompile(`^` + label + `(\.` + label + `)+$`)
	teamPattern   = regexp.MustCompile(`^` + label + `$`)
	audPattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	emailPattern  = regexp.MustCompile(`^[a-z0-9._%+-]{1,64}@[a-z0-9.-]{1,253}$`)
	forwarded     = []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"}
)

type listen struct {
	Port   int      `json:"port"`
	Host   string   `json:"host"`
	Target string   `json:"target"`
	Mode   string   `json:"mode"`
	Team   string   `json:"team,omitempty"`
	Aud    string   `json:"aud,omitempty"`
	Emails []string `json:"emails,omitempty"`
}

type gateConfig struct {
	Edge   string   `json:"edge"`
	Listen []listen `json:"listen"`
}

func load(path string) (netip.Prefix, []listen, error) {
	raw, err := safefile.Read(path, maxConfig+1)
	if err != nil {
		return netip.Prefix{}, nil, err
	}
	if len(raw) > maxConfig {
		return netip.Prefix{}, nil, errors.New("the gate settings are too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var config struct {
		Edge   string    `json:"edge"`
		Listen *[]listen `json:"listen"`
	}
	if err := decoder.Decode(&config); err != nil {
		return netip.Prefix{}, nil, err
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		return netip.Prefix{}, nil, errors.New("the gate settings carry more than one value")
	}
	edge, err := netip.ParsePrefix(config.Edge)
	if err != nil || edge != edge.Masked() || edge.Bits() == 0 {
		return netip.Prefix{}, nil, fmt.Errorf("the gate edge %q is not a network range", config.Edge)
	}
	if config.Listen == nil {
		return netip.Prefix{}, nil, errors.New("the gate settings name no listeners")
	}
	ports, hosts := map[int]bool{}, map[string]bool{}
	for _, entry := range *config.Listen {
		if err := check(entry); err != nil {
			return netip.Prefix{}, nil, err
		}
		if ports[entry.Port] || hosts[entry.Host] {
			return netip.Prefix{}, nil, fmt.Errorf("the gate settings name port %d or %s twice", entry.Port, entry.Host)
		}
		ports[entry.Port], hosts[entry.Host] = true, true
	}
	return edge, *config.Listen, nil
}

func check(entry listen) error {
	if entry.Port < firstPort || entry.Port > lastPort {
		return fmt.Errorf("gate port %d is outside %d-%d", entry.Port, firstPort, lastPort)
	}
	if entry.Target != "" {
		match := targetPattern.FindStringSubmatch(entry.Target)
		if match == nil {
			return fmt.Errorf("gate target %q is not http://<IPv4>:<port>", entry.Target)
		}
		ip, err := netip.ParseAddr(match[1])
		if port, portErr := strconv.Atoi(match[2]); err != nil || !ip.Is4() || ip.String() != match[1] || ip.IsUnspecified() || portErr != nil || port > 65535 {
			return fmt.Errorf("gate target %q is not http://<IPv4>:<port>", entry.Target)
		}
	}
	if len(entry.Host) > 253 || !hostPattern.MatchString(entry.Host) {
		return fmt.Errorf("gate host %q is not a hostname", entry.Host)
	}
	switch entry.Mode {
	case "everyone":
		if entry.Team != "" || entry.Aud != "" || entry.Emails != nil {
			return fmt.Errorf("gate for %s is open to everyone but names who may open it", entry.Host)
		}
		return nil
	case "allow":
	default:
		return fmt.Errorf("gate for %s has no mode the gate knows", entry.Host)
	}
	if !teamPattern.MatchString(entry.Team) {
		return fmt.Errorf("gate team %q is not a team name", entry.Team)
	}
	if !audPattern.MatchString(entry.Aud) {
		return fmt.Errorf("gate aud for %s is not an Access aud", entry.Host)
	}
	if len(entry.Emails) == 0 || len(entry.Emails) > maxEmails {
		return fmt.Errorf("gate for %s needs 1-%d emails", entry.Host, maxEmails)
	}
	seen := map[string]bool{}
	for _, email := range entry.Emails {
		if !emailPattern.MatchString(email) || seen[email] {
			return fmt.Errorf("gate for %s has an email that is not allowed", entry.Host)
		}
		seen[email] = true
	}
	return nil
}

type verified struct{}

func identity(name string) bool {
	name = strings.ReplaceAll(strings.ToLower(name), "_", "-")
	return name == strings.ToLower(assertion) || name == strings.ToLower(verifiedHeader)
}

type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(code int) {
	if r.status < http.StatusOK {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(body []byte) (int, error) {
	if r.status < http.StatusOK {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(body)
}

func (r *recorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	r.status = http.StatusSwitchingProtocols
	return http.NewResponseController(r.ResponseWriter).Hijack()
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (r *recorder) said() string {
	if r.status == 0 {
		return "--"
	}
	return strconv.Itoa(r.status)
}

type door struct {
	entry listen
	ring  *keyring
	now   func() time.Time
	logf  func(string, ...any)
	proxy *httputil.ReverseProxy
}

func newDoor(entry listen, ring *keyring, now func() time.Time, logf func(string, ...any)) (*door, error) {
	target, err := url.Parse(entry.Target)
	if err != nil {
		return nil, err
	}
	d := &door{entry: entry, ring: ring, now: now, logf: logf}
	d.proxy = &httputil.ReverseProxy{
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme, p.Out.URL.Host = target.Scheme, target.Host
			for name := range p.Out.Header {
				if identity(name) {
					delete(p.Out.Header, name)
				}
			}
			if entry.Mode == "allow" {
				email, _ := p.In.Context().Value(verified{}).(string)
				p.Out.Header.Set(verifiedHeader, email)
				p.Out.Header.Set(assertion, p.In.Header.Get(assertion))
			}
			for _, name := range forwarded {
				if values, ok := p.In.Header[name]; ok {
					p.Out.Header[name] = values
				}
			}
		},
		Transport: &http.Transport{DialContext: (&net.Dialer{Timeout: dialLimit}).DialContext, MaxIdleConnsPerHost: 16, IdleConnTimeout: 90 * time.Second},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if failed, ok := errors.AsType[*url.Error](err); ok {
				err = failed.Err
			}
			d.logf("gate %q could not reach the app: %v", r.Host, err)
			http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
		},
	}
	return d, nil
}

func (d *door) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	email, status, reason := d.admit(r)
	if status != http.StatusOK {
		d.refuse(w, r, status, email, reason)
		return
	}
	if d.entry.Target == "" {
		d.refuse(w, r, http.StatusBadGateway, email, "the app is not running")
		return
	}
	seen := &recorder{ResponseWriter: w}
	d.proxy.ServeHTTP(seen, r.WithContext(context.WithValue(r.Context(), verified{}, email)))
	if d.entry.Mode == "allow" {
		d.logf("gate %q %s %s %q", r.Host, r.Method, seen.said(), email)
		return
	}
	d.logf("gate %q %s %s", r.Host, r.Method, seen.said())
}

func (d *door) admit(r *http.Request) (string, int, string) {
	host := r.Host
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	if lower, ok := lowerASCII(host); !ok || lower != d.entry.Host {
		return "", http.StatusForbidden, "another host"
	}
	if d.entry.Mode == "everyone" {
		return "", http.StatusOK, ""
	}
	values := r.Header.Values(assertion)
	if len(values) != 1 || values[0] == "" {
		return "", http.StatusForbidden, "no token"
	}
	keys := d.ring.get(false)
	if len(keys) == 0 {
		return "", http.StatusServiceUnavailable, "no team keys"
	}
	entry := d.entry
	email, err := verify(values[0], keys, entry.Team, entry.Aud, entry.Emails, d.now())
	if errors.Is(err, errUnknownKey) {
		email, err = verify(values[0], d.ring.get(true), entry.Team, entry.Aud, entry.Emails, d.now())
	}
	if err != nil {
		return email, http.StatusForbidden, err.Error()
	}
	return email, http.StatusOK, ""
}

func (d *door) refuse(w http.ResponseWriter, r *http.Request, status int, email, reason string) {
	if email == "" {
		email = "--"
	}
	d.logf("gate %q %s %d %q %s", r.Host, r.Method, status, email, reason)
	http.Error(w, http.StatusText(status), status)
}

type fence struct {
	net.Listener
	edge netip.Prefix
	logf func(string, ...any)
}

func inside(edge netip.Prefix, addr net.Addr) bool {
	found, err := netip.ParseAddrPort(addr.String())
	return err == nil && edge.Contains(found.Addr().Unmap())
}

func (f fence) Accept() (net.Conn, error) {
	for {
		conn, err := f.Listener.Accept()
		if err != nil || inside(f.edge, conn.LocalAddr()) && inside(f.edge, conn.RemoteAddr()) {
			return conn, err
		}
		f.logf("gate refused a connection from %s to %s, outside %s", conn.RemoteAddr(), conn.LocalAddr(), f.edge)
		conn.Close()
	}
}

func Run(ctx context.Context, configPath string, client *http.Client, now func() time.Time, logf func(string, ...any)) error {
	edge, entries, err := load(configPath)
	if err != nil {
		return fmt.Errorf("the gate settings: %w", err)
	}
	rings := map[string]*keyring{}
	var servers []*http.Server
	var listeners []net.Listener
	stop := func() {
		for _, listener := range listeners {
			listener.Close()
		}
		for _, server := range servers {
			server.Close()
		}
	}
	for _, entry := range entries {
		ring, ok := rings[entry.Team]
		if !ok && entry.Mode == "allow" {
			ring = &keyring{url: certsURL(entry.Team), client: client, now: now, logf: logf}
			rings[entry.Team] = ring
		}
		door, err := newDoor(entry, ring, now, logf)
		if err != nil {
			stop()
			return err
		}
		listener, err := net.Listen("tcp", net.JoinHostPort(bindHost, strconv.Itoa(entry.Port)))
		if err != nil {
			stop()
			return err
		}
		listeners = append(listeners, fence{Listener: listener, edge: edge, logf: logf})
		servers = append(servers, &http.Server{Handler: door, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute})
	}
	for _, ring := range rings {
		ring.get(false)
	}
	logf("gate ready")
	failed := make(chan error, len(servers))
	for i, server := range servers {
		go func() { failed <- server.Serve(listeners[i]) }()
	}
	select {
	case <-ctx.Done():
		err = nil
	case err = <-failed:
	}
	stop()
	return err
}
