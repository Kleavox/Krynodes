package gate

import (
	"bufio"
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testHost  = "app-server-1.example.test"
	testCerts = "https://example.cloudflareaccess.com/cdn-cgi/access/certs"
)

var productionBind = bindHost

func TestMain(m *testing.M) {
	bindHost = "127.0.0.1"
	os.Exit(m.Run())
}

func TestTheGateBindsEveryInterfaceOutsideTests(t *testing.T) {
	if productionBind != "0.0.0.0" {
		t.Fatalf("the gate binds %s", productionBind)
	}
}

type clock struct {
	mu sync.Mutex
	at time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at = c.at.Add(d)
}

type certs struct {
	mu   sync.Mutex
	keys map[string]*rsa.PublicKey
	hits int
	down bool
}

func (c *certs) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hits++
	if c.down {
		http.Error(w, "down", http.StatusBadGateway)
		return
	}
	list := []map[string]string{{"kid": "ec", "kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"}}
	for kid, key := range c.keys {
		list = append(list, map[string]string{"kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())})
	}
	json.NewEncoder(w).Encode(map[string]any{"keys": list, "public_cert": map[string]string{"kid": "x", "cert": "x"}})
}

func (c *certs) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits
}

func (c *certs) set(change func(*certs)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	change(c)
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func (c *certs) client() *http.Client {
	return &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != testCerts || r.Method != http.MethodGet {
			return nil, fmt.Errorf("unexpected %s %s", r.Method, r.URL)
		}
		recorder := httptest.NewRecorder()
		c.ServeHTTP(recorder, r)
		return recorder.Result(), nil
	})}
}

type backend struct {
	mu                                  sync.Mutex
	hits                                int
	host, uri, email, assertion, cookie string
	forwarded                           string
	headers                             http.Header
}

func (b *backend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	b.hits++
	b.headers = r.Header.Clone()
	b.host, b.uri, b.email, b.assertion = r.Host, r.RequestURI, r.Header.Get("Cf-Access-Authenticated-User-Email"), r.Header.Get("Cf-Access-Jwt-Assertion")
	b.cookie, b.forwarded = r.Header.Get("Cookie"), r.Header.Get("X-Forwarded-For")
	b.mu.Unlock()
	if r.Header.Get("Upgrade") != "websocket" {
		io.WriteString(w, "hello")
		return
	}
	conn, buffered, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	buffered.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
	buffered.Flush()
	io.Copy(conn, buffered)
}

func (b *backend) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.hits
}

type logs struct {
	mu    sync.Mutex
	lines []string
}

func (l *logs) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logs) all() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

type rig struct {
	url   string
	back  *backend
	certs *certs
	clock *clock
	logs  *logs
}

func entryFor(target string) listen {
	return listen{Port: 20100, Host: testHost, Target: target, Mode: "allow", Team: testTeam, Aud: testAud, Emails: testList}
}

func everyone(entry *listen) {
	entry.Mode, entry.Team, entry.Aud, entry.Emails = "everyone", "", "", nil
}

func setup(t *testing.T, down bool, change ...func(*listen)) rig {
	t.Helper()
	first, _ := testKeys(t)
	r := rig{back: &backend{}, certs: &certs{keys: map[string]*rsa.PublicKey{testKid: &first.PublicKey}, down: down}, clock: &clock{at: testNow}, logs: &logs{}}
	target := httptest.NewServer(r.back)
	t.Cleanup(target.Close)
	ring := &keyring{url: certsURL(testTeam), client: r.certs.client(), now: r.clock.now, logf: r.logs.logf}
	ring.get(false)
	entry := entryFor(target.URL)
	for _, edit := range change {
		edit(&entry)
	}
	door, err := newDoor(entry, ring, r.clock.now, r.logs.logf)
	if err != nil {
		t.Fatal(err)
	}
	front := httptest.NewServer(door)
	t.Cleanup(front.Close)
	r.url = front.URL
	return r
}

func (r rig) call(t *testing.T, path, jwt string, change func(*http.Request)) (int, string) {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, r.url+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Host = testHost
	if jwt != "" {
		request.Header.Set("Cf-Access-Jwt-Assertion", jwt)
	}
	if change != nil {
		change(request)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(body)
}

func TestGateAdmitsAListedEmailAndKeepsTheRequest(t *testing.T) {
	first, _ := testKeys(t)
	r := setup(t, false)
	jwt := token(t, first, testKid, claimsFor("Person@example.test"))
	status, body := r.call(t, "/a%2Fb/c?x=1&y=%20", jwt, func(q *http.Request) {
		q.Header.Set("Cf-Access-Authenticated-User-Email", "boss@example.test")
		q.Header.Set("X-Forwarded-For", "203.0.113.7")
		q.Header.Set("Cookie", "session=abc")
		q.Header.Set("Connection", "Cf-Access-Authenticated-User-Email")
	})
	if status != http.StatusOK || body != "hello" {
		t.Fatalf("got %d %q", status, body)
	}
	b := r.back
	if b.host != testHost || b.uri != "/a%2Fb/c?x=1&y=%20" || b.assertion != jwt || b.cookie != "session=abc" || b.forwarded != "203.0.113.7" {
		t.Fatalf("the app saw host %q uri %q assertion %v cookie %q forwarded %q", b.host, b.uri, b.assertion == jwt, b.cookie, b.forwarded)
	}
	if b.email != "person@example.test" {
		t.Fatalf("the app saw email %q", b.email)
	}
	if strings.Contains(r.logs.all(), jwt) {
		t.Fatal("a log line carries the token")
	}
}

func lookAlikes(q *http.Request) {
	q.Header["Cf_Access_Authenticated_User_Email"] = []string{"boss@example.test"}
	q.Header["cf_access_jwt_assertion"] = []string{"forged"}
	q.Header["Cf-Access_Authenticated-User_Email"] = []string{"boss@example.test"}
	q.Header.Set("Cookie", "session=abc")
}

func identities(h http.Header) []string {
	var found []string
	for name, values := range h {
		if identity(name) {
			found = append(found, name+": "+strings.Join(values, ","))
		}
	}
	return found
}

func TestGateAllowStripsUnderscoreLookAlikes(t *testing.T) {
	first, _ := testKeys(t)
	r := setup(t, false)
	jwt := token(t, first, testKid, claimsFor("person@example.test"))
	if status, _ := r.call(t, "/?secret=1", jwt, lookAlikes); status != http.StatusOK {
		t.Fatalf("got %d", status)
	}
	found := identities(r.back.headers)
	if len(found) != 2 || r.back.email != "person@example.test" || r.back.assertion != jwt {
		t.Fatalf("the app saw %v", found)
	}
	line := `gate "` + testHost + `" GET 200 "person@example.test"`
	if all := r.logs.all(); !strings.Contains(all, line) || strings.Contains(all, "secret") || strings.Contains(all, "session") || strings.Contains(all, jwt) {
		t.Fatalf("logs: %s", all)
	}
}

func TestGateEveryoneProxiesWithTheHostCheckAndNoIdentity(t *testing.T) {
	first, _ := testKeys(t)
	r := setup(t, false, everyone)
	jwt := token(t, first, testKid, claimsFor("person@example.test"))
	status, body := r.call(t, "/a?q=private", jwt, func(q *http.Request) {
		lookAlikes(q)
		q.Header.Set("Cf-Access-Authenticated-User-Email", "boss@example.test")
	})
	if status != http.StatusOK || body != "hello" || r.back.uri != "/a?q=private" || r.back.cookie != "session=abc" {
		t.Fatalf("got %d %q, the app saw %q", status, body, r.back.uri)
	}
	if found := identities(r.back.headers); len(found) != 0 {
		t.Fatalf("the app saw identity headers: %v", found)
	}
	if status, _ := r.call(t, "/", "", func(q *http.Request) { q.Host = "other-server-1.example.test" }); status != http.StatusForbidden {
		t.Fatalf("another host got %d", status)
	}
	if r.back.count() != 1 || r.certs.count() != 1 {
		t.Fatalf("the app saw %d requests", r.back.count())
	}
	if all := r.logs.all(); !strings.Contains(all, `gate "`+testHost+`" GET 200`) || strings.Contains(all, "private") || strings.Contains(all, "boss") {
		t.Fatalf("logs: %s", all)
	}
}

func TestGateAnswers502WhileItsAppIsGone(t *testing.T) {
	first, _ := testKeys(t)
	for _, mode := range []func(*listen){func(*listen) {}, everyone} {
		r := setup(t, false, mode, func(e *listen) { e.Target = "" })
		jwt := token(t, first, testKid, claimsFor("person@example.test"))
		if status, body := r.call(t, "/", jwt, nil); status != http.StatusBadGateway || body != "Bad Gateway\n" {
			t.Fatalf("got %d %q", status, body)
		}
		if r.back.count() != 0 {
			t.Fatal("the app saw a request")
		}
	}
	r := setup(t, false, func(e *listen) { e.Target = "" })
	if status, _ := r.call(t, "/", "", nil); status != http.StatusForbidden {
		t.Fatalf("no token got %d while the app is gone", status)
	}
}

func TestTheKeysClientIgnoresProxies(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
	client := Client()
	transport, ok := client.Transport.(*http.Transport)
	if !ok || transport.Proxy != nil || transport.TLSClientConfig != nil || client.Timeout == 0 || transport.TLSHandshakeTimeout == 0 {
		t.Fatalf("the keys client: %+v", client)
	}
	if client.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("the keys client follows redirects")
	}
}

func TestGateRefusesWhatItCannotCheck(t *testing.T) {
	first, second := testKeys(t)
	r := setup(t, false)
	good := token(t, first, testKid, claimsFor("person@example.test"))
	pieces := strings.Split(good, ".")
	wrongAud := claimsFor("person@example.test")
	wrongAud["aud"] = []string{strings.Repeat("a", 64)}
	wrongIss := claimsFor("person@example.test")
	wrongIss["iss"] = "https://other.cloudflareaccess.com"
	expired := claimsFor("person@example.test")
	expired["exp"] = testNow.Add(-2 * time.Minute).Unix()
	none := part(t, map[string]any{"alg": "none", "kid": testKid}) + "." + pieces[1] + "."
	hs := part(t, map[string]any{"alg": "HS256", "kid": testKid}) + "." + pieces[1] + "." + pieces[2]
	cases := map[string]struct {
		jwt    string
		change func(*http.Request)
	}{
		"unlisted email": {jwt: token(t, first, testKid, claimsFor("stranger@example.test"))},
		"wrong aud":      {jwt: token(t, first, testKid, wrongAud)},
		"wrong iss":      {jwt: token(t, first, testKid, wrongIss)},
		"expired":        {jwt: token(t, first, testKid, expired)},
		"alg none":       {jwt: none},
		"alg HS256":      {jwt: hs},
		"another key":    {jwt: token(t, second, testKid, claimsFor("person@example.test"))},
		"bad base64":     {jwt: pieces[0] + ".*" + pieces[1] + "." + pieces[2]},
		"missing header": {},
		"cookie alone": {change: func(q *http.Request) {
			q.AddCookie(&http.Cookie{Name: "CF_Authorization", Value: good})
		}},
		"two headers": {jwt: good, change: func(q *http.Request) {
			q.Header.Add("Cf-Access-Jwt-Assertion", good)
		}},
		"another host": {jwt: good, change: func(q *http.Request) { q.Host = "other-server-1.example.test" }},
		"kelvin host":  {jwt: good, change: func(q *http.Request) { q.Host = "app-server-1.example.tesK" }},
	}
	for name, c := range cases {
		status, body := r.call(t, "/", c.jwt, c.change)
		if status != http.StatusForbidden || body != "Forbidden\n" {
			t.Errorf("%s got %d %q", name, status, body)
		}
	}
	if r.back.count() != 0 {
		t.Fatalf("the app saw %d requests", r.back.count())
	}
	if strings.Contains(r.logs.all(), good) || !strings.Contains(r.logs.all(), "stranger@example.test") || !strings.Contains(r.logs.all(), "403") {
		t.Fatalf("logs: %s", r.logs.all())
	}
}

func TestGateAdmitsTheHostWithAPortOrInCapitals(t *testing.T) {
	first, _ := testKeys(t)
	r := setup(t, false)
	jwt := token(t, first, testKid, claimsFor("person@example.test"))
	for _, host := range []string{testHost + ":443", "App-Server-1.Example.Test"} {
		if status, _ := r.call(t, "/", jwt, func(q *http.Request) { q.Host = host }); status != http.StatusOK {
			t.Errorf("%s got %d", host, status)
		}
	}
}

func TestGateFetchesAgainForAnUnknownKeyAtMostOnceAMinute(t *testing.T) {
	first, second := testKeys(t)
	r := setup(t, false)
	if r.certs.count() != 1 {
		t.Fatalf("fetched %d times at start", r.certs.count())
	}
	r.clock.add(10 * time.Second)
	r.certs.set(func(c *certs) { c.keys["key-2"] = &second.PublicKey })
	if status, _ := r.call(t, "/", token(t, second, "key-2", claimsFor("person@example.test")), nil); status != http.StatusOK {
		t.Fatalf("a rotated key got %d", status)
	}
	if r.certs.count() != 2 {
		t.Fatalf("fetched %d times after a rotation", r.certs.count())
	}
	r.clock.add(30 * time.Second)
	if status, _ := r.call(t, "/", token(t, first, "key-3", claimsFor("person@example.test")), nil); status != http.StatusForbidden {
		t.Fatalf("an unknown key got %d", status)
	}
	if r.certs.count() != 2 {
		t.Fatalf("fetched %d times within a minute", r.certs.count())
	}
	r.clock.add(31 * time.Second)
	if status, _ := r.call(t, "/", token(t, first, "key-3", claimsFor("person@example.test")), nil); status != http.StatusForbidden {
		t.Fatalf("an unknown key got %d", status)
	}
	if r.certs.count() != 3 {
		t.Fatalf("fetched %d times after a minute", r.certs.count())
	}
}

func TestGateAnswers503WithoutKeysAndRecovers(t *testing.T) {
	first, _ := testKeys(t)
	r := setup(t, true)
	jwt := token(t, first, testKid, claimsFor("person@example.test"))
	for range 2 {
		if status, body := r.call(t, "/", jwt, nil); status != http.StatusServiceUnavailable || body != "Service Unavailable\n" {
			t.Fatalf("got %d %q", status, body)
		}
	}
	if r.certs.count() != 1 || r.back.count() != 0 {
		t.Fatalf("fetched %d times, the app saw %d", r.certs.count(), r.back.count())
	}
	r.certs.set(func(c *certs) { c.down = false })
	r.clock.add(time.Minute)
	if status, _ := r.call(t, "/", jwt, nil); status != http.StatusOK {
		t.Fatalf("after the keys came back got %d", status)
	}
}

func later(email string) map[string]any {
	claims := claimsFor(email)
	claims["exp"] = testNow.Add(2 * time.Hour).Unix()
	return claims
}

func TestGateKeepsTheLastGoodKeysWhenARefreshFails(t *testing.T) {
	first, _ := testKeys(t)
	r := setup(t, false)
	r.certs.set(func(c *certs) { c.down = true })
	r.clock.add(time.Hour)
	if status, _ := r.call(t, "/", token(t, first, testKid, later("person@example.test")), nil); status != http.StatusOK {
		t.Fatalf("got %d", status)
	}
	if r.certs.count() != 2 {
		t.Fatalf("fetched %d times after an hour", r.certs.count())
	}
}

func TestGateRefreshesTheKeysEveryHour(t *testing.T) {
	first, second := testKeys(t)
	r := setup(t, false)
	r.certs.set(func(c *certs) { c.keys = map[string]*rsa.PublicKey{"key-2": &second.PublicKey} })
	r.clock.add(time.Hour)
	if status, _ := r.call(t, "/", token(t, first, testKid, later("person@example.test")), nil); status != http.StatusForbidden {
		t.Fatalf("a retired key got %d", status)
	}
}

func upgrade(t *testing.T, r rig, jwt string) (*bufio.Reader, net.Conn, string) {
	t.Helper()
	conn, err := net.Dial("tcp", strings.TrimPrefix(r.url, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	request := "GET /socket HTTP/1.1\r\nHost: " + testHost + "\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
	if jwt != "" {
		request += "Cf-Access-Jwt-Assertion: " + jwt + "\r\n"
	}
	if _, err := io.WriteString(conn, request+"\r\n"); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return reader, conn, line
}

func TestGateCarriesAWebSocket(t *testing.T) {
	first, _ := testKeys(t)
	r := setup(t, false)
	reader, conn, line := upgrade(t, r, token(t, first, testKid, claimsFor("person@example.test")))
	if !strings.HasPrefix(line, "HTTP/1.1 101") {
		t.Fatalf("got %q", line)
	}
	for {
		header, err := reader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if header == "\r\n" {
			break
		}
	}
	for _, word := range []string{"ping\n", "again\n"} {
		io.WriteString(conn, word)
		echo, err := reader.ReadString('\n')
		if err != nil || echo != word {
			t.Fatalf("echo %q %v", echo, err)
		}
	}
}

func TestGateRefusesAWebSocketWithoutAListedEmail(t *testing.T) {
	first, _ := testKeys(t)
	r := setup(t, false)
	for _, jwt := range []string{"", token(t, first, testKid, claimsFor("stranger@example.test"))} {
		if _, _, line := upgrade(t, r, jwt); !strings.HasPrefix(line, "HTTP/1.1 403") {
			t.Fatalf("got %q", line)
		}
	}
	if r.back.count() != 0 {
		t.Fatalf("the app saw %d requests", r.back.count())
	}
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gate.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func configOf(t *testing.T, entries ...listen) string {
	t.Helper()
	raw, err := json.Marshal(gateConfig{Edge: "127.0.0.0/8", Listen: entries})
	if err != nil {
		t.Fatal(err)
	}
	return writeConfig(t, string(raw))
}

func TestRunRefusesABadConfig(t *testing.T) {
	cases := map[string]func(*listen){
		"port 8080":        func(e *listen) { e.Port = 8080 },
		"port below":       func(e *listen) { e.Port = 20099 },
		"port above":       func(e *listen) { e.Port = 20164 },
		"target with path": func(e *listen) { e.Target = "http://example.test/x" },
		"target https":     func(e *listen) { e.Target = "https://app:8080" },
		"target no port":   func(e *listen) { e.Target = "http://172.18.0.2" },
		"target port 0":    func(e *listen) { e.Target = "http://172.18.0.2:0" },
		"target port big":  func(e *listen) { e.Target = "http://172.18.0.2:70000" },
		"target user":      func(e *listen) { e.Target = "http://user@app:80" },
		"target query":     func(e *listen) { e.Target = "http://172.18.0.2:80?x" },
		"target a name":    func(e *listen) { e.Target = "http://blog-web-1:8080" },
		"target dotted":    func(e *listen) { e.Target = "http://app.example.test:8080" },
		"target IPv6":      func(e *listen) { e.Target = "http://[fd00::2]:8080" },
		"target zeros":     func(e *listen) { e.Target = "http://172.018.0.2:8080" },
		"target no one":    func(e *listen) { e.Target = "http://0.0.0.0:8080" },
		"target not an IP": func(e *listen) { e.Target = "http://999.18.0.2:8080" },
		"target short":     func(e *listen) { e.Target = "http://172.18.2:8080" },
		"no emails":        func(e *listen) { e.Emails = nil },
		"empty email":      func(e *listen) { e.Emails = []string{""} },
		"capital email":    func(e *listen) { e.Emails = []string{"Person@example.test"} },
		"twice the email":  func(e *listen) { e.Emails = []string{"person@example.test", "person@example.test"} },
		"seventeen emails": func(e *listen) {
			e.Emails = nil
			for i := range 17 {
				e.Emails = append(e.Emails, fmt.Sprintf("p%d@example.test", i))
			}
		},
		"short aud":    func(e *listen) { e.Aud = "abc" },
		"capital aud":  func(e *listen) { e.Aud = strings.ToUpper(testAud) },
		"team dotted":  func(e *listen) { e.Team = "example.evil" },
		"team slashed": func(e *listen) { e.Team = "example/x" },
		"no team":      func(e *listen) { e.Team = "" },
		"no host":      func(e *listen) { e.Host = "" },
		"host capital": func(e *listen) { e.Host = "App.example.test" },
		"host port":    func(e *listen) { e.Host = testHost + ":443" },
		"no mode":      func(e *listen) { e.Mode = "" },
		"other mode":   func(e *listen) { e.Mode = "anyone" },
		"everyone with a team": func(e *listen) {
			everyone(e)
			e.Team = testTeam
		},
		"everyone with emails": func(e *listen) {
			everyone(e)
			e.Emails = testList
		},
		"everyone with an aud": func(e *listen) {
			everyone(e)
			e.Aud = testAud
		},
	}
	for _, target := range []string{"http://172.18.0.2:8080", "http://10.0.0.9:80", ""} {
		if _, _, err := load(configOf(t, entryFor(target))); err != nil {
			t.Fatalf("%q was refused: %v", target, err)
		}
	}
	for name, change := range cases {
		entry := entryFor("http://172.18.0.2:8080")
		change(&entry)
		if err := Run(context.Background(), configOf(t, entry), nil, time.Now, t.Logf); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	other := entryFor("http://172.18.0.2:8080")
	other.Host = "other-server-1.example.test"
	extras := map[string]string{
		"same port twice": configOf(t, entryFor("http://172.18.0.2:8080"), other),
		"same host twice": configOf(t, entryFor("http://172.18.0.2:8080"), func() listen { e := entryFor("http://172.18.0.2:8080"); e.Port = 20101; return e }()),
		"unknown field":   writeConfig(t, `{"listen":[],"bind":"0.0.0.0"}`),
		"no listen":       writeConfig(t, `{}`),
		"not json":        writeConfig(t, `{`),
		"trailing data":   writeConfig(t, `{"listen":[]} {}`),
		"missing file":    filepath.Join(t.TempDir(), "gone.json"),
		"no edge":         writeConfig(t, `{"listen":[]}`),
		"edge everything": writeConfig(t, `{"edge":"0.0.0.0/0","listen":[]}`),
		"edge unmasked":   writeConfig(t, `{"edge":"172.30.0.1/16","listen":[]}`),
		"edge an address": writeConfig(t, `{"edge":"172.30.0.1","listen":[]}`),
	}
	for name, path := range extras {
		if err := Run(context.Background(), path, nil, time.Now, t.Logf); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func readyWatcher() (*logs, chan struct{}, func(string, ...any)) {
	l := &logs{}
	ready := make(chan struct{})
	var once sync.Once
	return l, ready, func(format string, args ...any) {
		l.logf(format, args...)
		if format == "gate ready" {
			once.Do(func() { close(ready) })
		}
	}
}

func TestRunListensOnLoopbackThenSaysReady(t *testing.T) {
	first, _ := testKeys(t)
	back := &backend{}
	target := httptest.NewServer(back)
	defer target.Close()
	jwks := &certs{keys: map[string]*rsa.PublicKey{testKid: &first.PublicKey}}
	entry := entryFor(target.URL)
	entry.Port = 20163
	ctx, cancel := context.WithCancel(context.Background())
	l, ready, logf := readyWatcher()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, configOf(t, entry), jwks.client(), func() time.Time { return testNow }, logf) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("Run ended: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("never ready")
	}
	if strings.Count(l.all(), "gate ready") != 1 {
		t.Fatalf("logs: %s", l.all())
	}
	request, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:20163/", nil)
	request.Host = testHost
	request.Header.Set("Cf-Access-Jwt-Assertion", token(t, first, testKid, claimsFor("person@example.test")))
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("got %d", response.StatusCode)
	}
	if listener, err := net.Listen("tcp", "127.0.0.1:20163"); err == nil {
		listener.Close()
		t.Fatal("the gate is not bound on loopback")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop")
	}
}

func TestRunRefusesAConnectionFromOutsideTheEdge(t *testing.T) {
	back := &backend{}
	target := httptest.NewServer(back)
	defer target.Close()
	entry := entryFor(target.URL)
	everyone(&entry)
	entry.Port = 20150
	raw, err := json.Marshal(gateConfig{Edge: "198.51.100.0/24", Listen: []listen{entry}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l, ready, logf := readyWatcher()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, writeConfig(t, string(raw)), nil, time.Now, logf) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("Run ended: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("never ready")
	}
	conn, err := net.Dial("tcp", "127.0.0.1:20150")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+testHost+"\r\n\r\n")
	answer, _ := io.ReadAll(conn)
	if len(answer) != 0 || back.count() != 0 {
		t.Fatalf("a connection from outside the edge got %q, the app saw %d", answer, back.count())
	}
	if !strings.Contains(l.all(), "gate refused a connection from 127.0.0.1:") || !strings.Contains(l.all(), "outside 198.51.100.0/24") {
		t.Fatalf("logs: %s", l.all())
	}
}

func TestRunSaysNothingWhenAPortIsTaken(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:20162")
	if err != nil {
		t.Skip("port 20162 is in use")
	}
	defer taken.Close()
	first := entryFor("http://172.18.0.2:8080")
	first.Port = 20161
	second := entryFor("http://172.18.0.2:8080")
	second.Port, second.Host = 20162, "other-server-1.example.test"
	l, _, logf := readyWatcher()
	jwks := &certs{}
	if err := Run(context.Background(), configOf(t, first, second), jwks.client(), time.Now, logf); err == nil {
		t.Fatal("Run started on a taken port")
	}
	if strings.Contains(l.all(), "gate ready") {
		t.Fatal("said ready before every listener was bound")
	}
	if listener, err := net.Listen("tcp", "127.0.0.1:20161"); err != nil {
		t.Fatal("the first listener was left open")
	} else {
		listener.Close()
	}
}

func TestRunWithNoAddressesIsReady(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	_, ready, logf := readyWatcher()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, writeConfig(t, `{"edge":"127.0.0.0/8","listen":[]}`), nil, time.Now, logf) }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("Run ended: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("never ready")
	}
	cancel()
	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestFetchSkipsWeakAndForeignKeys(t *testing.T) {
	first, _ := testKeys(t)
	n := base64.RawURLEncoding.EncodeToString(first.N.Bytes())
	small := base64.RawURLEncoding.EncodeToString(new(big.Int).Lsh(big.NewInt(1), 1023).Bytes())
	body := `{"keys":[
		{"kid":"good","kty":"RSA","alg":"RS256","use":"sig","n":"` + n + `","e":"AQAB"},
		{"kid":"enc","kty":"RSA","use":"enc","n":"` + n + `","e":"AQAB"},
		{"kid":"ps","kty":"RSA","alg":"PS256","n":"` + n + `","e":"AQAB"},
		{"kid":"weak","kty":"RSA","n":"` + small + `","e":"AQAB"},
		{"kid":"even","kty":"RSA","n":"` + n + `","e":"Ag"},
		{"kid":"","kty":"RSA","n":"` + n + `","e":"AQAB"},
		{"kid":"ec","kty":"EC","crv":"P-256","x":"AA","y":"AA"}]}`
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		recorder := httptest.NewRecorder()
		io.WriteString(recorder, body)
		return recorder.Result(), nil
	})}
	keys, err := fetch(client, testCerts)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys["good"] == nil || keys["good"].N.Cmp(first.N) != 0 || keys["good"].E != 65537 {
		t.Fatalf("got %v", keys)
	}
	empty := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		recorder := httptest.NewRecorder()
		io.WriteString(recorder, `{"keys":[]}`)
		return recorder.Result(), nil
	})}
	if _, err := fetch(empty, testCerts); err == nil {
		t.Fatal("an empty key list was taken")
	}
}
