package web

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kleavox/krynodes/agent/internal/argcheck"
)

type argsEntry struct {
	Action string          `json:"action"`
	Args   json.RawMessage `json:"args"`
	Why    string          `json:"why"`
}

func (one argsEntry) read() (map[string]string, bool) {
	var args map[string]string
	if !bytes.HasPrefix(bytes.TrimSpace(one.Args), []byte("{")) || json.Unmarshal(one.Args, &args) != nil {
		return nil, false
	}
	return args, true
}

func TestArgsMatchTheSharedFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "packages", "protocol", "src", "fixtures", "web-args.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct{ Valid, Invalid []argsEntry }
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Valid) == 0 || len(fixture.Invalid) == 0 {
		t.Fatal("the fixture is empty")
	}
	for _, one := range fixture.Valid {
		args, ok := one.read()
		if !ok || !ArgsValid(one.Action, args) {
			t.Errorf("refused the valid %s %s", one.Action, one.Args)
		}
	}
	for _, one := range fixture.Invalid {
		if args, ok := one.read(); ok && ArgsValid(one.Action, args) {
			t.Errorf("accepted %s", one.Why)
		}
	}
}

func TestHostnames(t *testing.T) {
	for _, host := range []string{"blog-server-1.example.test", "a.b", "x1.example.test"} {
		if !argcheck.Host(host) {
			t.Errorf("refused %s", host)
		}
	}
	for _, host := range []string{"", "example", "Blog.example.test", "-blog.example.test", "blog-.example.test", "blog..example.test", "blog.example.test.", "bl og.example.test", "blög.example.test", "blog_1.example.test", "*.example.test"} {
		if argcheck.Host(host) {
			t.Errorf("accepted %q", host)
		}
	}
}
