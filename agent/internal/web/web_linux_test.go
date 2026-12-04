//go:build linux

package web

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func TestTheStateFilesAreForTheContainerUserOnly(t *testing.T) {
	f := newFake()
	e := testEnv(t, f)
	owned := useChown(t)
	e.opened(t, blogHost, openArgs("blog", "web", "allow"))
	web := filepath.Join(e.State, "web")
	modes := map[string]os.FileMode{
		web:                                   0o700 | os.ModeDir,
		filepath.Join(web, "addresses.json"):  0o600,
		e.live():                              0o500 | os.ModeDir,
		filepath.Join(e.live(), "config.yml"): 0o400,
		filepath.Join(e.live(), "credentials.json"): 0o400,
		filepath.Join(e.live(), "gate.json"):        0o400,
	}
	for path, mode := range modes {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode() != mode {
			t.Errorf("%s: %v, want %v", path, info.Mode(), mode)
		}
		stat := info.Sys().(*syscall.Stat_t)
		forContainer := path != web && path != filepath.Join(web, "addresses.json")
		built := strings.Replace(path, e.live(), e.web(nextDir), 1)
		switch {
		case owned == nil && forContainer && (stat.Uid != containerUser || stat.Gid != containerUser):
			t.Errorf("%s is owned by %d:%d", path, stat.Uid, stat.Gid)
		case owned == nil && !forContainer && stat.Uid != 0:
			t.Errorf("%s is owned by %d", path, stat.Uid)
		case owned != nil && forContainer && !slices.Contains(*owned, built):
			t.Errorf("%s was not given to the container user", path)
		case owned != nil && !forContainer && slices.Contains(*owned, path):
			t.Errorf("%s was given to the container user", path)
		}
	}
	if owned == nil {
		t.Log("owners checked as root")
	} else {
		t.Log("not root: owners checked through the recorded chown calls")
	}
}
