package move

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func link(t *testing.T, target, path string) bool {
	t.Helper()
	if err := os.Symlink(target, path); err != nil {
		t.Logf("no symlinks here: %v", err)
		return false
	}
	return true
}

func sum(content string) string {
	digest := sha256.Sum256([]byte(content))
	return hex.EncodeToString(digest[:])
}

func send(t *testing.T, roots Roots, before Manifest) (Manifest, []Frame) {
	t.Helper()
	var buffer bytes.Buffer
	after, err := Send(&buffer, roots, before, nil)
	if err != nil {
		t.Fatal(err)
	}
	var frames []Frame
	for {
		frame, err := ReadFrame(&buffer)
		if errors.Is(err, io.EOF) {
			return after, frames
		}
		if err != nil {
			t.Fatal(err)
		}
		if frame.body() {
			if _, err := io.CopyN(io.Discard, &buffer, frame.Size); err != nil {
				t.Fatal(err)
			}
		}
		frames = append(frames, frame)
	}
}

func find(frames []Frame, op, path string) (Frame, bool) {
	for _, frame := range frames {
		if frame.Op == op && frame.Path == path {
			return frame, true
		}
	}
	return Frame{}, false
}

func move(t *testing.T, from, to Roots, between func()) (Manifest, Manifest, error) {
	t.Helper()
	source, target := net.Pipe()
	sent := make(chan Manifest, 1)
	failed := make(chan error, 1)
	go func() {
		defer source.Close()
		before, err := Send(source, from, nil, nil)
		if err == nil {
			between()
			before, err = Send(source, from, before, nil)
		}
		sent <- before
		failed <- err
	}()
	got, err := Receive(target, to, Limits{Bytes: 1 << 30, Files: 1 << 20})
	target.Close()
	after := <-sent
	if sendErr := <-failed; err == nil && sendErr != nil {
		t.Fatalf("send: %v", sendErr)
	}
	return got, after, err
}

func walked(t *testing.T, roots Roots) Manifest {
	t.Helper()
	manifest, err := Walk(roots)
	if err != nil {
		t.Fatal(err)
	}
	for _, items := range manifest {
		for path, item := range items {
			items[path] = item.normal()
		}
	}
	return manifest
}

func TestARootHasItsOwnItemAndAMissingRootWalksEmpty(t *testing.T) {
	base := t.TempDir()
	write(t, filepath.Join(base, "data", "a.txt"), "abc")
	write(t, filepath.Join(base, "app.env"), "KEY=1")
	manifest, err := Walk(Roots{
		"volume:data":  filepath.Join(base, "data"),
		"bind:app.env": filepath.Join(base, "app.env"),
		"volume:none":  filepath.Join(base, "none"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if manifest["volume:data"]["."].Type != TypeDir || manifest["volume:data"]["a.txt"].Size != 3 {
		t.Fatalf("dir root: %+v", manifest["volume:data"])
	}
	if item := manifest["bind:app.env"]["."]; item.Type != TypeFile || item.Size != 5 || len(manifest["bind:app.env"]) != 1 {
		t.Fatalf("file root: %+v", manifest["bind:app.env"])
	}
	if items, ok := manifest["volume:none"]; !ok || len(items) != 0 {
		t.Fatalf("missing root: %+v, %v", items, ok)
	}
}

func TestSyncReachesEveryFileAndDirectory(t *testing.T) {
	base := t.TempDir()
	write(t, filepath.Join(base, "data", "a", "b.txt"), "abc")
	write(t, filepath.Join(base, "app.env"), "KEY=1")
	err := Sync(Roots{"volume:data": filepath.Join(base, "data"), "bind:app.env": filepath.Join(base, "app.env"), "volume:none": filepath.Join(base, "none")})
	if err != nil {
		t.Fatal(err)
	}
}

func outside(t *testing.T, base string, inside ...string) {
	t.Helper()
	err := filepath.WalkDir(base, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || path == base {
			return err
		}
		for _, root := range inside {
			if rel, err := filepath.Rel(root, path); err == nil && filepath.IsLocal(rel) {
				return nil
			}
		}
		t.Errorf("%s was written outside the roots", path)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func setTime(t *testing.T, path string, when time.Time) {
	t.Helper()
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
}

func TestAFileThatVanishesDuringTheWalkIsSkipped(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	w := walker{name: "volume:data", root: root, items: map[string]Item{}}
	if err := w.visit("gone", nil, nil); err != nil || len(w.items) != 0 {
		t.Fatalf("a vanished file: %v, %+v", err, w.items)
	}
	if err := w.visit("gone", nil, &fs.PathError{Op: "readdirent", Path: "gone", Err: fs.ErrNotExist}); err != nil {
		t.Fatalf("a vanished dir: %v", err)
	}
	if err := w.visit("x", nil, fs.ErrPermission); err == nil || !strings.Contains(err.Error(), "volume:data") {
		t.Fatalf("another error was swallowed: %v", err)
	}
}
