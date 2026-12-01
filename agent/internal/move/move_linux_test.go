//go:build linux

package move

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

func within2s(t *testing.T, work func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		work()
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("blocked")
	}
}

func asRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
}

func TestASetuidFileLandsAsPlainOnDisk(t *testing.T) {
	s, _, roots := hostile(t)
	s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "run", Type: TypeFile, Mode: 0o6755, Size: 2}, "#!")
	s.frame(Frame{Op: OpEnd}, "")
	s.frame(Frame{Op: OpSum, Root: "volume:data", Path: ".", Type: TypeDir, Mode: 0o755}, "")
	s.frame(Frame{Op: OpSum, Root: "volume:data", Path: "run", Type: TypeFile, Mode: 0o6755, Size: 2, Sum: sum("#!")}, "")
	s.frame(Frame{Op: OpEnd}, "")
	if err := s.receive(roots, plenty); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(roots["volume:data"], "run"))
	if err != nil || info.Mode() != 0o755 {
		t.Fatalf("mode %v, %v", info.Mode(), err)
	}
}

func TestAFifoIsSkippedWithoutBlocking(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	data := filepath.Join(from, "data")
	write(t, filepath.Join(data, "a"), "a")
	if err := syscall.Mkfifo(filepath.Join(data, "pipe"), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(data)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	within2s(t, func() {
		file, err := root.OpenFile("pipe", os.O_RDONLY|readFlags, 0)
		if err != nil {
			t.Error(err)
			return
		}
		info, _ := file.Stat()
		file.Close()
		if info.Mode().IsRegular() {
			t.Error("a fifo looked like a file")
		}
	})
	within2s(t, func() {
		if file, _, err := openRead(root, "pipe"); file != nil || err != nil {
			t.Errorf("a fifo was opened for reading: %v", err)
		}
	})
	within2s(t, func() {
		if err := Sync(Roots{"volume:data": data}); err != nil {
			t.Error(err)
		}
	})
	var got Manifest
	within2s(t, func() {
		got, _, err = move(t, Roots{"volume:data": data}, Roots{"volume:data": filepath.Join(to, "data")}, func() {})
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["volume:data"]["pipe"]; ok {
		t.Fatal("the fifo moved")
	}
	if _, err := os.Lstat(filepath.Join(to, "data", "pipe")); !os.IsNotExist(err) {
		t.Fatalf("pipe exists on the target: %v", err)
	}
}

func TestOwnersMoveNumerically(t *testing.T) {
	asRoot(t)
	from, to := t.TempDir(), t.TempDir()
	data := filepath.Join(from, "data")
	write(t, filepath.Join(data, "d", "f"), "owned")
	if err := os.Symlink("d/f", filepath.Join(data, "l")); err != nil {
		t.Fatal(err)
	}
	for path, owner := range map[string][2]int{".": {1234, 5678}, "d": {2001, 2002}, "d/f": {3001, 3002}, "l": {4001, 4002}} {
		if err := os.Lchown(filepath.Join(data, path), owner[0], owner[1]); err != nil {
			t.Fatal(err)
		}
	}
	os.Chmod(filepath.Join(data, "d"), 0o777|os.ModeSticky)
	source, target := Roots{"volume:data": data}, Roots{"volume:data": filepath.Join(to, "data")}
	if _, _, err := move(t, source, target, func() {
		os.Lchown(filepath.Join(data, "d", "f"), 3003, 3004)
	}); err != nil {
		t.Fatal(err)
	}
	sameTree(t, source, target)
	info, err := os.Lstat(filepath.Join(to, "data", "d", "f"))
	if err != nil {
		t.Fatal(err)
	}
	if stat := info.Sys().(*syscall.Stat_t); stat.Uid != 3003 || stat.Gid != 3004 {
		t.Fatalf("owner %d:%d", stat.Uid, stat.Gid)
	}
	if info, _ := os.Lstat(filepath.Join(to, "data", "d")); info.Mode()&os.ModeSticky == 0 {
		t.Fatalf("mode %v", info.Mode())
	}
}

func TestADeviceOnTheSourceIsNotSent(t *testing.T) {
	asRoot(t)
	data := filepath.Join(t.TempDir(), "data")
	write(t, filepath.Join(data, "a"), "a")
	if err := syscall.Mknod(filepath.Join(data, "null"), syscall.S_IFCHR|0o666, 1<<8|3); err != nil {
		t.Fatal(err)
	}
	manifest, err := Walk(Roots{"volume:data": data})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := manifest["volume:data"]["null"]; ok {
		t.Fatal("a device was walked")
	}
}

func TestANameThatIsNotUTF8StopsTheMoveBeforeAnythingIsSent(t *testing.T) {
	data := filepath.Join(t.TempDir(), "data")
	write(t, filepath.Join(data, "a\xff"), "x")
	write(t, filepath.Join(data, "a\xfe"), "y")
	roots := Roots{"volume:data": data}
	_, err := Walk(roots)
	if err == nil || !strings.Contains(err.Error(), "volume:data holds a file name that is not valid UTF-8") || !utf8.ValidString(err.Error()) {
		t.Fatalf("walk: %v", err)
	}
	var buffer bytes.Buffer
	if _, err := Send(&buffer, roots, nil, nil); err == nil || buffer.Len() != 0 {
		t.Fatalf("send: %v, %d bytes out", err, buffer.Len())
	}
	linked := filepath.Join(t.TempDir(), "data")
	os.MkdirAll(linked, 0o755)
	if err := os.Symlink("t\xfe", filepath.Join(linked, "l")); err != nil {
		t.Fatal(err)
	}
	if _, err := Walk(Roots{"volume:data": linked}); err == nil || !strings.Contains(err.Error(), "volume:data holds a link whose target is not valid UTF-8") {
		t.Fatalf("link: %v", err)
	}
}
