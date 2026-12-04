package move

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func sameTree(t *testing.T, from, to Roots) {
	t.Helper()
	source, target := walked(t, from), walked(t, to)
	if err := Check(target, source); err != nil {
		t.Fatalf("the trees differ: %v", err)
	}
}

func TestARoundTripGivesEqualManifests(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	write(t, filepath.Join(from, "data", "a", "b.txt"), "abc")
	write(t, filepath.Join(from, "data", "empty"), "")
	os.MkdirAll(filepath.Join(from, "data", "a", "c"), 0o755)
	linked := link(t, "a/b.txt", filepath.Join(from, "data", "l"))
	write(t, filepath.Join(from, "app", "app.env"), "KEY=1")
	os.Chmod(filepath.Join(from, "data"), 0o750)
	setTime(t, filepath.Join(from, "data", "a"), time.Unix(1600000000, 0))
	setTime(t, filepath.Join(from, "data"), time.Unix(1600000001, 0))
	os.MkdirAll(filepath.Join(to, "data"), 0o755)
	source := Roots{"volume:data": filepath.Join(from, "data"), "bind:app.env": filepath.Join(from, "app", "app.env"), "volume:none": filepath.Join(from, "none")}
	target := Roots{"volume:data": filepath.Join(to, "data"), "bind:app.env": filepath.Join(to, "app", "app.env"), "volume:none": filepath.Join(to, "none")}
	got, sent, err := move(t, source, target, func() {})
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(got, sent); err != nil {
		t.Fatal(err)
	}
	sameTree(t, source, target)
	if content, _ := os.ReadFile(filepath.Join(to, "app", "app.env")); string(content) != "KEY=1" {
		t.Fatalf("file root %q", content)
	}
	if linked {
		if target, err := os.Readlink(filepath.Join(to, "data", "l")); err != nil || target != "a/b.txt" {
			t.Fatalf("link %q, %v", target, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(to, "none")); !os.IsNotExist(err) {
		t.Fatalf("a missing root appeared: %v", err)
	}
}

func TestPassTwoChangesArriveOnTheTarget(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	data := filepath.Join(from, "data")
	write(t, filepath.Join(data, "log"), "hello")
	write(t, filepath.Join(data, "db"), "aaaa")
	write(t, filepath.Join(data, "gone.txt"), "x")
	write(t, filepath.Join(data, "d", "x"), "x")
	write(t, filepath.Join(data, "f"), "file first")
	write(t, filepath.Join(data, "touched"), "t")
	source, target := Roots{"volume:data": data}, Roots{"volume:data": filepath.Join(to, "data")}
	_, _, err := move(t, source, target, func() {
		file, _ := os.OpenFile(filepath.Join(data, "log"), os.O_APPEND|os.O_WRONLY, 0)
		file.WriteString(" world")
		file.Close()
		info, _ := os.Stat(filepath.Join(data, "db"))
		os.WriteFile(filepath.Join(data, "db"), []byte("bbbb"), 0o644)
		setTime(t, filepath.Join(data, "db"), info.ModTime())
		os.Remove(filepath.Join(data, "gone.txt"))
		os.RemoveAll(filepath.Join(data, "d"))
		write(t, filepath.Join(data, "d"), "now a file")
		os.Remove(filepath.Join(data, "f"))
		write(t, filepath.Join(data, "f", "inside"), "now a dir")
		setTime(t, filepath.Join(data, "touched"), time.Unix(1700000000, 0))
		setTime(t, data, time.Unix(1600000000, 0))
	})
	if err != nil {
		t.Fatal(err)
	}
	sameTree(t, source, target)
	for path, want := range map[string]string{"log": "hello world", "db": "bbbb", "d": "now a file", "f/inside": "now a dir"} {
		if content, _ := os.ReadFile(filepath.Join(to, "data", filepath.FromSlash(path))); string(content) != want {
			t.Errorf("%s is %q", path, content)
		}
	}
}

func TestCheckNamesTheFirstMissingExtraOrDifferentItem(t *testing.T) {
	want := Manifest{"volume:data": {".": {Type: TypeDir}, "a": {Type: TypeFile, Sum: sum("a")}, "b": {Type: TypeFile, Sum: sum("b")}}}
	cases := map[string]Manifest{
		"b in volume:data is missing": {"volume:data": {".": {Type: TypeDir}, "a": {Type: TypeFile, Sum: sum("a")}}},
		"c in volume:data is extra":   {"volume:data": {".": {Type: TypeDir}, "a": {Type: TypeFile, Sum: sum("a")}, "b": {Type: TypeFile, Sum: sum("b")}, "c": {Type: TypeFile}}},
		"a in volume:data differs":    {"volume:data": {".": {Type: TypeDir}, "a": {Type: TypeFile, Sum: sum("x")}, "b": {Type: TypeFile, Sum: sum("x")}}},
	}
	for message, got := range cases {
		if err := Check(got, want); err == nil || err.Error() != message {
			t.Errorf("want %q, got %v", message, err)
		}
	}
	if err := Check(want, want); err != nil {
		t.Fatal(err)
	}
}

type stream struct {
	t      *testing.T
	buffer bytes.Buffer
}

func (s *stream) frame(frame Frame, body string) *stream {
	if err := WriteFrame(&s.buffer, frame, strings.NewReader(body)); err != nil {
		s.t.Fatal(err)
	}
	return s
}

func (s *stream) raw(data []byte) *stream {
	s.buffer.Write(data)
	return s
}

func (s *stream) receive(roots Roots, limits Limits) error {
	_, err := Receive(&s.buffer, roots, limits)
	return err
}

func hostile(t *testing.T) (*stream, string, Roots) {
	base := t.TempDir()
	data := filepath.Join(base, "data")
	s := &stream{t: t}
	s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: ".", Type: TypeDir, Mode: 0o755}, "")
	return s, base, Roots{"volume:data": data}
}

var plenty = Limits{Bytes: 1 << 20, Files: 100}

func canLink(t *testing.T) bool {
	return os.Symlink("x", filepath.Join(t.TempDir(), "l")) == nil
}

func TestAHostileSourceCannotWriteOutsideItsRoots(t *testing.T) {
	cases := map[string]struct {
		build func(s *stream)
		want  string
		link  bool
	}{
		"parent": {func(s *stream) {
			s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "../x", Type: TypeFile, Size: 1}, "x")
		}, `the source sent the path "../x" in volume:data`, false},
		"absolute": {func(s *stream) {
			s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "/etc/x", Type: TypeFile, Size: 1}, "x")
		}, `the source sent the path "/etc/x" in volume:data`, false},
		"through a link": {func(s *stream) {
			s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "a", Type: TypeLink, Link: ".."}, "")
			s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "a/x", Type: TypeFile, Size: 1}, "x")
		}, `"a/x" in volume:data is not inside a directory`, true},
		"through a link to a dir inside": {func(s *stream) {
			s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "d", Type: TypeDir, Mode: 0o755}, "")
			s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "a", Type: TypeLink, Link: "d"}, "")
			s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "a/x", Type: TypeFile, Size: 1}, "x")
		}, `"a/x" in volume:data is not inside a directory`, true},
		"a device": {func(s *stream) {
			s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "sda", Type: "device", Mode: 0o600}, "")
		}, `"sda" in volume:data is a "device", which cannot move`, false},
		"a long path": {func(s *stream) {
			s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: strings.Repeat("a", 5000), Type: TypeFile, Size: 1}, "x")
		}, `the source sent the path "aaaa`, false},
		"an unknown root": {func(s *stream) {
			s.frame(Frame{Op: OpEntry, Root: "volume:other", Path: ".", Type: TypeDir, Mode: 0o755}, "")
		}, `the source sent the unknown root "volume:other"`, false},
		"a NUL": {func(s *stream) {
			s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "a\x00b", Type: TypeFile, Size: 1}, "x")
		}, `the source sent the path "a\x00b" in volume:data`, false},
		"deleting the root": {func(s *stream) {
			s.frame(Frame{Op: OpDelete, Root: "volume:data", Path: "."}, "")
		}, `the source asked to delete volume:data itself`, false},
		"a root turned into a link": {func(s *stream) {
			s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: ".", Type: TypeLink, Link: "/etc"}, "")
		}, `. in volume:data cannot be a link`, false},
		"a negative owner": {func(s *stream) {
			s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "a", Type: TypeFile, UID: -1, Size: 1}, "x")
		}, `a in volume:data has an impossible owner`, false},
		"a tail on nothing": {func(s *stream) {
			s.frame(Frame{Op: OpTail, Root: "volume:data", Path: "a", Type: TypeFile, Offset: 3, Size: 1}, "x")
		}, `a in volume:data grew from a start this server does not have`, false},
		"a metadata entry for content it never sent": {func(s *stream) {
			s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "a", Type: TypeFile, Size: 1, Sum: sum("x")}, "")
		}, `a in volume:data changed without its content`, false},
		"a sum in pass one": {func(s *stream) {
			s.frame(Frame{Op: OpSum, Root: "volume:data", Path: ".", Type: TypeDir}, "")
		}, `the source sent "sum" while copying`, false},
		"a session word": {func(s *stream) {
			s.frame(Frame{Op: OpCommit}, "")
		}, `the source sent "commit" while copying`, false},
	}
	links := canLink(t)
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if c.link && !links {
				t.Skip("no symlinks here")
			}
			s, base, roots := hostile(t)
			s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "keep", Type: TypeFile, Mode: 0o644, Size: 4}, "keep")
			c.build(s)
			s.frame(Frame{Op: OpEnd}, "").frame(Frame{Op: OpEnd}, "")
			err := s.receive(roots, plenty)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
			if content, err := os.ReadFile(filepath.Join(roots["volume:data"], "keep")); err != nil || string(content) != "keep" {
				t.Fatalf("the root lost what it held: %q, %v", content, err)
			}
			outside(t, base, roots["volume:data"])
		})
	}
}

func TestABackslashNameStaysInsideTheRoot(t *testing.T) {
	s, base, roots := hostile(t)
	name := `a\..\..\x`
	s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: name, Type: TypeDir, Mode: 0o755}, "")
	s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: name + "/y", Type: TypeFile, Mode: 0o644, Size: 1}, "x")
	s.frame(Frame{Op: OpEnd}, "")
	s.frame(Frame{Op: OpSum, Root: "volume:data", Path: ".", Type: TypeDir, Mode: 0o755}, "")
	s.frame(Frame{Op: OpSum, Root: "volume:data", Path: name, Type: TypeDir, Mode: 0o755}, "")
	s.frame(Frame{Op: OpSum, Root: "volume:data", Path: name + "/y", Type: TypeFile, Mode: 0o644, Size: 1, Sum: sum("x")}, "")
	s.frame(Frame{Op: OpEnd}, "")
	err := s.receive(roots, plenty)
	if runtime.GOOS == "windows" {
		if err == nil || !strings.Contains(err.Error(), "the source sent the path") {
			t.Fatalf("want a refusal, got %v", err)
		}
	} else {
		if err != nil {
			t.Fatal(err)
		}
		if content, err := os.ReadFile(filepath.Join(roots["volume:data"], name, "y")); err != nil || string(content) != "x" {
			t.Fatalf("%q, %v", content, err)
		}
	}
	outside(t, base, roots["volume:data"])
}

func TestAHostileSourceCannotHoldMoreThanItsLimitsAcrossPasses(t *testing.T) {
	hundred := strings.Repeat("x", 100)
	s, _, roots := hostile(t)
	s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "a", Type: TypeFile, Size: 100}, hundred)
	s.frame(Frame{Op: OpEnd}, "")
	s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "b", Type: TypeFile, Size: 100}, hundred)
	s.frame(Frame{Op: OpEnd}, "")
	if err := s.receive(roots, Limits{Bytes: 100, Files: 10}); err == nil || !strings.Contains(err.Error(), "more bytes") {
		t.Fatalf("200 bytes held under a limit of 100: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(roots["volume:data"], "b")); !os.IsNotExist(err) {
		t.Fatalf("b was written: %v", err)
	}
	s, _, roots = hostile(t)
	s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "a", Type: TypeDir, Mode: 0o755}, "")
	s.frame(Frame{Op: OpEnd}, "")
	s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "b", Type: TypeDir, Mode: 0o755}, "")
	s.frame(Frame{Op: OpEnd}, "")
	if err := s.receive(roots, Limits{Bytes: 10, Files: 2}); err == nil || !strings.Contains(err.Error(), "more entries") {
		t.Fatalf("three entries held under a limit of two: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(roots["volume:data"], "b")); !os.IsNotExist(err) {
		t.Fatalf("b was written: %v", err)
	}
	s, _, roots = hostile(t)
	again := strings.Repeat("y", 100)
	s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "a", Type: TypeFile, Size: 100}, hundred)
	s.frame(Frame{Op: OpEnd}, "")
	s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "a", Type: TypeFile, Size: 100}, again)
	s.frame(Frame{Op: OpSum, Root: "volume:data", Path: ".", Type: TypeDir, Mode: 0o755}, "")
	s.frame(Frame{Op: OpSum, Root: "volume:data", Path: "a", Type: TypeFile, Size: 100, Sum: sum(again)}, "")
	s.frame(Frame{Op: OpEnd}, "")
	if err := s.receive(roots, Limits{Bytes: 100, Files: 2}); err != nil {
		t.Fatalf("a whole resend at the limit was refused: %v", err)
	}
}

func TestASetuidFileLandsWithoutTheBit(t *testing.T) {
	s, base, roots := hostile(t)
	s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "run", Type: TypeFile, Mode: 0o4755, Size: 2}, "#!")
	s.frame(Frame{Op: OpEnd}, "")
	s.frame(Frame{Op: OpSum, Root: "volume:data", Path: ".", Type: TypeDir, Mode: 0o755}, "")
	s.frame(Frame{Op: OpSum, Root: "volume:data", Path: "run", Type: TypeFile, Mode: 0o4755, Size: 2, Sum: sum("#!")}, "")
	s.frame(Frame{Op: OpEnd}, "")
	got, err := Receive(&s.buffer, roots, plenty)
	if err != nil {
		t.Fatal(err)
	}
	if mode := got["volume:data"]["run"].Mode; mode != 0o755 {
		t.Fatalf("mode %o", mode)
	}
	outside(t, base, roots["volume:data"])
}

func TestAFifoOrSocketFrameIsSkipped(t *testing.T) {
	s, _, roots := hostile(t)
	s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "pipe", Type: "fifo", Mode: 0o644}, "")
	s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "sock", Type: "socket", Mode: 0o644}, "")
	s.frame(Frame{Op: OpEnd}, "")
	s.frame(Frame{Op: OpSum, Root: "volume:data", Path: ".", Type: TypeDir, Mode: 0o755}, "")
	s.frame(Frame{Op: OpEnd}, "")
	if err := s.receive(roots, plenty); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"pipe", "sock"} {
		if _, err := os.Lstat(filepath.Join(roots["volume:data"], name)); !os.IsNotExist(err) {
			t.Fatalf("%s exists: %v", name, err)
		}
	}
}

func TestABodyOfTheWrongLengthFails(t *testing.T) {
	short, _, roots := hostile(t)
	header := []byte(`{"op":"entry","root":"volume:data","path":"a","type":"file","size":10}`)
	short.raw(binary.BigEndian.AppendUint32(nil, uint32(len(header)))).raw(header).raw([]byte("12345"))
	if err := short.receive(roots, plenty); err == nil {
		t.Fatal("a short body was accepted")
	}
	long, _, roots := hostile(t)
	header = []byte(`{"op":"entry","root":"volume:data","path":"a","type":"file","size":5}`)
	long.raw(binary.BigEndian.AppendUint32(nil, uint32(len(header)))).raw(header).raw([]byte("1234567890"))
	long.frame(Frame{Op: OpEnd}, "").frame(Frame{Op: OpEnd}, "")
	if err := long.receive(roots, plenty); err == nil {
		t.Fatal("a long body was accepted")
	}
}

func TestAHeaderOrPlanOverItsLimitFailsTheReceive(t *testing.T) {
	big, _, roots := hostile(t)
	big.raw(binary.BigEndian.AppendUint32(nil, 65537)).raw(bytes.Repeat([]byte(" "), 65537))
	if err := big.receive(roots, plenty); err == nil {
		t.Fatal("a 65537-byte header was accepted")
	}
	plan, _, roots := hostile(t)
	header := []byte(`{"op":"plan","size":1048577}`)
	plan.raw(binary.BigEndian.AppendUint32(nil, uint32(len(header)))).raw(header).raw(make([]byte, 1048577))
	if err := plan.receive(roots, plenty); err == nil {
		t.Fatal("a plan over 1 MiB was accepted")
	}
}

func TestMoreBytesOrEntriesThanAllowedAreRefusedBeforeWriting(t *testing.T) {
	s, base, roots := hostile(t)
	s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "big", Type: TypeFile, Size: 100}, strings.Repeat("x", 100))
	if err := s.receive(roots, Limits{Bytes: 99, Files: 10}); err == nil {
		t.Fatal("100 bytes went past a limit of 99")
	}
	if _, err := os.Lstat(filepath.Join(roots["volume:data"], "big")); !os.IsNotExist(err) {
		t.Fatalf("big was written: %v", err)
	}
	outside(t, base, roots["volume:data"])
	s, _, roots = hostile(t)
	s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "a", Type: TypeDir, Mode: 0o755}, "")
	s.frame(Frame{Op: OpEntry, Root: "volume:data", Path: "b", Type: TypeDir, Mode: 0o755}, "")
	if err := s.receive(roots, Limits{Bytes: 10, Files: 2}); err == nil {
		t.Fatal("three entries went past a limit of two")
	}
	if _, err := os.Lstat(filepath.Join(roots["volume:data"], "b")); !os.IsNotExist(err) {
		t.Fatalf("b was written: %v", err)
	}
	s, _, roots = hostile(t)
	s.frame(Frame{Op: OpEnd}, "")
	for range 3 {
		s.frame(Frame{Op: OpSum, Root: "volume:data", Path: ".", Type: TypeDir}, "")
	}
	if err := s.receive(roots, Limits{Bytes: 10, Files: 2}); err == nil || !strings.Contains(err.Error(), "sums") {
		t.Fatalf("three sums went past a limit of two: %v", err)
	}
}

func TestOverlappingRootsAreRefused(t *testing.T) {
	base := t.TempDir()
	s := &stream{t: t}
	s.frame(Frame{Op: OpEnd}, "").frame(Frame{Op: OpEnd}, "")
	roots := Roots{"bind:a": filepath.Join(base, "a"), "bind:a/b": filepath.Join(base, "a", "b")}
	if err := s.receive(roots, plenty); err == nil {
		t.Fatal("nested roots were accepted")
	}
	if err := (&stream{t: t}).receive(Roots{"bind:x": "relative/x"}, plenty); err == nil {
		t.Fatal("a relative root was accepted")
	}
}
