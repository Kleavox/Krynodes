package move

import (
	"bytes"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPassOneSendsEverythingAndNoSums(t *testing.T) {
	base := t.TempDir()
	write(t, filepath.Join(base, "data", "a", "b.txt"), "abc")
	roots := Roots{"volume:data": filepath.Join(base, "data")}
	after, frames := send(t, roots, nil)
	if _, ok := find(frames, OpEntry, "."); !ok {
		t.Fatal("no entry for the root")
	}
	if frame, ok := find(frames, OpEntry, "a/b.txt"); !ok || frame.Size != 3 || frame.Sum != "" {
		t.Fatalf("file entry %+v, %v", frame, ok)
	}
	if _, ok := find(frames, OpSum, "a/b.txt"); ok {
		t.Fatal("pass 1 sent sums")
	}
	if frames[len(frames)-1].Op != OpEnd {
		t.Fatalf("last frame %+v", frames[len(frames)-1])
	}
	if after["volume:data"]["a/b.txt"].Sum != sum("abc") {
		t.Fatalf("sum %+v", after["volume:data"]["a/b.txt"])
	}
}

func TestPassTwoSendsAGrownFileAsATail(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "data", "log")
	write(t, path, "hello")
	roots := Roots{"volume:data": filepath.Join(base, "data")}
	before, _ := send(t, roots, nil)
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	file.WriteString(" world")
	file.Close()
	after, frames := send(t, roots, before)
	frame, ok := find(frames, OpTail, "log")
	if !ok || frame.Offset != 5 || frame.Size != 6 {
		t.Fatalf("tail %+v, %v in %+v", frame, ok, frames)
	}
	if _, ok := find(frames, OpEntry, "log"); ok {
		t.Fatal("the grown file also went whole")
	}
	if got, ok := find(frames, OpSum, "log"); !ok || got.Sum != sum("hello world") || got.Size != 11 {
		t.Fatalf("sum %+v", got)
	}
	if after["volume:data"]["log"].Sum != sum("hello world") {
		t.Fatalf("after %+v", after["volume:data"]["log"])
	}
}

func TestPassTwoResendsAFileRewrittenInPlaceWithItsTimeRestored(t *testing.T) {
	base := t.TempDir()
	path := filepath.Join(base, "data", "db")
	write(t, path, "aaaa")
	roots := Roots{"volume:data": filepath.Join(base, "data")}
	before, _ := send(t, roots, nil)
	info, _ := os.Stat(path)
	if err := os.WriteFile(path, []byte("bbbb"), 0o644); err != nil {
		t.Fatal(err)
	}
	setTime(t, path, info.ModTime())
	_, frames := send(t, roots, before)
	frame, ok := find(frames, OpEntry, "db")
	if !ok || frame.Sum != "" || frame.Size != 4 {
		t.Fatalf("entry %+v, %v", frame, ok)
	}
}

func TestPassTwoSkipsAnUnchangedFileAndSendsAMetadataChangeWithoutABody(t *testing.T) {
	base := t.TempDir()
	write(t, filepath.Join(base, "data", "same"), "same")
	write(t, filepath.Join(base, "data", "touched"), "touched")
	roots := Roots{"volume:data": filepath.Join(base, "data")}
	before, _ := send(t, roots, nil)
	setTime(t, filepath.Join(base, "data", "touched"), time.Unix(1700000000, 0))
	_, frames := send(t, roots, before)
	if _, ok := find(frames, OpEntry, "same"); ok {
		t.Fatal("an unchanged file was sent")
	}
	frame, ok := find(frames, OpEntry, "touched")
	if !ok || frame.Sum != sum("touched") || frame.body() {
		t.Fatalf("metadata entry %+v, %v", frame, ok)
	}
	if _, ok := find(frames, OpSum, "same"); !ok {
		t.Fatal("no sum for the unchanged file")
	}
}

func TestPassTwoDeletesWhatDisappearedBeforeItsReplacement(t *testing.T) {
	base := t.TempDir()
	data := filepath.Join(base, "data")
	write(t, filepath.Join(data, "gone.txt"), "x")
	write(t, filepath.Join(data, "d", "x"), "x")
	write(t, filepath.Join(data, "d", "y", "z"), "x")
	roots := Roots{"volume:data": data}
	before, _ := send(t, roots, nil)
	os.Remove(filepath.Join(data, "gone.txt"))
	os.RemoveAll(filepath.Join(data, "d"))
	write(t, filepath.Join(data, "d"), "now a file")
	_, frames := send(t, roots, before)
	order := map[string]int{}
	for index, frame := range frames {
		order[frame.Op+" "+frame.Path] = index
	}
	for _, want := range []string{"delete gone.txt", "delete d/x", "delete d/y", "entry d"} {
		if _, ok := order[want]; !ok {
			t.Fatalf("no %q in %+v", want, frames)
		}
	}
	if _, ok := order["delete d/y/z"]; ok {
		t.Fatal("a child of a deleted dir was deleted on its own")
	}
	if order["delete d/x"] > order["entry d"] {
		t.Fatal("the file d came before its old children were deleted")
	}
}

func TestSendKeepsTheChannelAliveWhileBusy(t *testing.T) {
	base := t.TempDir()
	write(t, filepath.Join(base, "data", "a"), "a")
	write(t, filepath.Join(base, "data", "b"), "b")
	tick := make(chan time.Time)
	saved := ticks
	ticks = func() (<-chan time.Time, func()) { return tick, func() {} }
	t.Cleanup(func() { ticks = saved })
	source, target := net.Pipe()
	done := make(chan error, 1)
	go func() {
		_, err := Send(source, Roots{"volume:data": filepath.Join(base, "data")}, nil, nil)
		source.Close()
		done <- err
	}()
	if _, err := ReadFrame(target); err != nil {
		t.Fatal(err)
	}
	tick <- time.Now()
	waits := 0
	for {
		frame, err := ReadFrame(target)
		if err != nil {
			t.Fatal(err)
		}
		if frame.body() {
			io.ReadFull(target, make([]byte, frame.Size))
		}
		if frame.Op == OpWait {
			waits++
		}
		if frame.Op == OpEnd {
			break
		}
	}
	if err := <-done; err != nil || waits != 1 {
		t.Fatalf("waits %d, %v", waits, err)
	}
}

func TestSendReportsProgress(t *testing.T) {
	base := t.TempDir()
	write(t, filepath.Join(base, "data", "a"), "abcdef")
	var done, total int64
	_, err := Send(&bytes.Buffer{}, Roots{"volume:data": filepath.Join(base, "data")}, nil, func(d, all int64) { done, total = d, all })
	if err != nil || done != 6 || total != 6 {
		t.Fatalf("%d of %d, %v", done, total, err)
	}
}

func TestTheKeepAliveRunsWhileSendWalks(t *testing.T) {
	data := filepath.Join(t.TempDir(), "data")
	write(t, filepath.Join(data, "a"), "a")
	saved := ticks
	ticks = func() (<-chan time.Time, func()) {
		write(t, filepath.Join(data, "late"), "late")
		return make(chan time.Time), func() {}
	}
	t.Cleanup(func() { ticks = saved })
	after, _ := send(t, Roots{"volume:data": data}, nil)
	if _, ok := after["volume:data"]["late"]; !ok {
		t.Fatal("the walk ran before the keep-alive started")
	}
}
