package move

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"
)

func TestAFrameRoundTripsWithItsBody(t *testing.T) {
	var buffer bytes.Buffer
	sent := Frame{Op: OpEntry, Root: "volume:data", Path: "a/b", Type: TypeFile, Mode: 0o644, Size: 5}
	if err := WriteFrame(&buffer, sent, strings.NewReader("hello")); err != nil {
		t.Fatal(err)
	}
	if err := WriteFrame(&buffer, Frame{Op: OpRefuse, Text: "no room"}, nil); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFrame(&buffer)
	if err != nil || got != sent {
		t.Fatalf("got %+v, %v", got, err)
	}
	body := make([]byte, got.Size)
	if _, err := io.ReadFull(&buffer, body); err != nil || string(body) != "hello" {
		t.Fatalf("body %q, %v", body, err)
	}
	next, err := ReadFrame(&buffer)
	if err != nil || next.Op != OpRefuse || next.Text != "no room" {
		t.Fatalf("got %+v, %v", next, err)
	}
}

func TestAShortBodyCannotBeWritten(t *testing.T) {
	var buffer bytes.Buffer
	err := WriteFrame(&buffer, Frame{Op: OpEntry, Type: TypeFile, Size: 10}, strings.NewReader("short"))
	if err == nil {
		t.Fatal("a 5-byte body went out as 10 bytes")
	}
}

func TestAHeaderOverTheLimitIsRefused(t *testing.T) {
	if err := WriteFrame(io.Discard, Frame{Op: OpEntry, Path: strings.Repeat("a", 70000)}, nil); err == nil {
		t.Fatal("a 70000-byte header was written")
	}
	var buffer bytes.Buffer
	binary.Write(&buffer, binary.BigEndian, uint32(65537))
	buffer.Write(bytes.Repeat([]byte(" "), 65537))
	if _, err := ReadFrame(&buffer); err == nil {
		t.Fatal("a 65537-byte header was read")
	}
}

func TestAPlanOverOneMebibyteIsRefused(t *testing.T) {
	var buffer bytes.Buffer
	if err := WriteFrame(&buffer, Frame{Op: OpPlan, Size: 1 << 20}, bytes.NewReader(make([]byte, 1<<20))); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFrame(&buffer); err != nil {
		t.Fatalf("a plan of exactly 1 MiB: %v", err)
	}
	buffer.Reset()
	header := []byte(`{"op":"plan","size":1048577}`)
	binary.Write(&buffer, binary.BigEndian, uint32(len(header)))
	buffer.Write(header)
	if _, err := ReadFrame(&buffer); err == nil {
		t.Fatal("a plan over 1 MiB was accepted")
	}
}

func TestANegativeSizeIsRefused(t *testing.T) {
	var buffer bytes.Buffer
	header := []byte(`{"op":"tail","size":-1}`)
	binary.Write(&buffer, binary.BigEndian, uint32(len(header)))
	buffer.Write(header)
	if _, err := ReadFrame(&buffer); err == nil {
		t.Fatal("a negative size was accepted")
	}
}
