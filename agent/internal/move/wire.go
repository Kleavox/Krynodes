package move

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	OpPlan     = "plan"
	OpEntry    = "entry"
	OpTail     = "tail"
	OpDelete   = "delete"
	OpSum      = "sum"
	OpEnd      = "end"
	OpWait     = "wait"
	OpReady    = "ready"
	OpRefuse   = "refuse"
	OpVerified = "verified"
	OpCommit   = "commit"
	OpStarted  = "started"
	OpFailed   = "failed"
	OpStuck    = "stuck"
)

const (
	TypeDir  = "dir"
	TypeFile = "file"
	TypeLink = "link"
)

const (
	maxHeader = 65536
	maxPlan   = 1 << 20
	maxPath   = 4096
)

type Frame struct {
	Op     string `json:"op"`
	Root   string `json:"root,omitempty"`
	Path   string `json:"path,omitempty"`
	Type   string `json:"type,omitempty"`
	Mode   uint32 `json:"mode,omitempty"`
	UID    int    `json:"uid,omitempty"`
	GID    int    `json:"gid,omitempty"`
	MTime  int64  `json:"mtime,omitempty"`
	Size   int64  `json:"size,omitempty"`
	Offset int64  `json:"offset,omitempty"`
	Link   string `json:"link,omitempty"`
	Sum    string `json:"sum,omitempty"`
	Text   string `json:"text,omitempty"`
}

func (f Frame) body() bool {
	return f.Op == OpPlan || f.Op == OpTail || f.Op == OpEntry && f.Type == TypeFile && f.Sum == ""
}

func WriteFrame(w io.Writer, f Frame, body io.Reader) error {
	if f.Size < 0 || f.Offset < 0 {
		return errors.New("a frame cannot have a negative size")
	}
	header, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if len(header) > maxHeader {
		return fmt.Errorf("a frame header of %d bytes is over the limit", len(header))
	}
	if _, err := w.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(header))), header...)); err != nil {
		return err
	}
	if !f.body() || f.Size == 0 {
		return nil
	}
	_, err = io.CopyN(w, body, f.Size)
	return unexpected(err)
}

func ReadFrame(r io.Reader) (Frame, error) {
	var length [4]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		return Frame{}, err
	}
	n := binary.BigEndian.Uint32(length[:])
	if n == 0 || n > maxHeader {
		return Frame{}, fmt.Errorf("a frame header of %d bytes is over the limit", n)
	}
	header := make([]byte, n)
	if _, err := io.ReadFull(r, header); err != nil {
		return Frame{}, unexpected(err)
	}
	var f Frame
	if err := json.Unmarshal(header, &f); err != nil {
		return Frame{}, err
	}
	if f.Size < 0 || f.Offset < 0 {
		return Frame{}, errors.New("a frame cannot have a negative size")
	}
	if f.Op == OpPlan && f.Size > maxPlan {
		return Frame{}, errors.New("a plan over 1 MiB is over the limit")
	}
	return f, nil
}

func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}
