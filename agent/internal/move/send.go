package move

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"slices"
	"sync"
	"time"
)

var ticks = func() (<-chan time.Time, func()) {
	ticker := time.NewTicker(IdleLimit / 4)
	return ticker.C, ticker.Stop
}

type source struct {
	name  string
	root  *os.Root
	base  string
	items map[string]Item
}

type sender struct {
	mu       sync.Mutex
	w        io.Writer
	progress func(done, total int64)
	done     int64
	total    int64
}

func Send(w io.Writer, roots Roots, before Manifest, progress func(done, total int64)) (Manifest, error) {
	s := &sender{w: w, progress: progress}
	var sources []source
	defer func() {
		for _, src := range sources {
			if src.root != nil {
				src.root.Close()
			}
		}
	}()
	after, err := s.keptAlive(func() (Manifest, error) {
		for _, name := range slices.Sorted(maps.Keys(roots)) {
			root, base, err := openRoot(roots[name])
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
			items, err := walkIn(name, root, base)
			sources = append(sources, source{name: name, root: root, base: base, items: items})
			if err != nil {
				return nil, err
			}
			for _, item := range items {
				s.total += item.Size
			}
		}
		after := Manifest{}
		for _, src := range sources {
			after[src.name] = map[string]Item{}
			if err := s.root(src, before[src.name], after[src.name]); err != nil {
				return nil, err
			}
		}
		return after, nil
	})
	if err != nil {
		return nil, err
	}
	if len(before) > 0 {
		for _, src := range sources {
			for _, p := range slices.Sorted(maps.Keys(after[src.name])) {
				if err := s.frame(after[src.name][p].frame(OpSum, src.name, p), nil); err != nil {
					return nil, err
				}
			}
		}
	}
	return after, s.frame(Frame{Op: OpEnd}, nil)
}

func (s *sender) keptAlive(work func() (Manifest, error)) (Manifest, error) {
	tick, stopTicks := ticks()
	defer stopTicks()
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			case <-tick:
				s.frame(Frame{Op: OpWait}, nil)
			}
		}
	}()
	after, err := work()
	close(stop)
	<-stopped
	return after, err
}

func (s *sender) frame(f Frame, body io.Reader) error {
	if framed, ok := s.w.(interface{ WriteFrame(Frame, io.Reader) error }); ok {
		return framed.WriteFrame(f, body)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return WriteFrame(s.w, f, body)
}

func (s *sender) root(src source, before, after map[string]Item) error {
	gone := map[string]bool{}
	for _, p := range slices.Sorted(maps.Keys(before)) {
		if _, ok := src.items[p]; ok {
			continue
		}
		gone[p] = true
		if p != "." && gone[path.Dir(p)] {
			continue
		}
		if err := s.frame(Frame{Op: OpDelete, Root: src.name, Path: p}, nil); err != nil {
			return err
		}
	}
	for _, p := range slices.Sorted(maps.Keys(src.items)) {
		item := src.items[p]
		old, had := before[p]
		if item.Type != TypeFile {
			after[p] = item
			if !had || old != item {
				if err := s.frame(item.frame(OpEntry, src.name, p), nil); err != nil {
					return err
				}
			}
			continue
		}
		if !had || old.Type != TypeFile {
			if err := s.whole(src, p, true, after); err != nil {
				return err
			}
			continue
		}
		fresh, prefix, err := s.hash(src, p, old.Size)
		if err != nil {
			return err
		}
		if fresh.Type == "" {
			continue
		}
		switch {
		case fresh.Sum == old.Sum && fresh.Size == old.Size:
			after[p] = fresh
			if bare(fresh) != bare(old) {
				if err := s.frame(fresh.frame(OpEntry, src.name, p), nil); err != nil {
					return err
				}
			}
		case fresh.Size > old.Size && prefix == old.Sum:
			if err := s.tail(src, p, old.Size, fresh); err != nil {
				return err
			}
			after[p] = fresh
		default:
			if err := s.whole(src, p, false, after); err != nil {
				return err
			}
		}
	}
	return nil
}

func bare(item Item) Item {
	item.Sum = ""
	return item
}

func (s *sender) whole(src source, p string, count bool, after map[string]Item) error {
	file, info, err := openRead(src.root, local(src.base, p))
	if file == nil {
		return err
	}
	defer file.Close()
	item, _ := itemOf(info)
	digest := sha256.New()
	if err := s.frame(item.frame(OpEntry, src.name, p), io.TeeReader(s.sized(file, item.Size, count), digest)); err != nil {
		return err
	}
	item.Sum = hex.EncodeToString(digest.Sum(nil))
	after[p] = item
	return nil
}

func (s *sender) hash(src source, p string, prefixLength int64) (Item, string, error) {
	file, info, err := openRead(src.root, local(src.base, p))
	if file == nil {
		return Item{}, "", err
	}
	defer file.Close()
	item, _ := itemOf(info)
	digest := sha256.New()
	body := s.sized(file, item.Size, true)
	var prefix string
	if prefixLength <= item.Size {
		if _, err := io.CopyN(digest, body, prefixLength); err != nil {
			return Item{}, "", err
		}
		prefix = hex.EncodeToString(digest.Sum(nil))
	}
	if _, err := io.Copy(digest, body); err != nil {
		return Item{}, "", err
	}
	item.Sum = hex.EncodeToString(digest.Sum(nil))
	return item, prefix, nil
}

func (s *sender) tail(src source, p string, offset int64, fresh Item) error {
	file, _, err := openRead(src.root, local(src.base, p))
	if file == nil {
		return errors.Join(err, fmt.Errorf("%s in %s changed while it was read", p, src.name))
	}
	defer file.Close()
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return err
	}
	frame := bare(fresh).frame(OpTail, src.name, p)
	frame.Offset, frame.Size = offset, fresh.Size-offset
	return s.frame(frame, s.sized(file, frame.Size, false))
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

type counted struct {
	r io.Reader
	s *sender
}

func (c counted) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.s.done += int64(n)
	if c.s.progress != nil && n > 0 {
		c.s.progress(c.s.done, c.s.total)
	}
	return n, err
}

func (s *sender) sized(r io.Reader, size int64, count bool) io.Reader {
	body := io.LimitReader(io.MultiReader(r, zeros{}), size)
	if count {
		return counted{body, s}
	}
	return body
}
