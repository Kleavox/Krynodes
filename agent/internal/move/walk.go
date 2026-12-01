package move

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"unicode/utf8"
)

type Roots map[string]string

type Item struct {
	Type  string `json:"type"`
	Mode  uint32 `json:"mode,omitempty"`
	UID   int    `json:"uid,omitempty"`
	GID   int    `json:"gid,omitempty"`
	MTime int64  `json:"mtime,omitempty"`
	Size  int64  `json:"size,omitempty"`
	Link  string `json:"link,omitempty"`
	Sum   string `json:"sum,omitempty"`
}

type Manifest map[string]map[string]Item

func Walk(roots Roots) (Manifest, error) {
	manifest := Manifest{}
	for name, path := range roots {
		root, base, err := openRoot(path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		items, err := walkIn(name, root, base)
		if root != nil {
			root.Close()
		}
		if err != nil {
			return nil, err
		}
		manifest[name] = items
	}
	return manifest, nil
}

func openRoot(path string) (*os.Root, string, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	switch {
	case info.IsDir():
		root, err := os.OpenRoot(path)
		return root, ".", err
	case info.Mode().IsRegular():
		root, err := os.OpenRoot(filepath.Dir(path))
		return root, filepath.Base(path), err
	}
	return nil, "", fmt.Errorf("%s is neither a directory nor a file", path)
}

func walkIn(name string, root *os.Root, base string) (map[string]Item, error) {
	w := walker{name: name, root: root, items: map[string]Item{}}
	if root == nil {
		return w.items, nil
	}
	if base != "." {
		info, err := root.Lstat(base)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if item, ok := itemOf(info); ok && item.Type == TypeFile {
			w.items["."] = item
		}
		return w.items, nil
	}
	if err := fs.WalkDir(root.FS(), ".", w.visit); err != nil {
		return nil, err
	}
	return w.items, nil
}

type walker struct {
	name  string
	root  *os.Root
	items map[string]Item
}

func (w walker) visit(path string, _ fs.DirEntry, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", w.name, err)
	}
	if !utf8.ValidString(path) {
		return fmt.Errorf("%s holds a file name that is not valid UTF-8, so it cannot move", w.name)
	}
	name := filepath.FromSlash(path)
	info, err := w.root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: %w", w.name, err)
	}
	item, ok := itemOf(info)
	if !ok {
		return nil
	}
	if item.Type == TypeLink {
		item.Link, err = w.root.Readlink(name)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %w", w.name, err)
		}
		if !utf8.ValidString(item.Link) {
			return fmt.Errorf("%s holds a link whose target is not valid UTF-8, so it cannot move", w.name)
		}
	}
	w.items[path] = item
	return nil
}

func itemOf(info fs.FileInfo) (Item, bool) {
	uid, gid := owner(info)
	item := Item{UID: uid, GID: gid}
	mode := info.Mode()
	switch {
	case mode.IsRegular():
		item.Type, item.Size = TypeFile, info.Size()
	case mode.IsDir():
		item.Type = TypeDir
	case mode&fs.ModeSymlink != 0:
		item.Type = TypeLink
		return item, true
	default:
		return Item{}, false
	}
	item.Mode = uint32(mode.Perm())
	if mode&fs.ModeSetuid != 0 {
		item.Mode |= 0o4000
	}
	if mode&fs.ModeSetgid != 0 {
		item.Mode |= 0o2000
	}
	if mode&fs.ModeSticky != 0 {
		item.Mode |= 0o1000
	}
	item.MTime = info.ModTime().UnixNano()
	return item, true
}

func (i Item) normal() Item {
	i.Mode &= 0o1777
	switch i.Type {
	case TypeDir:
		i.Size, i.Link, i.Sum = 0, "", ""
	case TypeLink:
		i.Mode, i.MTime, i.Size, i.Sum = 0, 0, 0, ""
	default:
		i.Link = ""
	}
	return i
}

func (i Item) frame(op, root, path string) Frame {
	return Frame{Op: op, Root: root, Path: path, Type: i.Type, Mode: i.Mode, UID: i.UID, GID: i.GID, MTime: i.MTime, Size: i.Size, Link: i.Link, Sum: i.Sum}
}

func (f Frame) item() Item {
	return Item{Type: f.Type, Mode: f.Mode, UID: f.UID, GID: f.GID, MTime: f.MTime, Size: f.Size, Link: f.Link, Sum: f.Sum}.normal()
}

func local(base, path string) string {
	if path == "." {
		return base
	}
	return filepath.FromSlash(path)
}

func openRead(root *os.Root, name string) (*os.File, fs.FileInfo, error) {
	before, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil || !before.Mode().IsRegular() {
		return nil, nil, err
	}
	file, err := root.OpenFile(name, os.O_RDONLY|readFlags, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) {
		file.Close()
		return nil, nil, err
	}
	return file, info, nil
}
