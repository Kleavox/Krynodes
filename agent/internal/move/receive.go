package move

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

type Limits struct {
	Bytes int64
	Files int64
}

type place struct {
	root *os.Root
	base string
}

type receiver struct {
	roots  Roots
	limits Limits
	places map[string]*place
	got    Manifest
	want   Manifest
	dirs   map[string]map[string]bool
	bytes  int64
	files  int64
	sums   int64
	held   int64
	items  int64
	chown  bool
}

func Receive(r io.Reader, roots Roots, limits Limits) (Manifest, error) {
	if err := separate(roots); err != nil {
		return nil, err
	}
	v := &receiver{roots: roots, limits: limits, places: map[string]*place{}, got: Manifest{}, want: Manifest{}, dirs: map[string]map[string]bool{}, chown: os.Geteuid() == 0}
	defer v.close()
	for ends := 0; ends < 2; {
		f, err := ReadFrame(r)
		if err != nil {
			return nil, err
		}
		switch {
		case f.Op == OpWait:
		case f.Op == OpEnd:
			if err := v.settle(); err != nil {
				return nil, err
			}
			ends++
			v.bytes, v.files = 0, 0
		case f.Op == OpSum && ends == 1:
			if err := v.sum(f); err != nil {
				return nil, err
			}
		case f.Op == OpEntry || f.Op == OpTail || f.Op == OpDelete:
			if err := v.apply(r, f); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("the source sent %s while copying", clip(f.Op))
		}
	}
	if err := Check(v.got, v.want); err != nil {
		return nil, err
	}
	return v.got, nil
}

func separate(roots Roots) error {
	names := slices.Sorted(maps.Keys(roots))
	for i, a := range names {
		if !filepath.IsAbs(roots[a]) {
			return fmt.Errorf("%s is not at an absolute path", a)
		}
		for _, b := range names[i+1:] {
			if within(roots[a], roots[b]) || within(roots[b], roots[a]) {
				return fmt.Errorf("%s and %s overlap", a, b)
			}
		}
	}
	return nil
}

func within(outer, inner string) bool {
	rel, err := filepath.Rel(outer, inner)
	return err == nil && (rel == "." || filepath.IsLocal(rel))
}

func validPath(p string) bool {
	if p == "." {
		return true
	}
	return len(p) <= maxPath && !strings.ContainsRune(p, 0) && fs.ValidPath(p) && filepath.IsLocal(filepath.FromSlash(p))
}

func clip(text string) string {
	if len(text) > 64 {
		return fmt.Sprintf("%q…", text[:64])
	}
	return fmt.Sprintf("%q", text)
}

func (v *receiver) check(f Frame) error {
	if _, ok := v.roots[f.Root]; !ok {
		return fmt.Errorf("the source sent the unknown root %s", clip(f.Root))
	}
	if !validPath(f.Path) {
		return fmt.Errorf("the source sent the path %s in %s", clip(f.Path), f.Root)
	}
	if f.Op == OpDelete {
		if f.Path == "." {
			return fmt.Errorf("the source asked to delete %s itself", f.Root)
		}
		return nil
	}
	switch f.Type {
	case TypeDir, TypeFile:
	case TypeLink, "fifo", "socket":
		if f.Path == "." || f.Op == OpTail {
			return fmt.Errorf("%s in %s cannot be a %s", f.Path, f.Root, f.Type)
		}
	default:
		return fmt.Errorf("%s in %s is a %s, which cannot move", clip(f.Path), f.Root, clip(f.Type))
	}
	if f.Op == OpTail && f.Type != TypeFile {
		return fmt.Errorf("%s in %s grew but is not a file", f.Path, f.Root)
	}
	if f.Type == TypeLink && (f.Link == "" || len(f.Link) > maxPath || strings.ContainsRune(f.Link, 0)) {
		return fmt.Errorf("%s in %s links to an impossible path", f.Path, f.Root)
	}
	if f.UID < 0 || f.GID < 0 {
		return fmt.Errorf("%s in %s has an impossible owner", f.Path, f.Root)
	}
	return nil
}

func (v *receiver) sum(f Frame) error {
	if _, ok := v.roots[f.Root]; !ok || !validPath(f.Path) {
		return fmt.Errorf("the source sent a sum for %s in %s", clip(f.Path), clip(f.Root))
	}
	if v.sums++; v.sums > v.limits.Files {
		return errors.New("the source sent more sums than it announced")
	}
	if v.want[f.Root] == nil {
		v.want[f.Root] = map[string]Item{}
	}
	v.want[f.Root][f.Path] = f.item()
	return nil
}

func (v *receiver) apply(r io.Reader, f Frame) error {
	if err := v.check(f); err != nil {
		return err
	}
	if f.Op != OpDelete {
		if v.files++; v.files > v.limits.Files {
			return errors.New("the source sent more entries than it announced")
		}
	}
	if f.body() {
		if f.Size > v.limits.Bytes-v.bytes {
			return errors.New("the source sent more bytes than it announced")
		}
		v.bytes += f.Size
	}
	if f.Type == "fifo" || f.Type == "socket" {
		return nil
	}
	if err := v.room(f); err != nil {
		return err
	}
	p, err := v.place(f)
	if err != nil {
		return err
	}
	if p.base == "." && f.Path == "." && f.Type != TypeDir || p.base != "." && (f.Path != "." || f.Type != TypeFile) {
		return fmt.Errorf("%s in %s does not match the kind of root it is", f.Path, f.Root)
	}
	if err := v.parents(p, f); err != nil {
		return err
	}
	name := local(p.base, f.Path)
	switch {
	case f.Op == OpDelete:
		return v.remove(p, f, name)
	case f.Op == OpTail:
		return v.tail(r, p, f, name)
	case f.Type == TypeDir:
		return v.dir(p, f, name)
	case f.Type == TypeLink:
		return v.link(p, f, name)
	case f.Sum != "":
		return v.touch(p, f, name)
	}
	return v.file(r, p, f, name)
}

func (v *receiver) place(f Frame) (*place, error) {
	if p := v.places[f.Root]; p != nil {
		return p, nil
	}
	abs := v.roots[f.Root]
	root, base, err := openRoot(abs)
	if err != nil {
		return nil, err
	}
	if root == nil {
		if f.Op != OpEntry || f.Path != "." {
			return nil, fmt.Errorf("%s does not exist on this server", f.Root)
		}
		dir := abs
		if f.Type == TypeFile {
			dir, base = filepath.Dir(abs), filepath.Base(abs)
		} else {
			base = "."
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		if root, err = os.OpenRoot(dir); err != nil {
			return nil, err
		}
	}
	p := &place{root: root, base: base}
	v.places[f.Root] = p
	return p, nil
}

func (v *receiver) parents(p *place, f Frame) error {
	for dir := path.Dir(f.Path); dir != "."; dir = path.Dir(dir) {
		info, err := p.root.Lstat(filepath.FromSlash(dir))
		if err != nil || !info.IsDir() {
			return fmt.Errorf("%s in %s is not inside a directory", clip(f.Path), f.Root)
		}
	}
	return nil
}

func (v *receiver) close() {
	for _, p := range v.places {
		p.root.Close()
	}
}

func (v *receiver) room(f Frame) error {
	if f.Op == OpDelete {
		return nil
	}
	old, had := v.got[f.Root][f.Path]
	if !had && v.items >= v.limits.Files {
		return errors.New("the source sent more entries than it announced")
	}
	if !f.body() {
		return nil
	}
	held := v.held + f.Size
	if had && f.Op != OpTail {
		held -= old.Size
		if old.Type == TypeDir {
			for name, item := range v.got[f.Root] {
				if strings.HasPrefix(name, f.Path+"/") {
					held -= item.Size
				}
			}
		}
	}
	if held > v.limits.Bytes {
		return errors.New("the source sent more bytes than it announced")
	}
	return nil
}

func (v *receiver) record(f Frame, item Item) {
	if v.got[f.Root] == nil {
		v.got[f.Root] = map[string]Item{}
	}
	v.drop(f.Root, f.Path)
	v.got[f.Root][f.Path] = item
	v.held += item.Size
	v.items++
}

func (v *receiver) drop(root, p string) {
	if old, ok := v.got[root][p]; ok {
		v.held -= old.Size
		v.items--
		delete(v.got[root], p)
	}
}

func (v *receiver) forget(root, p string) {
	v.drop(root, p)
	for name := range v.got[root] {
		if strings.HasPrefix(name, p+"/") {
			v.drop(root, name)
		}
	}
}

func (v *receiver) mark(root, dir string) {
	if v.dirs[root] == nil {
		v.dirs[root] = map[string]bool{}
	}
	v.dirs[root][dir] = true
}

func (v *receiver) changed(p *place, f Frame) {
	if p.base == "." {
		v.mark(f.Root, path.Dir(f.Path))
	}
}

func (v *receiver) clear(p *place, f Frame, name string) error {
	if _, err := p.root.Lstat(name); errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err := p.root.RemoveAll(name); err != nil {
		return err
	}
	v.forget(f.Root, f.Path)
	v.changed(p, f)
	return nil
}

func (v *receiver) remove(p *place, f Frame, name string) error {
	if err := v.clear(p, f, name); err != nil {
		return err
	}
	v.forget(f.Root, f.Path)
	return nil
}

func (v *receiver) dir(p *place, f Frame, name string) error {
	if info, err := p.root.Lstat(name); err != nil || !info.IsDir() {
		if err := v.clear(p, f, name); err != nil {
			return err
		}
		if err := p.root.Mkdir(name, 0o700); err != nil {
			return err
		}
		v.changed(p, f)
	}
	v.record(f, f.item())
	v.mark(f.Root, f.Path)
	return nil
}

func (v *receiver) link(p *place, f Frame, name string) error {
	if err := v.clear(p, f, name); err != nil {
		return err
	}
	if err := p.root.Symlink(f.Link, name); err != nil {
		return err
	}
	item := f.item()
	v.record(f, item)
	v.changed(p, f)
	return v.meta(p, name, item)
}

func (v *receiver) file(r io.Reader, p *place, f Frame, name string) error {
	if err := v.clear(p, f, name); err != nil {
		return err
	}
	file, err := p.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	v.changed(p, f)
	digest := sha256.New()
	_, err = io.CopyN(io.MultiWriter(file, digest), r, f.Size)
	if closed := file.Close(); err == nil {
		err = closed
	}
	if err != nil {
		return unexpected(err)
	}
	item := f.item()
	item.Sum = hex.EncodeToString(digest.Sum(nil))
	v.record(f, item)
	return v.meta(p, name, item)
}

func (v *receiver) touch(p *place, f Frame, name string) error {
	old, ok := v.got[f.Root][f.Path]
	info, err := p.root.Lstat(name)
	if !ok || old.Type != TypeFile || old.Sum != f.Sum || old.Size != f.Size || err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("%s in %s changed without its content", f.Path, f.Root)
	}
	item := f.item()
	v.record(f, item)
	return v.meta(p, name, item)
}

func (v *receiver) tail(r io.Reader, p *place, f Frame, name string) error {
	old, ok := v.got[f.Root][f.Path]
	info, err := p.root.Lstat(name)
	if !ok || old.Type != TypeFile || old.Size != f.Offset || err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("%s in %s grew from a start this server does not have", f.Path, f.Root)
	}
	file, err := p.root.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	digest := sha256.New()
	_, err = io.CopyN(digest, file, f.Offset)
	if err == nil && hex.EncodeToString(digest.Sum(nil)) != old.Sum {
		err = fmt.Errorf("the start of %s in %s changed on this server", f.Path, f.Root)
	}
	if err == nil {
		_, err = io.CopyN(io.MultiWriter(file, digest), r, f.Size)
		err = unexpected(err)
	}
	if err == nil {
		err = file.Truncate(f.Offset + f.Size)
	}
	if closed := file.Close(); err == nil {
		err = closed
	}
	if err != nil {
		return err
	}
	item := f.item()
	item.Size, item.Sum = f.Offset+f.Size, hex.EncodeToString(digest.Sum(nil))
	v.record(f, item)
	return v.meta(p, name, item)
}

func (v *receiver) meta(p *place, name string, item Item) error {
	if v.chown {
		if err := p.root.Lchown(name, item.UID, item.GID); err != nil {
			return err
		}
	}
	if item.Type == TypeLink {
		return nil
	}
	mode := fs.FileMode(item.Mode & 0o777)
	if item.Mode&0o1000 != 0 {
		mode |= fs.ModeSticky
	}
	if err := p.root.Chmod(name, mode); err != nil {
		return err
	}
	when := time.Unix(0, item.MTime)
	return p.root.Chtimes(name, when, when)
}

func (v *receiver) settle() error {
	for root, dirs := range v.dirs {
		p := v.places[root]
		for dir := range dirs {
			if item, ok := v.got[root][dir]; ok && item.Type == TypeDir {
				if err := v.meta(p, local(p.base, dir), item); err != nil {
					return err
				}
			}
		}
	}
	v.dirs = map[string]map[string]bool{}
	return nil
}

func Check(got, want Manifest) error {
	for _, root := range union(got, want) {
		have, need := got[root], want[root]
		for _, p := range union(have, need) {
			a, inGot := have[p]
			b, inWant := need[p]
			switch {
			case !inGot:
				return fmt.Errorf("%s in %s is missing", p, root)
			case !inWant:
				return fmt.Errorf("%s in %s is extra", p, root)
			case a.normal() != b.normal():
				return fmt.Errorf("%s in %s differs", p, root)
			}
		}
	}
	return nil
}

func union[V any](a, b map[string]V) []string {
	keys := slices.Collect(maps.Keys(a))
	for key := range b {
		if _, ok := a[key]; !ok {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	return keys
}

func Sync(roots Roots) error {
	for _, abs := range roots {
		root, base, err := openRoot(abs)
		if err != nil {
			return err
		}
		if root == nil {
			continue
		}
		err = syncIn(root, base)
		root.Close()
		if err == nil && base == "." {
			err = syncPath(filepath.Dir(abs))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func syncIn(root *os.Root, base string) error {
	if base != "." {
		if err := syncOne(root, base); err != nil {
			return err
		}
		return syncOne(root, ".")
	}
	return fs.WalkDir(root.FS(), ".", func(p string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || entry.Type().IsRegular() {
			return syncOne(root, filepath.FromSlash(p))
		}
		return nil
	})
}

func syncOne(root *os.Root, name string) error {
	file, err := root.OpenFile(name, os.O_RDONLY|readFlags, 0)
	if err != nil {
		return err
	}
	err = syncFile(file)
	if closed := file.Close(); err == nil {
		err = closed
	}
	return err
}

func syncPath(dir string) error {
	file, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = syncFile(file)
	if closed := file.Close(); err == nil {
		err = closed
	}
	return err
}
