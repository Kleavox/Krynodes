//go:build linux

package move

import (
	"io/fs"
	"os"
	"syscall"
)

const readFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

func owner(info fs.FileInfo) (int, int) {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return int(stat.Uid), int(stat.Gid)
	}
	return 0, 0
}

func syncFile(f *os.File) error {
	return f.Sync()
}
