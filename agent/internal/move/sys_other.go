//go:build !linux

package move

import (
	"io/fs"
	"os"
)

const readFlags = 0

func owner(fs.FileInfo) (int, int) {
	return 0, 0
}

func syncFile(*os.File) error {
	return nil
}
