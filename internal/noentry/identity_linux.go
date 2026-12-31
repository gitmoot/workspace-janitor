//go:build linux

package noentry

import (
	"io/fs"
	"os"
	"syscall"

	"github.com/gitmoot/workspace-janitor/internal/core"
)

func identity(info fs.FileInfo) (core.FilesystemID, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return core.FilesystemID{}, false
	}
	return core.FilesystemID{Device: uint64(st.Dev), Inode: st.Ino}, true
}

func mountinfo() string {
	data, _ := os.ReadFile("/proc/self/mountinfo")
	return string(data)
}
