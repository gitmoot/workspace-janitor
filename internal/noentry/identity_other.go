//go:build !linux

package noentry

import (
	"io/fs"

	"github.com/gitmoot/workspace-janitor/internal/core"
)

// Off Linux a listed directory is held by path only.
func identity(fs.FileInfo) (core.FilesystemID, bool) { return core.FilesystemID{}, false }

func mountinfo() string { return "" }
