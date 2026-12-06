// Package sftpfs implements the fs tool operations (read, ls, stat, write,
// patch) on top of an SFTP client. Policy checks are the caller's job; use
// Resolve to obtain the exact path that will be accessed.
package sftpfs

import (
	"errors"
	"fmt"
	"os"
	"path"
	"strings"

	"github.com/pkg/sftp"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

const (
	defaultMaxRead  = 256 << 10
	defaultMaxLines = 200
)

// FS performs file operations over SFTP.
type FS struct {
	C        *sftp.Client
	Cwd      string // base for relative paths
	MaxRead  int64  // max bytes of text returned by Read (default 256KiB)
	MaxLines int    // max lines returned by Read (default 200)
}

func (f *FS) maxRead() int64 {
	if f.MaxRead > 0 {
		return f.MaxRead
	}
	return defaultMaxRead
}

func (f *FS) maxLines() int {
	if f.MaxLines > 0 {
		return f.MaxLines
	}
	return defaultMaxLines
}

// Resolve joins a possibly relative path with Cwd and cleans it.
func (f *FS) Resolve(p string) string {
	if strings.HasPrefix(p, "~") || path.IsAbs(p) || f.Cwd == "" {
		return path.Clean(p)
	}
	return path.Join(f.Cwd, p)
}

// wrapErr converts an SFTP/os error into a typed core error.
func wrapErr(op, p string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, os.ErrNotExist):
		return core.Errf(core.ErrNotFound, "%s: %s: not found", op, p)
	case errors.Is(err, os.ErrPermission):
		return core.Errf(core.ErrForbidden, "%s: %s: permission denied", op, p)
	default:
		return core.Errf(core.ErrInternal, "%s: %s: %v", op, p, err)
	}
}

func humanSize(n int64) string {
	const units = "KMGT"
	if n < 1024 {
		return fmt.Sprintf("%dB", n)
	}
	v := float64(n)
	i := -1
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	return fmt.Sprintf("%.1f%c", v, units[i])
}

// uidGid extracts numeric owner ids from an SFTP file info.
func uidGid(fi os.FileInfo) (uid, gid uint32, ok bool) {
	if st, isSt := fi.Sys().(*sftp.FileStat); isSt {
		return st.UID, st.GID, true
	}
	return 0, 0, false
}
