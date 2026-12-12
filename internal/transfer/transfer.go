// Package transfer copies files and directory trees between the machine
// running ssh-mcp ("local") and a host over SFTP, in either direction.
//
// Every copy is planned first: the whole tree is walked and every source and
// destination path is passed to the caller's checks before a single byte is
// written, so a denied path means nothing is copied. Files are written to a
// temporary name next to the destination and renamed into place, so readers
// never see a half-written file. Symlinks and special files are skipped and
// reported.
package transfer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// DefaultMaxFiles bounds the number of entries of one recursive copy.
const DefaultMaxFiles = 10000

// Options tune a copy.
type Options struct {
	// Recursive allows directories.
	Recursive bool
	// MaxFiles bounds files+directories of one copy (DefaultMaxFiles).
	MaxFiles int
	// CheckRemote vets a remote path (read for downloads, write for uploads).
	CheckRemote func(p string, write bool) error
	// CheckLocal vets a local path the same way.
	CheckLocal func(p string, write bool) error
}

func (o *Options) maxFiles() int {
	if o.MaxFiles > 0 {
		return o.MaxFiles
	}
	return DefaultMaxFiles
}

func (o *Options) checkRemote(p string, write bool) error {
	if o.CheckRemote == nil {
		return nil
	}
	return o.CheckRemote(p, write)
}

func (o *Options) checkLocal(p string, write bool) error {
	if o.CheckLocal == nil {
		return nil
	}
	return o.CheckLocal(p, write)
}

// Result summarizes a finished copy.
type Result struct {
	Src      string        `json:"src"`
	Dst      string        `json:"dst"` // final destination path
	Files    int           `json:"files"`
	Dirs     int           `json:"dirs"` // directories created or reused
	Bytes    int64         `json:"bytes"`
	Skipped  []string      `json:"skipped,omitempty"` // symlinks and special files (source paths)
	Duration time.Duration `json:"duration"`
}

// item is one planned entry.
type item struct {
	src, dst string
	dir      bool
	mode     os.FileMode
	size     int64
}

// plan is the full list of entries, directories before their contents.
type plan struct {
	items   []item
	skipped []string
}

func (p *plan) add(it item, max int) error {
	if len(p.items) >= max {
		return core.Errf(core.ErrBadRequest, "too many files (more than %d); copy a smaller tree", max)
	}
	p.items = append(p.items, it)
	return nil
}

// statFn is Stat for one side of a copy.
type statFn func(p string) (os.FileInfo, error)

// destination picks the final destination path, scp style: an existing
// directory (or a path ending in "/") receives the source under its own name.
func destination(stat statFn, join func(...string) string, dst, srcBase string, srcIsDir bool) (string, error) {
	slash := strings.HasSuffix(dst, "/") && len(dst) > 1
	fi, err := stat(dst)
	switch {
	case err == nil && fi.IsDir():
		return join(dst, srcBase), nil
	case err == nil && srcIsDir:
		return "", core.Errf(core.ErrBadRequest, "destination %s exists and is not a directory", dst)
	case err == nil:
		return dst, nil
	case !errors.Is(err, os.ErrNotExist):
		return "", core.Errf(core.ErrBadRequest, "destination %s: %v", dst, err)
	case slash:
		return "", core.Errf(core.ErrNotFound, "destination directory %s does not exist", dst)
	}
	return dst, nil
}

// checkTarget rejects writing a file over a directory and vice versa.
func checkTarget(stat statFn, it item) error {
	fi, err := stat(it.dst)
	if err != nil {
		return nil
	}
	if it.dir && !fi.IsDir() {
		return core.Errf(core.ErrBadRequest, "%s exists and is not a directory", it.dst)
	}
	if !it.dir && fi.IsDir() {
		return core.Errf(core.ErrBadRequest, "%s is a directory", it.dst)
	}
	return nil
}

// copyCtx copies src to dst, aborting when ctx ends by closing closer.
func copyCtx(ctx context.Context, closer io.Closer, do func() (int64, error)) (int64, error) {
	stop := context.AfterFunc(ctx, func() { _ = closer.Close() })
	n, err := do()
	if !stop() && ctx.Err() != nil {
		return n, ctx.Err()
	}
	return n, err
}

// ioErr converts an os/sftp error into a typed core error.
func ioErr(op, p string, err error) error {
	var ce *core.Error
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ce):
		return err
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return core.Errf(core.ErrBadRequest, "%s %s: %v", op, p, err)
	case errors.Is(err, os.ErrNotExist):
		return core.Errf(core.ErrNotFound, "%s %s: not found", op, p)
	case errors.Is(err, os.ErrPermission):
		return core.Errf(core.ErrForbidden, "%s %s: permission denied", op, p)
	}
	return core.Errf(core.ErrInternal, "%s %s: %v", op, p, err)
}

// tmpName is the temporary name a file is written to before the rename.
func tmpName(name string) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return "." + name + ".sshmcp-" + hex.EncodeToString(b[:])
}
