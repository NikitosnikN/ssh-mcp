package transfer

import (
	"context"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"time"

	"github.com/pkg/sftp"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// Upload copies the local file or tree src to remote dst. Both paths must
// be absolute.
func Upload(ctx context.Context, c *sftp.Client, src, dst string, o Options) (Result, error) {
	start := time.Now()
	res := Result{Src: src}
	if err := o.checkLocal(src, false); err != nil {
		return res, err
	}
	fi, err := os.Stat(src)
	if err != nil {
		return res, ioErr("upload", src, err)
	}
	if err := sourceKind(fi, src, o.Recursive); err != nil {
		return res, err
	}
	final, err := destination(c.Stat, path.Join, dst, filepath.Base(src), fi.IsDir())
	if err != nil {
		return res, err
	}
	res.Dst = final

	p, err := planLocal(src, final, fi, o)
	if err != nil {
		return res, err
	}
	if err := checkTarget(c.Stat, p.items[0]); err != nil {
		return res, err
	}
	res.Skipped = p.skipped
	for _, it := range p.items {
		if err := ctx.Err(); err != nil {
			return res, ioErr("upload", it.src, err)
		}
		if it.dir {
			if err := remoteMkdir(c, it.dst, it.mode); err != nil {
				return res, err
			}
			res.Dirs++
			continue
		}
		n, err := putFile(ctx, c, it)
		if err != nil {
			return res, err
		}
		res.Files++
		res.Bytes += n
	}
	res.Duration = time.Since(start)
	return res, nil
}

// sourceKind accepts regular files, and directories when recursive.
func sourceKind(fi os.FileInfo, p string, recursive bool) error {
	switch {
	case fi.IsDir() && !recursive:
		return core.Errf(core.ErrBadRequest, "%s is a directory (use recursive)", p)
	case !fi.IsDir() && !fi.Mode().IsRegular():
		return core.Errf(core.ErrBadRequest, "%s is not a regular file", p)
	}
	return nil
}

// planLocal walks the local source and vets every path.
func planLocal(src, final string, fi os.FileInfo, o Options) (*plan, error) {
	p := &plan{}
	if !fi.IsDir() {
		if err := o.checkRemote(final, true); err != nil {
			return nil, err
		}
		return p, p.add(item{src: src, dst: final, mode: fi.Mode(), size: fi.Size()}, o.maxFiles())
	}
	err := filepath.WalkDir(src, func(lp string, d fs.DirEntry, err error) error {
		if err != nil {
			return ioErr("upload", lp, err)
		}
		rel, _ := filepath.Rel(src, lp)
		rp := path.Join(final, filepath.ToSlash(rel))
		info, err := d.Info()
		if err != nil {
			return ioErr("upload", lp, err)
		}
		if !d.IsDir() && !info.Mode().IsRegular() {
			p.skipped = append(p.skipped, lp)
			return nil
		}
		if lp != src {
			if err := o.checkLocal(lp, false); err != nil {
				return err
			}
		}
		if err := o.checkRemote(rp, true); err != nil {
			return err
		}
		return p.add(item{src: lp, dst: rp, dir: d.IsDir(), mode: info.Mode(), size: info.Size()}, o.maxFiles())
	})
	if err != nil {
		return nil, err
	}
	return p, nil
}

// remoteMkdir creates a directory unless it already exists.
func remoteMkdir(c *sftp.Client, p string, mode os.FileMode) error {
	if fi, err := c.Stat(p); err == nil {
		if fi.IsDir() {
			return nil
		}
		return core.Errf(core.ErrBadRequest, "%s exists and is not a directory", p)
	}
	if err := c.Mkdir(p); err != nil {
		return ioErr("mkdir", p, err)
	}
	if err := c.Chmod(p, mode.Perm()|0o700); err != nil {
		return ioErr("chmod", p, err)
	}
	return nil
}

// putFile writes one file atomically: a temporary file next to the target,
// renamed into place. An existing target keeps its permissions and owner.
func putFile(ctx context.Context, c *sftp.Client, it item) (int64, error) {
	lf, err := os.Open(it.src)
	if err != nil {
		return 0, ioErr("upload", it.src, err)
	}
	defer lf.Close()

	perm := it.mode.Perm()
	var uid, gid int
	haveOwner := false
	if fi, err := c.Stat(it.dst); err == nil {
		perm = fi.Mode().Perm()
		if st, ok := fi.Sys().(*sftp.FileStat); ok {
			uid, gid, haveOwner = int(st.UID), int(st.GID), true
		}
	}
	dir, name := path.Split(it.dst)
	tmp := path.Join(dir, tmpName(name))
	rf, err := c.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return 0, ioErr("upload", it.dst, err)
	}
	n, err := copyCtx(ctx, rf, func() (int64, error) { return rf.ReadFromWithConcurrency(lf, 0) })
	if cerr := rf.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = c.Chmod(tmp, perm)
	}
	if err == nil && haveOwner {
		_ = c.Chown(tmp, uid, gid) // best effort, as fs write does
	}
	if err == nil {
		if err = c.PosixRename(tmp, it.dst); err != nil {
			// Servers without posix-rename@openssh.com: remove, then rename.
			_ = c.Remove(it.dst)
			err = c.Rename(tmp, it.dst)
		}
	}
	if err != nil {
		_ = c.Remove(tmp)
		return n, ioErr("upload", it.dst, err)
	}
	return n, nil
}
