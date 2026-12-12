package transfer

import (
	"context"
	"os"
	"path"
	"path/filepath"
	"time"

	"github.com/pkg/sftp"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// Download copies the remote file or tree src to local dst. Both paths must
// be absolute.
func Download(ctx context.Context, c *sftp.Client, src, dst string, o Options) (Result, error) {
	start := time.Now()
	res := Result{Src: src}
	if err := o.checkRemote(src, false); err != nil {
		return res, err
	}
	fi, err := c.Stat(src)
	if err != nil {
		return res, ioErr("download", src, err)
	}
	if err := sourceKind(fi, src, o.Recursive); err != nil {
		return res, err
	}
	final, err := destination(os.Stat, filepath.Join, dst, path.Base(src), fi.IsDir())
	if err != nil {
		return res, err
	}
	res.Dst = final

	p := &plan{}
	if err := planRemote(c, p, src, final, fi, o, true); err != nil {
		return res, err
	}
	if err := checkTarget(os.Stat, p.items[0]); err != nil {
		return res, err
	}
	res.Skipped = p.skipped
	for _, it := range p.items {
		if err := ctx.Err(); err != nil {
			return res, ioErr("download", it.src, err)
		}
		if it.dir {
			if err := localMkdir(it.dst, it.mode); err != nil {
				return res, err
			}
			res.Dirs++
			continue
		}
		n, err := getFile(ctx, c, it)
		if err != nil {
			return res, err
		}
		res.Files++
		res.Bytes += n
	}
	res.Duration = time.Since(start)
	return res, nil
}

// planRemote walks the remote source (directories first) and vets every
// path. Entries come from ReadDir, which does not follow symlinks.
func planRemote(c *sftp.Client, p *plan, src, dst string, fi os.FileInfo, o Options, top bool) error {
	if !top {
		if !fi.IsDir() && !fi.Mode().IsRegular() {
			p.skipped = append(p.skipped, src)
			return nil
		}
		if err := o.checkRemote(src, false); err != nil {
			return err
		}
	}
	if err := o.checkLocal(dst, true); err != nil {
		return err
	}
	if err := p.add(item{src: src, dst: dst, dir: fi.IsDir(), mode: fi.Mode(), size: fi.Size()}, o.maxFiles()); err != nil {
		return err
	}
	if !fi.IsDir() {
		return nil
	}
	entries, err := c.ReadDir(src)
	if err != nil {
		return ioErr("download", src, err)
	}
	for _, e := range entries {
		if err := planRemote(c, p, path.Join(src, e.Name()), filepath.Join(dst, e.Name()), e, o, false); err != nil {
			return err
		}
	}
	return nil
}

// localMkdir creates a directory unless it already exists.
func localMkdir(p string, mode os.FileMode) error {
	if fi, err := os.Stat(p); err == nil {
		if fi.IsDir() {
			return nil
		}
		return core.Errf(core.ErrBadRequest, "%s exists and is not a directory", p)
	}
	if err := os.Mkdir(p, mode.Perm()|0o700); err != nil {
		return ioErr("mkdir", p, err)
	}
	return nil
}

// getFile writes one local file atomically. An existing target keeps its
// permissions.
func getFile(ctx context.Context, c *sftp.Client, it item) (int64, error) {
	rf, err := c.Open(it.src)
	if err != nil {
		return 0, ioErr("download", it.src, err)
	}
	defer rf.Close()
	perm := it.mode.Perm()
	if fi, err := os.Stat(it.dst); err == nil {
		perm = fi.Mode().Perm()
	}
	dir, name := filepath.Split(it.dst)
	tmp, err := os.OpenFile(filepath.Join(dir, tmpName(name)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, ioErr("download", it.dst, err)
	}
	n, err := copyCtx(ctx, rf, func() (int64, error) { return rf.WriteTo(tmp) })
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), perm)
	}
	if err == nil {
		err = os.Rename(tmp.Name(), it.dst)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return n, ioErr("download", it.dst, err)
	}
	return n, nil
}
