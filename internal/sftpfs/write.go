package sftpfs

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

const maxPatchSize = 16 << 20

// Write atomically replaces (or creates) a file. mode 0 keeps the existing
// permissions, or uses 0644 for a new file.
func (f *FS) Write(p, content string, mode os.FileMode) (string, error) {
	full := f.Resolve(p)
	if err := f.atomicWrite(full, []byte(content), mode); err != nil {
		return "", err
	}
	return fmt.Sprintf("wrote %s (%d bytes)", full, len(content)), nil
}

func (f *FS) atomicWrite(full string, data []byte, mode os.FileMode) error {
	// Follow a symlink so the link itself is preserved.
	target := full
	for i := 0; i < 8; i++ {
		li, err := f.C.Lstat(target)
		if err != nil || li.Mode()&os.ModeSymlink == 0 {
			break
		}
		l, err := f.C.ReadLink(target)
		if err != nil {
			break
		}
		if !path.IsAbs(l) {
			l = path.Join(path.Dir(target), l)
		}
		target = l
	}
	var uid, gid uint32
	haveOwner := false
	perm := os.FileMode(0o644)
	if fi, err := f.C.Stat(target); err == nil {
		if fi.IsDir() {
			return core.Errf(core.ErrBadRequest, "write: %s is a directory", full)
		}
		perm = fi.Mode().Perm()
		uid, gid, haveOwner = uidGid(fi)
	} else if !os.IsNotExist(err) {
		return wrapErr("write", full, err)
	}
	if mode != 0 {
		perm = mode.Perm()
	}

	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	dir, name := path.Split(target)
	tmp := path.Join(dir, "."+name+".sshmcp-"+hex.EncodeToString(rnd[:]))

	file, err := f.C.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return wrapErr("write", full, err)
	}
	cleanup := func() { _ = f.C.Remove(tmp) }
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		cleanup()
		return wrapErr("write", full, err)
	}
	if err := file.Close(); err != nil {
		cleanup()
		return wrapErr("write", full, err)
	}
	if err := f.C.Chmod(tmp, perm); err != nil {
		cleanup()
		return wrapErr("write", full, err)
	}
	if haveOwner {
		_ = f.C.Chown(tmp, int(uid), int(gid)) // best effort
	}
	if err := f.C.PosixRename(tmp, target); err != nil {
		// Server without posix-rename@openssh.com: remove then rename.
		_ = f.C.Remove(target)
		if err2 := f.C.Rename(tmp, target); err2 != nil {
			cleanup()
			return wrapErr("write", full, err2)
		}
	}
	return nil
}

// Patch replaces the single occurrence of old with new in a text file.
func (f *FS) Patch(p, old, new string) (string, error) {
	if old == "" {
		return "", core.Errf(core.ErrBadRequest, "patch: old must not be empty")
	}
	full := f.Resolve(p)
	fi, err := f.C.Stat(full)
	if err != nil {
		return "", wrapErr("patch", full, err)
	}
	if fi.IsDir() {
		return "", core.Errf(core.ErrBadRequest, "patch: %s is a directory", full)
	}
	if fi.Size() > maxPatchSize {
		return "", core.Errf(core.ErrBadRequest, "patch: %s is too large (%s)", full, humanSize(fi.Size()))
	}
	file, err := f.C.Open(full)
	if err != nil {
		return "", wrapErr("patch", full, err)
	}
	raw, err := io.ReadAll(file)
	_ = file.Close()
	if err != nil {
		return "", wrapErr("patch", full, err)
	}
	text := string(raw)
	switch n := strings.Count(text, old); {
	case n == 0:
		return "", core.Errf(core.ErrBadRequest, "patch: old text not found in %s", full)
	case n > 1:
		return "", core.Errf(core.ErrBadRequest, "patch: old text occurs %d times in %s; add context to make it unique", n, full)
	}
	out := strings.Replace(text, old, new, 1)
	if err := f.atomicWrite(full, []byte(out), 0); err != nil {
		return "", err
	}
	return fmt.Sprintf("patched %s: -%d +%d lines", full, lineCount(old), lineCount(new)), nil
}

func lineCount(s string) int {
	if s == "" {
		return 0
	}
	n := strings.Count(s, "\n")
	if !strings.HasSuffix(s, "\n") {
		n++
	}
	return n
}
