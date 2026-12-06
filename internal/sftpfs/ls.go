package sftpfs

import (
	"fmt"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

const maxLsEntries = 500

// entryLine formats one entry: `d 0755 1000:1000 4.0K 2026-12-01 name/`.
// full is the entry's path, used to read a symlink target.
func (f *FS) entryLine(fi os.FileInfo, name, full string) string {
	kind := "-"
	suffix := ""
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		kind = "l"
		if t, err := f.C.ReadLink(full); err == nil {
			suffix = " -> " + t
		}
	case fi.IsDir():
		kind = "d"
		name += "/"
	case fi.Mode()&os.ModeNamedPipe != 0:
		kind = "p"
	case fi.Mode()&os.ModeSocket != 0:
		kind = "s"
	case fi.Mode()&os.ModeDevice != 0:
		kind = "b"
	}
	owner := "?"
	if u, g, ok := uidGid(fi); ok {
		owner = fmt.Sprintf("%d:%d", u, g)
	}
	return fmt.Sprintf("%s %04o %s %s %s %s%s", kind, permBits(fi.Mode()), owner,
		humanSize(fi.Size()), fi.ModTime().Format("2006-01-02"), name, suffix)
}

// permBits returns the permission bits including setuid/setgid/sticky in
// their octal positions.
func permBits(m os.FileMode) uint32 {
	v := uint32(m.Perm())
	if m&os.ModeSetuid != 0 {
		v |= 04000
	}
	if m&os.ModeSetgid != 0 {
		v |= 02000
	}
	if m&os.ModeSticky != 0 {
		v |= 01000
	}
	return v
}

// Ls lists a directory compactly, sorted by name, capped at 500 entries.
func (f *FS) Ls(p string) (string, error) {
	full := f.Resolve(p)
	fi, err := f.C.Stat(full)
	if err != nil {
		return "", wrapErr("ls", full, err)
	}
	if !fi.IsDir() {
		return f.entryLine(fi, path.Base(full), full) + "\n", nil
	}
	ents, err := f.C.ReadDir(full)
	if err != nil {
		return "", wrapErr("ls", full, err)
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	var b strings.Builder
	fmt.Fprintf(&b, "%s (%d entries)\n", full, len(ents))
	for i, e := range ents {
		if i >= maxLsEntries {
			fmt.Fprintf(&b, "… %d more entries not shown\n", len(ents)-i)
			break
		}
		b.WriteString(f.entryLine(e, e.Name(), path.Join(full, e.Name())))
		b.WriteByte('\n')
	}
	return b.String(), nil
}

// Stat describes each path on one line; missing paths report "not found".
func (f *FS) Stat(paths []string) (string, error) {
	if len(paths) == 0 {
		return "", core.Errf(core.ErrBadRequest, "stat: no paths given")
	}
	var b strings.Builder
	for _, p := range paths {
		full := f.Resolve(p)
		fi, err := f.C.Lstat(full)
		switch {
		case err == nil:
			fmt.Fprintf(&b, "%s: %s\n", full, f.entryLine(fi, path.Base(full), full))
		case os.IsNotExist(err):
			fmt.Fprintf(&b, "%s: not found\n", full)
		default:
			fmt.Fprintf(&b, "%s: error: %v\n", full, err)
		}
	}
	return b.String(), nil
}
