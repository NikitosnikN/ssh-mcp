package engine

import (
	"context"
	"os"
	"path"
	"strconv"
	"strings"

	"github.com/NikitosnikN/ssh-mcp/internal/audit"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
	"github.com/NikitosnikN/ssh-mcp/internal/sftpfs"
)

// FS performs file operations over SFTP. Writes are refused in readonly
// mode; reads go through the guard as a synthetic command so sensitive paths
// stay protected.
func (e *Engine) FS(ctx context.Context, c core.Caller, req core.FSRequest) (*core.Response, error) {
	switch req.Action {
	case "read", "ls", "stat", "write", "patch":
	default:
		return nil, core.Errf(core.ErrBadRequest, "invalid fs action %q (read | ls | stat | write | patch)", req.Action)
	}
	sess, err := e.resolveSession(c, req.Host, req.Session)
	if err != nil {
		return nil, err
	}
	mode := effectiveMode(c, sess, false)
	write := req.Action == "write" || req.Action == "patch"
	if write && mode == core.ModeReadonly {
		return nil, core.Errf(core.ErrForbidden, "fs %s is not allowed in readonly mode", req.Action)
	}
	paths := req.Paths
	if req.Path != "" {
		paths = append([]string{req.Path}, paths...)
	}
	if req.Action == "ls" && len(paths) == 0 {
		paths = []string{"."}
	}
	if len(paths) == 0 {
		return nil, core.Errf(core.ErrBadRequest, "path required")
	}
	if req.Action != "stat" {
		paths = paths[:1]
	}
	fm, err := parseFileMode(req.Mode)
	if err != nil {
		return nil, err
	}

	sess.Begin()
	defer sess.End()
	sess.Touch()
	cl, err := e.pool.SFTP(ctx, sess.Target)
	if err != nil {
		return nil, coreErr(err)
	}
	home, _ := cl.Getwd()
	fs := &sftpfs.FS{C: cl, Cwd: expandTilde(home, sess.Cwd())}
	for i, p := range paths {
		paths[i] = fs.Resolve(expandTilde(home, p))
	}

	if !write {
		if d := e.checkFSRead(req.Action, paths, mode); d != nil {
			e.log(c, audit.Record{Action: "fs", Host: sess.Host, Session: sess.ID, Mode: mode,
				Cmd: req.Action + " " + paths[0], Decision: d.Verdict.String(), Reason: d.Reason})
			return &core.Response{Text: "denied: " + describe(*d), IsError: true, Failed: true}, nil
		}
	}

	var text string
	switch req.Action {
	case "read":
		text, err = fs.Read(paths[0], req.Lines)
	case "ls":
		text, err = fs.Ls(paths[0])
	case "stat":
		text, err = fs.Stat(paths)
	case "write":
		text, err = fs.Write(paths[0], req.Content, fm)
	case "patch":
		text, err = fs.Patch(paths[0], req.Old, req.New)
	}
	rec := audit.Record{Action: "fs", Host: sess.Host, Session: sess.ID, Mode: mode,
		Cmd: req.Action + " " + strings.Join(paths, " "), Decision: Allow.String()}
	if err != nil {
		rec.Error = err.Error()
	}
	e.log(c, rec)
	if err != nil {
		return nil, fsErr(err)
	}
	return &core.Response{Text: text}, nil
}

// checkFSRead asks the guard about the equivalent shell command of a read.
func (e *Engine) checkFSRead(action string, paths []string, mode string) *GuardDecision {
	cmd := map[string]string{"read": "cat", "ls": "ls", "stat": "stat"}[action]
	for _, p := range paths {
		d := e.guard.Check(cmd+" -- "+session.Quote(p), mode, false)
		if d.Verdict != Allow {
			return &d
		}
	}
	return nil
}

// expandTilde replaces a leading ~ by the remote home directory.
func expandTilde(home, p string) string {
	if home == "" {
		return p
	}
	switch {
	case p == "~":
		return home
	case strings.HasPrefix(p, "~/"):
		return path.Join(home, p[2:])
	}
	return p
}

func parseFileMode(s string) (os.FileMode, error) {
	if s == "" {
		return 0, nil
	}
	n, err := strconv.ParseUint(s, 8, 32)
	if err != nil || n > 0o7777 {
		return 0, core.Errf(core.ErrBadRequest, "invalid file mode %q (e.g. 0644)", s)
	}
	return os.FileMode(n), nil
}

// fsErr keeps typed errors and reports everything else as a bad request: the
// messages of sftpfs describe the file problem, not an engine failure.
func fsErr(err error) error {
	if _, ok := err.(*core.Error); ok {
		return err
	}
	return core.Errf(core.ErrBadRequest, "%v", err)
}
