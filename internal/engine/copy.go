package engine

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/audit"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
	"github.com/NikitosnikN/ssh-mcp/internal/forward"
	"github.com/NikitosnikN/ssh-mcp/internal/session"
	"github.com/NikitosnikN/ssh-mcp/internal/sftpfs"
	"github.com/NikitosnikN/ssh-mcp/internal/transfer"
)

// Copy transfers files between the ssh-mcp machine and a host over SFTP.
// Uploads write to the host and are refused in readonly mode. Every remote
// path passes the guard like an fs read (sensitive paths are denied), and
// restricted callers' local paths are confined by checkLocal; all checks run
// before anything is copied.
func (e *Engine) Copy(ctx context.Context, c core.Caller, req core.CopyRequest) (*core.Response, error) {
	up := req.Action == core.CopyUpload
	if !up && req.Action != core.CopyDownload {
		return nil, core.Errf(core.ErrBadRequest, "invalid cp action %q (upload | download)", req.Action)
	}
	if req.Remote == "" {
		return nil, core.Errf(core.ErrBadRequest, "remote path required")
	}
	local, err := localPath(req.Local)
	if err != nil {
		return nil, err
	}
	sess, err := e.resolveSession(c, req.Host, req.Session)
	if err != nil {
		return nil, err
	}
	mode := effectiveMode(c, sess, false)
	if up && mode == core.ModeReadonly {
		return nil, core.Errf(core.ErrForbidden, "upload is not allowed in readonly mode")
	}

	sess.Begin()
	defer sess.End()
	sess.Touch()
	cl, err := e.pool.SFTP(ctx, sess.Target)
	if err != nil {
		return nil, coreErr(err)
	}
	home, _ := cl.Getwd()
	remote := (&sftpfs.FS{Cwd: expandTilde(home, sess.Cwd())}).Resolve(expandTilde(home, req.Remote))
	if strings.HasSuffix(req.Remote, "/") && remote != "/" {
		remote += "/"
	}

	opts := transfer.Options{
		Recursive: req.Recursive,
		MaxFiles:  e.cfg.Transfer.MaxFiles,
		CheckRemote: func(p string, _ bool) error {
			d := e.guard.Check("cat -- "+session.Quote(p), mode, false)
			if d.Verdict != Allow {
				return core.Errf(core.ErrForbidden, "denied: %s", describe(d))
			}
			return nil
		},
	}
	if restrictedLocal(c) {
		opts.CheckLocal = e.checkLocal
	}
	var res transfer.Result
	if up {
		res, err = transfer.Upload(ctx, cl, local, remote, opts)
	} else {
		res, err = transfer.Download(ctx, cl, remote, local, opts)
	}

	rec := audit.Record{Action: "cp", Host: sess.Host, Session: sess.ID, Mode: mode,
		Cmd: req.Action + " " + local + " " + remote, Decision: Allow.String()}
	if err != nil {
		rec.Error = err.Error()
		if ce, ok := err.(*core.Error); ok && ce.Code == core.ErrForbidden {
			rec.Decision = Deny.String()
		}
	}
	e.log(c, rec)
	if err != nil {
		return nil, fsErr(err)
	}
	return &core.Response{Text: copyText(req.Action, sess.Host, res), Data: res}, nil
}

// copyText renders a finished copy:
//
//	uploaded /home/me/dist → prod:/opt/app/dist (12 files, 3 dirs, 4.1M, 1.2s)
func copyText(action, host string, r transfer.Result) string {
	from, to := r.Src, host+":"+r.Dst
	if action == core.CopyDownload {
		from, to = host+":"+r.Src, r.Dst
	}
	parts := []string{countOf(r.Files, "file")}
	if r.Dirs > 0 {
		parts = append(parts, countOf(r.Dirs, "dir"))
	}
	parts = append(parts, forward.Size(r.Bytes), r.Duration.Round(10*time.Millisecond).String())
	text := fmt.Sprintf("%sed %s → %s (%s)", action, from, to, strings.Join(parts, ", "))
	if n := len(r.Skipped); n > 0 {
		shown := r.Skipped[:min(n, 5)]
		text += fmt.Sprintf("\nskipped %s (symlinks/special): %s", countOf(n, "entry"), strings.Join(shown, ", "))
		if n > len(shown) {
			text += fmt.Sprintf(", … %d more", n-len(shown))
		}
	}
	return text
}

func countOf(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	if strings.HasSuffix(word, "y") {
		return fmt.Sprintf("%d %sies", n, word[:len(word)-1])
	}
	return fmt.Sprintf("%d %ss", n, word)
}
