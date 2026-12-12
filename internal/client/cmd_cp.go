package client

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/urfave/cli/v3"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

const cpUsage = `ssh-mcp cp [-r] <local> <host>:<path>      upload
ssh-mcp cp [-r] <host>:<path> <local>      download
ssh-mcp cp -s <sid> [-r] <local> :<path>   (":" = the session's host)

Copies files over SFTP, like scp. A destination that is an existing
directory, or ends in "/", receives the source under its own name. Files are
written under a temporary name and renamed, so nobody sees a half-written
file. Symlinks inside directories are skipped. Remote paths are relative to
the session's working directory; "~" is the remote home.

Local paths are on the machine running the server; relative ones are taken
from the current directory.

Examples:
  ssh-mcp cp ./dist.tar.gz prod:/tmp/
  ssh-mcp cp -r ./site prod:/var/www/
  ssh-mcp cp prod:/var/log/nginx/error.log .
  ssh-mcp cp -r prod:/etc/nginx ./nginx-backup
Exit codes: 0 ok, 1 error, 2 usage/transport error.`

// remoteSpec splits "host:path" (scp syntax). A colon before any slash marks
// a remote path; "./a:b" and "/a:b" stay local.
func remoteSpec(s string) (host, path string, ok bool) {
	i := strings.Index(s, ":")
	if i < 0 || strings.Contains(s[:i], "/") {
		return "", s, false
	}
	return s[:i], s[i+1:], true
}

func (c *CLI) cpCmd() *cli.Command {
	cmd := c.newCmd("cp", "copy files between this machine and a host (scp-style)", "<src> <dst>", []cli.Flag{
		boolFlag("recursive", "copy directories", "r"),
	}, nil)
	cmd.UsageText = cpUsage
	cmd.Action = func(ctx context.Context, cmd *cli.Command) error {
		o := c.common(cmd)
		pos := cmd.Args().Slice()
		if len(pos) != 2 {
			return usageErr(cmd, "want <src> <dst>")
		}
		sh, sp, srcRemote := remoteSpec(pos[0])
		dh, dp, dstRemote := remoteSpec(pos[1])
		req := core.CopyRequest{Session: o.session, Recursive: cmd.Bool("recursive")}
		switch {
		case srcRemote == dstRemote:
			return usageErr(cmd, "exactly one of <src> and <dst> must be remote (host:path)")
		case dstRemote:
			req.Action, req.Host, req.Remote, req.Local = core.CopyUpload, dh, dp, pos[0]
		default:
			req.Action, req.Host, req.Remote, req.Local = core.CopyDownload, sh, sp, pos[1]
		}
		if req.Host == "" && o.session == "" {
			return usageErr(cmd, "host required (host:path), or -s <session> with :path")
		}
		if req.Remote == "" {
			req.Remote = "."
		}
		local, err := absLocal(req.Local)
		if err != nil {
			return usageErr(cmd, "%v", err)
		}
		req.Local = local
		if !IsLoopbackURL(o.url) {
			fmt.Fprintf(c.Stderr, "ssh-mcp: note: local paths refer to the server machine (%s)\n", o.url)
		}
		resp, err := c.call(ctx, o, "cp", req)
		return c.finish(o, resp, err)
	}
	return cmd
}

// absLocal makes a local path absolute against the current directory,
// keeping "~/" (expanded by the server) and a trailing slash.
func absLocal(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") || filepath.IsAbs(p) {
		return p, nil
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	if strings.HasSuffix(p, "/") {
		abs += "/"
	}
	return abs, nil
}
