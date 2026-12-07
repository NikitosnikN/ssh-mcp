package client

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/urfave/cli/v3"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

const waitUsage = `ssh-mcp wait [<host>] [conditions] [--any] [--timeout 60s] [--interval 1s]
ssh-mcp wait -s <sid> [conditions]

Conditions (repeatable, combined with AND unless --any):
  --port N             port N is listening on the host
  --tcp HOST:PORT      HOST:PORT is reachable from the host
  --http URL           URL answers 2xx/3xx
  --service NAME       systemd unit is active
  --file PATH          path exists
  --log FILE           a line appended to FILE after the start matches --pattern
  --unit NAME          a journal entry of unit NAME after the start matches --pattern
  --cmd 'CMD'          command exits 0 (checked by the command policy)
  --job ID             background job has finished
  --process PATTERN    a process matching pgrep -f PATTERN exists

Modifiers apply to the nearest preceding condition they fit:
  --status N           after --http: expected status code
  --contains TEXT      after --http or --cmd: body / stdout must contain TEXT
  --state S            after --service: expected state (default active)
  --pattern ERE        after --log or --unit: line regexp (required there)
  --absent             after --port, --tcp, --file or --process: wait until gone

Conditions can also be given as JSON: --for '[{"port":8080},{"file":"/x"}]'.

Examples:
  ssh-mcp wait prod --port 8080 --http http://127.0.0.1:8080/health --status 200
  ssh-mcp wait -s s1 --log /var/log/app.log --pattern 'ready|listening' --timeout 2m
  ssh-mcp wait prod --file /tmp/lock --absent --any --service nginx
Exit codes: 0 conditions met, 1 timeout or not met, 2 usage/transport error.`

// waitSeq records condition flags in command-line order. urfave/cli keeps
// repeated flags of different names in separate lists, which loses the
// order the modifier flags depend on.
type waitSeq struct{ items []waitFlagVal }

// waitFlagVal is one occurrence of a condition flag.
type waitFlagVal struct{ name, val string }

// seqValue is the flag.Value of one flag name feeding a waitSeq.
type seqValue struct {
	seq  *waitSeq
	name string
	bool bool
}

func (v *seqValue) Set(s string) error {
	if v.bool {
		s = ""
	}
	v.seq.items = append(v.seq.items, waitFlagVal{v.name, s})
	return nil
}
func (v *seqValue) String() string { return "" }
func (v *seqValue) Get() any       { return nil }
func (v *seqValue) IsBoolFlag() bool {
	return v.bool
}

func (c *CLI) waitCmd() *cli.Command {
	seq := &waitSeq{}
	gen := func(name, usage string) cli.Flag {
		return &cli.GenericFlag{Name: name, Usage: usage, Value: &seqValue{seq: seq, name: name}}
	}
	cmd := c.newCmd("wait", "block until conditions hold on the host", "[<host>] --port N | --http URL | ...", []cli.Flag{
		strFlag("host", "host name (alternative to the first positional)"),
		gen("port", "port listening on the host"),
		gen("tcp", "HOST:PORT reachable from the host"),
		gen("http", "URL answering 2xx/3xx"),
		gen("status", "status code for the preceding --http"),
		gen("contains", "text for the preceding --http/--cmd"),
		gen("service", "systemd unit that must be active"),
		gen("state", "state for the preceding --service"),
		gen("file", "path that must exist"),
		&cli.GenericFlag{Name: "absent", Usage: "invert the preceding --port/--tcp/--file/--process",
			Value: &seqValue{seq: seq, name: "absent", bool: true}},
		gen("log", "log file to watch for new lines"),
		gen("unit", "systemd unit whose journal to watch"),
		gen("pattern", "ERE for the preceding --log/--unit"),
		gen("cmd", "command that must exit 0"),
		gen("job", "background job id that must finish"),
		gen("process", "pgrep -f pattern that must match"),
		strFlag("for", "conditions as a JSON array"),
		boolFlag("any", "succeed when any condition holds"),
		strFlag("timeout", "give up after this long (default 60s, max 15m)", "t"),
		strFlag("interval", "check period (default 1s, min 200ms)"),
	}, nil)
	cmd.UsageText = waitUsage
	cmd.Action = func(ctx context.Context, cmd *cli.Command) error {
		return c.doWait(ctx, cmd, c.common(cmd), seq)
	}
	return cmd
}

func (c *CLI) doWait(ctx context.Context, cmd *cli.Command, o *common, seq *waitSeq) error {
	host, pos := cmd.String("host"), cmd.Args().Slice()
	if host == "" && o.session == "" && len(pos) > 0 {
		host, pos = pos[0], pos[1:]
	}
	if len(pos) > 0 {
		return usageErr(cmd, "unexpected argument %q", pos[0])
	}
	if host == "" && o.session == "" {
		return usageErr(cmd, "host or -s <session> required")
	}
	conds, err := buildWaitConds(cmd.String("for"), seq.items)
	if err != nil {
		return usageErr(cmd, "%v", err)
	}
	if len(conds) == 0 {
		return usageErr(cmd, "at least one condition required")
	}
	resp, err := c.call(ctx, o, "wait", core.WaitRequest{
		Host: host, Session: o.session, For: conds, Any: cmd.Bool("any"),
		Timeout: cmd.String("timeout"), Interval: cmd.String("interval"),
	})
	return c.finish(o, resp, err)
}

// waitStarters are the flags that open a condition; the others refine the
// nearest preceding one.
var waitStarters = []string{"port", "tcp", "http", "service", "file", "log", "unit", "cmd", "job", "process"}

// buildWaitConds merges --for JSON conditions (first) with the flag sequence.
func buildWaitConds(forJSON string, seq []waitFlagVal) ([]core.WaitCond, error) {
	var conds []core.WaitCond
	if forJSON != "" {
		dec := json.NewDecoder(strings.NewReader(forJSON))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&conds); err != nil {
			return nil, fmt.Errorf("invalid --for JSON (want an array of condition objects): %w", err)
		}
	}
	return applyWaitFlags(conds, seq)
}

func applyWaitFlags(conds []core.WaitCond, seq []waitFlagVal) ([]core.WaitCond, error) {
	var cur *core.WaitCond
	for _, f := range seq {
		if isStarter(f.name) {
			conds = append(conds, core.WaitCond{})
			cur = &conds[len(conds)-1]
			if err := setStarter(cur, f.name, f.val); err != nil {
				return nil, err
			}
			continue
		}
		if cur == nil {
			return nil, fmt.Errorf("--%s must follow a condition flag (--http, --cmd, ...)", f.name)
		}
		if err := setModifier(cur, f.name, f.val); err != nil {
			return nil, err
		}
	}
	return conds, nil
}

func isStarter(name string) bool {
	for _, s := range waitStarters {
		if s == name {
			return true
		}
	}
	return false
}

func setStarter(c *core.WaitCond, name, val string) error {
	switch name {
	case "port":
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("invalid --port %q", val)
		}
		c.Port = n
	case "tcp":
		c.TCP = val
	case "http":
		c.HTTP = val
	case "service":
		c.Service = val
	case "file":
		c.File = val
	case "log":
		c.Log = val
	case "unit":
		c.Unit = val
	case "cmd":
		c.Cmd = val
	case "job":
		c.Job = val
	case "process":
		c.Process = val
	}
	return nil
}

func setModifier(c *core.WaitCond, name, val string) error {
	switch name {
	case "status":
		n, err := strconv.Atoi(val)
		if err != nil {
			return fmt.Errorf("invalid --status %q", val)
		}
		c.Status = n
	case "contains":
		c.Contains = val
	case "state":
		c.State = val
	case "pattern":
		c.Pattern = val
	case "absent":
		c.Absent = true
	}
	return nil
}
