package facts

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
)

// Execer runs a remote shell command. Implementations must run the command
// trusted (bypassing any command policy): Collect only issues read probes.
type Execer interface {
	Exec(ctx context.Context, cmd string, stdout, stderr io.Writer) (exit int, err error)
}

// Collect runs Script once on the target and parses the result.
func Collect(ctx context.Context, e Execer) (*Facts, error) {
	var out, errb bytes.Buffer
	exit, err := e.Exec(ctx, "sh -c "+shQuote(Script()), &out, &errb)
	if err != nil {
		return nil, fmt.Errorf("facts: exec: %w", err)
	}
	if exit != 0 && out.Len() == 0 {
		return nil, fmt.Errorf("facts: script exited %d: %s", exit, strings.TrimSpace(truncate(errb.String(), 200)))
	}
	return Parse(out.Bytes()), nil
}

func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
