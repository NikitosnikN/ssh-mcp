package facts

import (
	"fmt"
	"strings"

	"github.com/NikitosnikN/ssh-mcp/internal/logpat"
)

// maxErrTemplates is how many distinct error templates the overview shows.
const maxErrTemplates = 3

// summarizeErrors turns the journal sample of priority err into a few lines:
// similar messages collapse into `×N template`, and sshd pre-auth scanner
// noise (failed key exchange, resets, invalid users) becomes one counter,
// because it is present on every public host and hides real problems.
func summarizeErrors(raw []string) []string {
	recs := logpat.ParseLines(raw, logpat.Options{})
	if len(recs) == 0 {
		return nil
	}
	res := logpat.Group(recs, logpat.DefaultGroup())
	logpat.SortClusters(res.Clusters, logpat.SortCount)

	noise := 0
	var out []string
	hidden := 0
	for i := range res.Clusters {
		c := &res.Clusters[i]
		if logpat.IsSSHScannerNoise(c.Source, c.Msg) {
			noise += c.Count
			continue
		}
		if len(out) >= maxErrTemplates {
			hidden += c.Count
			continue
		}
		out = append(out, truncate(errLine(c), 160))
	}
	if hidden > 0 {
		out = append(out, fmt.Sprintf("… %d more errors", hidden))
	}
	if noise > 0 {
		out = append(out, fmt.Sprintf("sshd preauth noise ×%d", noise))
	}
	return out
}

// errLine renders one cluster: "×12 nginx: connect() failed (<NUM>: …)" or,
// for a single message, "kernel: something failed".
func errLine(c *logpat.Cluster) string {
	tpl, _, _ := strings.Cut(c.Template, " ⏎ ")
	if c.Count == 1 {
		tpl = c.Msg
	}
	line := tpl
	if c.Source != "" && !strings.HasPrefix(tpl, c.Source+":") && !strings.HasPrefix(tpl, c.Source+"[") {
		line = c.Source + ": " + tpl
	}
	if c.Count > 1 {
		return fmt.Sprintf("×%d %s", c.Count, line)
	}
	return line
}
