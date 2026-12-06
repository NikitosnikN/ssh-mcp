package exec

import (
	"github.com/NikitosnikN/ssh-mcp/internal/output"
)

// evalExpect applies the assertions of a finished command. A satisfied
// expect.exit turns a non-zero exit into ok; a violated assertion on an
// otherwise successful command is recorded in cs.expFail.
func (ec *execCtx) evalExpect(cs *cmdState) {
	exp := ec.expectFor(cs.cmd)
	if exp == nil || cs.out == nil {
		return
	}
	if cs.status != output.StatusOK && cs.status != output.StatusExit {
		return
	}
	if cs.status == output.StatusExit && exp.Exit == nil {
		return
	}
	var stdout []byte
	if exp.Contains != "" || exp.NotContains != "" || exp.JQ != "" {
		if cs.out.StdoutBytes > maxFullRead {
			cs.expFail = "stdout too large to check"
			return
		}
		var err error
		if stdout, err = cs.out.Stdout(); err != nil {
			cs.expFail = "read output: " + err.Error()
			return
		}
	}
	ok, why := output.CheckExpect(exp, cs.exit, stdout)
	switch {
	case ok:
		cs.status = output.StatusOK
	case cs.status == output.StatusOK:
		// Rendered as "exit=0 expect failed: ..." so it cannot pass for a success.
		cs.status, cs.expFail = output.StatusExit, why
	}
}
