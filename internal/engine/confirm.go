package engine

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"

	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

// confirmTTL is how long an issued confirm token stays valid.
const confirmTTL = 5 * time.Minute

// pendingToken is an issued, not yet used confirm token.
type pendingToken struct {
	key string
	exp time.Time
}

// batchKey identifies exactly one batch on one session, so a token cannot be
// replayed for different commands.
func batchKey(c core.Caller, sid, mode string, cmds []core.Cmd) string {
	h := sha256.New()
	for _, s := range []string{c.Namespace, sid, mode} {
		h.Write([]byte(strconv.Itoa(len(s)) + ":" + s))
	}
	for _, cm := range cmds {
		h.Write([]byte(strconv.Itoa(len(cm.Cmd)) + ":" + cm.Cmd))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// issueToken records a new single-use token for key.
func (e *Engine) issueToken(key string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	tok := "ct-" + hex.EncodeToString(b[:])
	now := e.now()
	e.mu.Lock()
	defer e.mu.Unlock()
	for t, p := range e.tokens {
		if now.After(p.exp) {
			delete(e.tokens, t)
		}
	}
	e.tokens[tok] = pendingToken{key: key, exp: now.Add(confirmTTL)}
	return tok
}

// consumeToken validates tok for key and uses it up. A token presented for a
// different batch is left untouched.
func (e *Engine) consumeToken(tok, key string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, ok := e.tokens[tok]
	if !ok || p.key != key {
		return false
	}
	delete(e.tokens, tok)
	return !e.now().After(p.exp)
}
