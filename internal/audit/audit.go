// Package audit writes a JSONL record for every action ssh-mcp performs.
package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Record is one audit log line.
type Record struct {
	Time        time.Time `json:"ts"`
	Namespace   string    `json:"ns,omitempty"`
	Client      string    `json:"client,omitempty"`
	Action      string    `json:"action"` // run, job, fs, session, ...
	Host        string    `json:"host,omitempty"`
	Session     string    `json:"session,omitempty"`
	Mode        string    `json:"mode,omitempty"`
	Cmd         string    `json:"cmd,omitempty"`
	Decision    string    `json:"decision,omitempty"` // allow, deny, confirm
	Reason      string    `json:"reason,omitempty"`
	Exit        *int      `json:"exit,omitempty"`
	DurationMS  int64     `json:"duration_ms,omitempty"`
	RawBytes    int64     `json:"raw_bytes,omitempty"`
	ShapedBytes int64     `json:"shaped_bytes,omitempty"`
	Output      string    `json:"output,omitempty"`
	Error       string    `json:"error,omitempty"`
}

// Logger appends records to a file. A nil *Logger discards records.
type Logger struct {
	mu sync.Mutex
	f  *os.File
}

// Open opens (or creates) the audit file. An empty path disables auditing.
func Open(path string) (*Logger, error) {
	if path == "" {
		return nil, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Logger{f: f}, nil
}

// Log writes a record; errors are ignored so auditing never breaks execution.
func (l *Logger) Log(r Record) {
	if l == nil {
		return
	}
	if r.Time.IsZero() {
		r.Time = time.Now().UTC()
	}
	b, err := json.Marshal(r)
	if err != nil {
		return
	}
	b = append(b, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.f.Write(b)
}

func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	return l.f.Close()
}
