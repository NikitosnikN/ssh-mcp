package core

import (
	"encoding/json"
	"testing"
)

func TestCmdUnmarshalStringOrObject(t *testing.T) {
	var req RunRequest
	in := `{"host":"prod","cmds":["df -h /",{"cmd":"free -m","id":"mem","timeout":"5s","expect":{"exit":0}}]}`
	if err := json.Unmarshal([]byte(in), &req); err != nil {
		t.Fatal(err)
	}
	if len(req.Cmds) != 2 || req.Cmds[0].Cmd != "df -h /" || req.Cmds[1].ID != "mem" || *req.Cmds[1].Expect.Exit != 0 {
		t.Fatalf("unexpected: %+v", req.Cmds)
	}
	if err := json.Unmarshal([]byte(`{"cmds":[42]}`), &req); err == nil {
		t.Fatal("expected error for non-string cmd")
	}
}

func TestCmdMarshal(t *testing.T) {
	b, _ := json.Marshal([]Cmd{{Cmd: "ls"}, {Cmd: "pwd", ID: "p"}})
	if string(b) != `["ls",{"cmd":"pwd","id":"p"}]` {
		t.Fatalf("got %s", b)
	}
}

func TestErr(t *testing.T) {
	err := Errf(ErrNotFound, "session %s not found", "s9")
	e, ok := err.(*Error)
	if !ok || e.Code != ErrNotFound || e.Error() != "session s9 not found" {
		t.Fatalf("got %#v", err)
	}
}
