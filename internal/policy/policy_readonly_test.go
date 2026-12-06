package policy

import (
	"strings"
	"testing"

	"github.com/NikitosnikN/ssh-mcp/internal/config"
	"github.com/NikitosnikN/ssh-mcp/internal/core"
)

func newChecker(t testing.TB) *Checker {
	t.Helper()
	c, err := New(config.Policy{})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type roCase struct {
	cmd  string
	want Verdict
	rule string // substring of Decision.Rule for denials
}

func runRO(t *testing.T, cases []roCase, sandbox bool) {
	t.Helper()
	c := newChecker(t)
	for _, tc := range cases {
		t.Run(tc.cmd, func(t *testing.T) {
			d := c.Check(tc.cmd, Options{Mode: core.ModeReadonly, Sandbox: sandbox})
			if d.Verdict != tc.want {
				t.Fatalf("%q: got %v (%s / %s), want %v", tc.cmd, d.Verdict, d.Rule, d.Reason, tc.want)
			}
			if tc.want == Deny && !strings.Contains(d.Rule, tc.rule) {
				t.Fatalf("%q: rule %q does not contain %q", tc.cmd, d.Rule, tc.rule)
			}
			if tc.want == Deny && (d.Reason == "" || d.Rule == "") {
				t.Fatalf("%q: empty reason/rule", tc.cmd)
			}
		})
	}
}

func TestReadonlyAllow(t *testing.T) {
	var cases []roCase
	for _, cmd := range []string{
		"ls -la /var/log", "cat /etc/hostname", "head -n 20 /var/log/syslog", "tail -n 50 x.log",
		"timeout 5 tail -f /var/log/syslog", "wc -l < /etc/passwd", "stat /etc", "du -sh /var/*",
		"grep -rn foo /etc/nginx | head", "rg --files | sort | uniq -c | sort -rn | head -5",
		"find /var/log -name '*.log' -mtime +7", "find . -type f -print0 | xargs -0 ls -l",
		"sed -n '1,10p' file", "sed 's/a/b/g' file", "sed -e 's/a/b/' -e '/x/d' file",
		"awk '{print $1}' file", "awk -F: '$3 > 1000 {print $1}' /etc/passwd",
		"awk '/a|b/ {n++} END {print n}' f", "sort -u file", "uniq -c file", "cut -d: -f1 /etc/passwd",
		"tr a-z A-Z", "diff a b", "file /bin/ls", "readlink -f /proc/self/exe", "realpath .",
		"basename /a/b", "dirname /a/b", "echo hello", "printf '%s\\n' a b", "test -f /etc/passwd",
		"[ -d /tmp ]", "[[ -f /tmp/x && -r /tmp/x ]]", "true", "false", "jq .a file.json",
		"yq '.a.b' f.yaml", "xxd file | head", "md5sum a b", "sha256sum a", "column -t file",
		"tee /dev/null", "echo a | tee /dev/null", "zcat a.gz | head", "tar -tf a.tar", "tar tzf a.tgz",
		"gzip -l a.gz", "gzip -dc a.gz", "unzip -l a.zip", "date +%s", "sleep 2",
		"cat a b > /dev/null", "cat x 2>&1", "cat x 2>/dev/null", "cat x &>/dev/null",
		"cat x 2>&-", "cat <<EOF\nhello\nEOF", "cat <<< hi", "cat < file",
		"echo $(date)", "echo `date`", "echo $(cat /etc/hostname | tr a b)", "cat <(echo a) <(ls)",
		"ls && echo ok", "ls || echo fail", "ls; pwd; cd /tmp", "(ls; pwd)", "{ ls; pwd; }",
		"if [ -f x ]; then cat x; else echo no; fi", "for f in a b; do cat $f; done",
		"while read l; do echo $l; done < file", "case $x in a) echo a;; *) echo b;; esac",
		"sudo -n cat /var/log/syslog", "sudo cat /var/log/syslog", "sudo -n -E ls", "sudo ls | wc -l",
		"env FOO=1 ls", "env -i ls", "env -u X ls", "timeout 10 grep a f", "timeout -k 5 10 cat f",
		"nice -n 10 ls", "nice ls", "ionice -c 3 ls", "stdbuf -oL cat f", "xargs echo", "xargs -n1 cat",
		"/usr/bin/cat f", "/bin/ls", "command -v ls", "command ls", "set -e", "set -o pipefail",
		"set -eu", "export FOO=bar", "unset FOO", "FOO=1 ls", "time ls", "! ls",
		"X=$(ls); echo $X", "read x", "ls /tmp/{a,b}", "cat \"$HOME/.bashrc\"", "echo $((1+2))",
		"stat -c %s f", "head -c 100 f", "sort -k2 -n f", "diff <(ls a) <(ls b)", "tree -L 2",
	} {
		cases = append(cases, roCase{cmd: cmd, want: Allow})
	}
	runRO(t, cases, false)
}

func TestReadonlyDeny(t *testing.T) {
	runRO(t, []roCase{
		{"cat x > y", Deny, "redirect"},
		{"echo a >> /etc/hosts", Deny, "redirect"},
		{"echo a >| f", Deny, "redirect"},
		{"cat x &> out", Deny, "redirect"},
		{"cat x <> f", Deny, "redirect"},
		{"cat x 2> err.log", Deny, "redirect"},
		{"ls > $f", Deny, "redirect"},
		{"find . -exec rm {} \\;", Deny, "find"},
		{"find . -delete", Deny, "find"},
		{"find . -fprint out", Deny, "find"},
		{"find . -execdir sh -c x ;", Deny, "find"},
		{"sed -i s/a/b/ f", Deny, "sed"},
		{"sed -i.bak s/a/b/ f", Deny, "sed"},
		{"sed --in-place s/a/b/ f", Deny, "sed"},
		{"sed -ni p f", Deny, "sed"},
		{"sed 'w out' f", Deny, "sed"},
		{"sed 's/a/b/w out' f", Deny, "sed"},
		{"sed '1e id' f", Deny, "sed"},
		{"sed 's/a/id/e' f", Deny, "sed"},
		{"sed -f script.sed f", Deny, "sed"},
		{"sed 'r /etc/shadow' f", Deny, "sed"},
		{"awk 'BEGIN{system(\"x\")}'", Deny, "awk"},
		{"awk '{print > \"out\"}' f", Deny, "awk"},
		{"awk '{print | \"sh\"}' f", Deny, "awk"},
		{"awk 'BEGIN{\"date\" | getline d}'", Deny, "awk"},
		{"awk -f prog.awk f", Deny, "awk"},
		{"sort -o out f", Deny, "sort"},
		{"sort --output=out f", Deny, "sort"},
		{"sort -uo out f", Deny, "sort"},
		{"uniq in out", Deny, "uniq"},
		{"tee out", Deny, "tee"},
		{"echo a | tee -a log", Deny, "tee"},
		{"yq -i .a=1 f", Deny, "yq"},
		{"rg --pre ./x foo", Deny, "rg"},
		{"tail -f /var/log/syslog", Deny, "tail"},
		{"gzip f", Deny, "gzip"},
		{"tar xf a.tar", Deny, "tar"},
		{"tar -czf a.tgz d", Deny, "tar"},
		{"unzip a.zip", Deny, "unzip"},
		{"xxd -r in out", Deny, "xxd"},
		{"date -s '2020-01-01'", Deny, "date"},
		{"$(rm x)", Deny, "rm"},
		{"echo $(rm x)", Deny, "rm"},
		{"echo `rm x`", Deny, "rm"},
		{"cat <(rm x)", Deny, "rm"},
		{"ls | rm", Deny, "rm"},
		{"ls && rm x", Deny, "rm"},
		{"ls; rm x", Deny, "rm"},
		{"(rm x)", Deny, "rm"},
		{"if true; then rm x; fi", Deny, "rm"},
		{"for f in a; do rm $f; done", Deny, "rm"},
		{"while true; do rm x; done", Deny, "rm"},
		{"cat $(rm x)", Deny, "rm"},
		{"echo \"$(rm x)\"", Deny, "rm"},
		{"rm -rf /", Deny, "not-allowlisted"},
		{"mkdir d", Deny, "not-allowlisted"},
		{"bash -c ls", Deny, "not-allowlisted"},
		{"sh -c ls", Deny, "not-allowlisted"},
		{"python3 -c 1", Deny, "python3:deny-arg"},
		{"eval ls", Deny, "builtin"},
		{"exec ls", Deny, "builtin"},
		{"source ./x", Deny, "builtin"},
		{". ./x", Deny, "builtin"},
		{"trap 'rm x' EXIT", Deny, "builtin"},
		{"alias ls='rm'", Deny, "builtin"},
		{"f() { ls; }", Deny, "funcdecl"},
		{"function f { ls; }", Deny, "funcdecl"},
		{"coproc ls", Deny, "coproc"},
		{"ls &", Deny, "background"},
		{"sleep 100 & ls", Deny, "background"},
		{"nohup ls", Deny, "background"},
		{"watch ls", Deny, "background"},
		{"PATH=/tmp ls", Deny, "assign"},
		{"export PATH=/tmp", Deny, "assign"},
		{"export LD_PRELOAD=/x.so", Deny, "assign"},
		{"LD_LIBRARY_PATH=/x ls", Deny, "assign"},
		{"BASH_ENV=/x ls", Deny, "assign"},
		{"IFS=: ls", Deny, "assign"},
		{"PROMPT_COMMAND=x", Deny, "assign"},
		{"ENV=/x ls", Deny, "assign"},
		{"env PATH=/tmp ls", Deny, "assign"},
		{"env LD_PRELOAD=x ls", Deny, "assign"},
		{"read PATH", Deny, "read"},
		{"declare -x A=1", Deny, "decl"},
		{"local a=1", Deny, "decl"},
		{"$cmd args", Deny, "dynamic-command"},
		{"\"$x\" a", Deny, "dynamic-command"},
		{"${x:-ls} a", Deny, "dynamic-command"},
		{"ls $(", Deny, "parse"},
		{"echo 'unterminated", Deny, "parse"},
		{"if then", Deny, "parse"},
		{"./script.sh", Deny, "path-command"},
		{"/tmp/x", Deny, "path-command"},
		{"/usr/local/bin/ls", Deny, "path-command"},
		{"sudo -n rm x", Deny, "rm"},
		{"sudo -s", Deny, "sudo"},
		{"sudo -i", Deny, "sudo"},
		{"sudo -u root cat x", Deny, "sudo"},
		{"sudo -e /etc/hosts", Deny, "sudo"},
		{"sudo bash", Deny, "bash"},
		{"sudo -n sh -c ls", Deny, "sh"},
		{"sudo su", Deny, "sudo"},
		{"sudo -n sudo ls", Deny, "sudo"},
		{"sudo", Deny, "sudo"},
		{"sudo FOO=1 ls", Deny, "sudo"},
		{"sudo -n sed -i s/a/b/ f", Deny, "sed"},
		{"env sh", Deny, "sh"},
		{"env -S 'ls -l'", Deny, "env"},
		{"timeout 5 rm x", Deny, "rm"},
		{"timeout ls", Deny, "timeout"},
		{"nice rm x", Deny, "rm"},
		{"nice -n 5 bash", Deny, "bash"},
		{"ionice -p 1", Deny, "ionice"},
		{"stdbuf -oL rm x", Deny, "rm"},
		{"xargs rm", Deny, "rm"},
		{"xargs -I{} sh -c '{}'", Deny, "sh"},
		{"xargs -a list rm", Deny, "xargs"},
		{"xargs -p ls", Deny, "xargs"},
		{"command rm x", Deny, "rm"},
		{"find . -type f | xargs sed -i s/a/b/", Deny, "sed"},
		{"echo ${A:=1}${PATH:=/x}", Deny, "assign"},
		{"echo $((PATH=1))", Deny, "arith"},
		{"((x=1))", Deny, "arith"},
		{"for ((i=0;i<3;i++)); do ls; done", Deny, "cstyle"},
		{"set +e -x -f", Deny, "set"},
		{"set -o vi", Deny, "set"},
		{"export -f f", Deny, "export"},
		{"sleep 1000", Deny, "sleep"},
		{"date $x", Deny, "date"},
		{"sort $o f", Deny, "dynamic-arg"},
		{"sed $x f", Deny, "dynamic"},
		{"awk \"$p\" f", Deny, "dynamic"},
	}, false)
}

func TestSandboxRelaxations(t *testing.T) {
	runRO(t, []roCase{
		{"cat x > y", Allow, ""},
		{"echo a >> log", Allow, ""},
		{"sort -o out f", Allow, ""},
		{"tee out", Allow, ""},
		{"awk '{print > \"out\"}' f", Allow, ""},
		{"uniq in out", Allow, ""},
		{"gzip f", Allow, ""},
		{"tar -tf a.tar", Allow, ""},
		{"rm x", Deny, "not-allowlisted"},
		{"sed -i s/a/b/ f", Deny, "sed"},
		{"find . -exec ls {} ;", Deny, "find"},
		{"find . -delete", Deny, "find"},
		{"awk 'BEGIN{system(\"x\")}'", Deny, "awk"},
		{"sudo -n rm x", Deny, "rm"},
		{"eval x", Deny, "builtin"},
		{"ls &", Deny, "background"},
		{"PATH=/x ls", Deny, "assign"},
		{"echo $(rm x) > f", Deny, "rm"},
	}, true)
}
