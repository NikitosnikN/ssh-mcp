package policy

import "testing"

func TestToolsAllow(t *testing.T) {
	runRO(t, netAllow(
		"openssl version", "openssl version -a", "openssl ciphers -v", "openssl ciphers 'HIGH:!aNULL'",
		"openssl x509 -noout -text -in cert.pem", "openssl x509 -noout -dates -in /etc/ssl/certs/a.pem",
		"openssl x509 -in cert.pem -noout -fingerprint -sha256", "openssl x509 -noout -enddate",
		"openssl s_client -connect example.com:443 </dev/null", "openssl s_client -connect example.com:443 -servername example.com </dev/null",
		"echo | openssl s_client -connect host:443 2>/dev/null | openssl x509 -noout -dates",
		"openssl req -noout -text -in req.csr", "openssl verify -CAfile ca.pem cert.pem", "openssl crl -noout -text -in a.crl",
		"openssl list -digest-algorithms",
		"ssh-keygen -l -f key.pub", "ssh-keygen -lf ~/.ssh/id_rsa.pub", "ssh-keygen -F example.com", "ssh-keygen -F host -f known_hosts",
		"ssh-keygen -lv -f key.pub", "ssh-keygen -l -E md5 -f key.pub",
		"sshd -T", "sshd -t", "sudo -n sshd -T", "sshd -T -f /etc/ssh/sshd_config", "sshd -T -C user=root,addr=1.2.3.4",
		"nginx -t", "nginx -T", "nginx -v", "nginx -V", "nginx -t -c /etc/nginx/nginx.conf", "sudo -n nginx -t", "nginx -tq",
		"apachectl -S", "apachectl -t", "apachectl configtest", "apache2ctl -S", "apachectl -v", "apachectl -V", "apachectl -M",
		"apachectl -t -D DUMP_MODULES", "apachectl -tS", "apache2ctl configtest",
		"php -v", "php -m", "php -i", "php --version", "php --ini", "php -i | grep memory_limit",
		"node -v", "node --version", "nodejs -v",
		"python -V", "python3 -V", "python3 --version", "python2 --version", "python3 -VV",
		"java -version", "java --version", "java -fullversion", "java -version 2>&1",
	), false)
}

func TestToolsDeny(t *testing.T) {
	runRO(t, []roCase{
		// openssl
		{"openssl", Deny, "openssl:sub-required"},
		{"openssl genrsa -out key.pem 2048", Deny, "openssl:"},
		{"openssl genrsa 2048", Deny, "openssl:sub"},
		{"openssl genpkey -algorithm RSA", Deny, "openssl:sub"},
		{"openssl req -new -key k.pem -out r.csr", Deny, "openssl:"},
		{"openssl req -new -x509 -nodes -keyout k -out c", Deny, "openssl:"},
		{"openssl req -newkey rsa:2048 -nodes", Deny, "openssl:deny-flag:req-new"},
		{"openssl req -x509 -key k.pem", Deny, "openssl:deny-flag:req-new"},
		{"openssl req -in r.csr -text", Deny, "openssl:require:-noout"},
		{"openssl x509 -in c.pem -out c.der -outform der", Deny, "openssl:write-file:-out"},
		{"openssl x509 -noout -text -in c.pem -out x", Deny, "openssl:write-file:-out"},
		{"openssl x509 -in c.pem -text", Deny, "openssl:require:-noout"},
		{"openssl x509 -req -in r.csr -CA ca.pem -CAkey k -CAcreateserial", Deny, "openssl:"},
		{"openssl crl -in a.crl -text", Deny, "openssl:require:-noout"},
		{"openssl ca -in r.csr -out c.pem", Deny, "openssl:"},
		{"openssl s_client -connect host:443 -sess_out s.pem", Deny, "openssl:write-file"},
		{"openssl s_client", Deny, "openssl:require:-connect"},
		{"openssl s_client -connect host:443 -keylogfile k.log", Deny, "openssl:write-file"},
		{"openssl s_server -accept 4433", Deny, "openssl:sub:s_server"},
		{"openssl enc -aes-256-cbc -in a -out b", Deny, "openssl:"},
		{"openssl rand -out f 16", Deny, "openssl:"},
		{"openssl pkcs12 -export -out a.p12", Deny, "openssl:"},
		{"openssl dgst -sha256 f", Deny, "openssl:sub"},
		{"openssl version -engine foo", Deny, "openssl:deny-flag"},
		{"openssl x509 -noout -config /tmp/evil.cnf", Deny, "openssl:deny-flag"},
		{"openssl x509 -noout -provider evil", Deny, "openssl:deny-flag"},
		{"openssl -help", Deny, "openssl:sub-required"},
		// ssh-keygen
		{"ssh-keygen", Deny, "ssh-keygen:require"},
		{"ssh-keygen -t ed25519 -f key", Deny, "ssh-keygen:deny-flag:-t"},
		{"ssh-keygen -R example.com", Deny, "ssh-keygen:deny-flag:-R"},
		{"ssh-keygen -R host -f known_hosts", Deny, "ssh-keygen:deny-flag:-R"},
		{"ssh-keygen -lR host", Deny, "ssh-keygen:deny-flag:-R"},
		{"ssh-keygen -p -f key", Deny, "ssh-keygen:deny-flag:-p"},
		{"ssh-keygen -y -f key", Deny, "ssh-keygen:deny-flag:-y"},
		{"ssh-keygen -s ca -I id key.pub", Deny, "ssh-keygen:deny-flag"},
		{"ssh-keygen -H -f known_hosts", Deny, "ssh-keygen:deny-flag:-H"},
		{"ssh-keygen -A", Deny, "ssh-keygen:deny-flag:-A"},
		{"ssh-keygen -q -N '' -f key", Deny, "ssh-keygen:deny-flag"},
		{"ssh-keygen -c -f key", Deny, "ssh-keygen:deny-flag:-c"},
		{"ssh-keygen -f key", Deny, "ssh-keygen:require:-l"},
		{"ssh-keygen -l --foo", Deny, "ssh-keygen:deny-flag"},
		// sshd
		{"sshd", Deny, "sshd:require"},
		{"sshd -D", Deny, "sshd:deny-flag:-D"},
		{"sshd -p 2222", Deny, "sshd:deny-flag:-p"},
		{"sshd -T -D", Deny, "sshd:deny-flag:-D"},
		{"sshd -e", Deny, "sshd:deny-flag:-e"},
		{"sshd -f /etc/ssh/sshd_config", Deny, "sshd:require"},
		{"sshd -T extra", Deny, "sshd:deny-flag"},
		// nginx
		{"nginx", Deny, "nginx:require"},
		{"nginx -s reload", Deny, "nginx:deny-flag:-s"},
		{"nginx -s stop", Deny, "nginx:deny-flag:-s"},
		{"nginx -g 'daemon off;'", Deny, "nginx:deny-flag:-g"},
		{"nginx -t -g 'include /x;'", Deny, "nginx:deny-flag:-g"},
		{"nginx -c /etc/nginx/x.conf", Deny, "nginx:require"},
		{"nginx -t extra", Deny, "nginx:deny-flag"},
		{"nginx --test", Deny, "nginx:deny-flag"},
		// apachectl
		{"apachectl", Deny, "apachectl:require"},
		{"apachectl start", Deny, "apachectl:deny-arg:start"},
		{"apachectl stop", Deny, "apachectl:deny-arg:stop"},
		{"apachectl restart", Deny, "apachectl:deny-arg:restart"},
		{"apachectl graceful", Deny, "apachectl:deny-arg:graceful"},
		{"apachectl -k restart", Deny, "apachectl:deny-arg"},
		{"apachectl -k graceful -t", Deny, "apachectl:deny-arg"},
		{"apache2ctl -X", Deny, "apache2ctl:deny-arg"},
		{"apachectl configtest start", Deny, "apachectl:deny-arg:start"},
		{"apachectl -f /tmp/x.conf", Deny, "apachectl:require"},
		// php / node / python / java
		{"php", Deny, "php:require"},
		{"php script.php", Deny, "php:deny-arg"},
		{"php -r 'system(\"id\");'", Deny, "php:deny-arg:-r"},
		{"php -f x.php", Deny, "php:deny-arg:-f"},
		{"php -v script.php", Deny, "php:deny-arg"},
		{"php -S 0.0.0.0:80", Deny, "php:deny-arg"},
		{"node", Deny, "node:require"},
		{"node app.js", Deny, "node:deny-arg"},
		{"node -e 'process.exit()'", Deny, "node:deny-arg:-e"},
		{"node -p 1", Deny, "node:deny-arg:-p"},
		{"node --version app.js", Deny, "node:deny-arg"},
		{"node --inspect", Deny, "node:deny-arg"},
		{"python", Deny, "python:require"},
		{"python3", Deny, "python3:require"},
		{"python3 -c 'import os'", Deny, "python3:deny-arg:-c"},
		{"python3 script.py", Deny, "python3:deny-arg"},
		{"python3 -m http.server", Deny, "python3:deny-arg:-m"},
		{"python3 -V script.py", Deny, "python3:deny-arg"},
		{"python3 -", Deny, "python3:deny-arg"},
		{"python2 -c 1", Deny, "python2:deny-arg"},
		{"java", Deny, "java:require"},
		{"java -jar app.jar", Deny, "java:deny-arg:-jar"},
		{"java -version -jar x.jar", Deny, "java:deny-arg"},
		{"java Main", Deny, "java:deny-arg"},
		{"java -cp . Main", Deny, "java:deny-arg"},
	}, false)
}

func TestToolsSandbox(t *testing.T) {
	runRO(t, netAllow(
		"openssl x509 -in c.pem -out c.der -outform der -noout",
		"openssl s_client -connect host:443 -sess_out s.pem",
	), true)
	runRO(t, []roCase{
		{"openssl genrsa 2048", Deny, "openssl:sub"},
		{"openssl req -new -key k.pem", Deny, "openssl:deny-flag"},
		{"openssl x509 -noout -config /tmp/c.cnf", Deny, "openssl:deny-flag"},
		{"ssh-keygen -t ed25519", Deny, "ssh-keygen:deny-flag"},
		{"ssh-keygen -R host", Deny, "ssh-keygen:deny-flag"},
		{"nginx -s stop", Deny, "nginx:deny-flag"},
		{"python3 -c 1", Deny, "python3:deny-arg"},
	}, true)
}

func TestToolsShowListsCategories(t *testing.T) {
	c := newChecker(t)
	for _, cat := range []string{"network", "tools"} {
		if s := c.Show(cat); len(s) < 50 {
			t.Fatalf("Show(%q) too short: %q", cat, s)
		}
	}
}
