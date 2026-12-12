package sshtest

import (
	"io"
	"net"
	"strconv"
	"sync"

	"golang.org/x/crypto/ssh"
)

// remoteForwards serves tcpip-forward / cancel-tcpip-forward requests of one
// connection. Listeners always bind 127.0.0.1 and are closed with the
// connection.
type remoteForwards struct {
	s  *Server
	sc *ssh.ServerConn

	mu     sync.Mutex
	ls     map[string]net.Listener // "addr:port" as requested -> listener
	closed bool
}

type fwdReq struct {
	Addr string
	Port uint32
}

// handle answers r if it is a remote-forward request.
func (rf *remoteForwards) handle(r *ssh.Request) bool {
	switch r.Type {
	case "tcpip-forward":
		rf.listen(r)
	case "cancel-tcpip-forward":
		var p fwdReq
		ok := ssh.Unmarshal(r.Payload, &p) == nil
		if ok {
			rf.mu.Lock()
			l := rf.ls[net.JoinHostPort(p.Addr, strconv.Itoa(int(p.Port)))]
			ok = l != nil
			rf.mu.Unlock()
			if ok {
				_ = l.Close()
			}
		}
		_ = r.Reply(ok, nil)
	default:
		return false
	}
	return true
}

func (rf *remoteForwards) listen(r *ssh.Request) {
	var p fwdReq
	if !rf.s.set.forward || ssh.Unmarshal(r.Payload, &p) != nil {
		_ = r.Reply(false, nil)
		return
	}
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(p.Port))))
	if err != nil {
		_ = r.Reply(false, nil)
		return
	}
	port := uint32(l.Addr().(*net.TCPAddr).Port)
	rf.mu.Lock()
	if rf.closed {
		rf.mu.Unlock()
		_ = l.Close()
		_ = r.Reply(false, nil)
		return
	}
	// The client cancels with the port it asked for; 0 is answered with the
	// allocated port and cancelled with that one.
	key := net.JoinHostPort(p.Addr, strconv.Itoa(int(p.Port)))
	if p.Port == 0 {
		key = net.JoinHostPort(p.Addr, strconv.Itoa(int(port)))
	}
	rf.ls[key] = l
	rf.mu.Unlock()
	var reply []byte
	if p.Port == 0 {
		reply = ssh.Marshal(struct{ Port uint32 }{port})
	}
	_ = r.Reply(true, reply)
	rf.s.wg.Add(1)
	go rf.accept(l, p.Addr, port)
}

func (rf *remoteForwards) accept(l net.Listener, addr string, port uint32) {
	defer rf.s.wg.Done()
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		rf.s.wg.Add(1)
		go rf.serve(c, addr, port)
	}
}

// serve hands one accepted connection to the client as a forwarded-tcpip
// channel.
func (rf *remoteForwards) serve(c net.Conn, addr string, port uint32) {
	defer rf.s.wg.Done()
	defer c.Close()
	ra := c.RemoteAddr().(*net.TCPAddr)
	payload := ssh.Marshal(struct {
		Addr       string
		Port       uint32
		OriginAddr string
		OriginPort uint32
	}{addr, port, ra.IP.String(), uint32(ra.Port)})
	ch, reqs, err := rf.sc.OpenChannel("forwarded-tcpip", payload)
	if err != nil {
		return
	}
	rf.s.forwards.Add(1)
	go ssh.DiscardRequests(reqs)
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(ch, c); _ = ch.CloseWrite(); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, ch); done <- struct{}{} }()
	<-done
	_ = ch.Close()
	_ = c.Close()
	<-done
}

// closeAll closes every listener of the connection.
func (rf *remoteForwards) closeAll() {
	rf.mu.Lock()
	rf.closed = true
	ls := rf.ls
	rf.ls = map[string]net.Listener{}
	rf.mu.Unlock()
	for _, l := range ls {
		_ = l.Close()
	}
}
