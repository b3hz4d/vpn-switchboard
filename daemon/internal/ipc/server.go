// Package ipc is the app ↔ daemon protocol: newline-delimited JSON over a Unix socket.
//
//	app → daemon   {"id": 1, "method": "connect", "params": {...}}
//	daemon → app   {"id": 1, "result": {...}}   or   {"id": 1, "error": "..."}
//	daemon → app   {"event": "state", "data": {...}}   (pushed at any time)
//
// Only root and the user(s) given with --allow-uid may connect.
package ipc

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type Request struct {
	ID     int64           `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

type response struct {
	ID     int64  `json:"id"`
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}

type event struct {
	Event string `json:"event"`
	Data  any    `json:"data"`
}

type Handler func(method string, params json.RawMessage) (any, error)

type Server struct {
	Path      string
	AllowUIDs map[uint32]bool
	Handler   Handler
	// OnConnect is called (outside any lock) for each newly accepted client.
	OnConnect func()
	Log       func(string)

	mu       sync.Mutex
	listener net.Listener
	clients  map[*client]struct{}
}

type client struct {
	conn net.Conn
	mu   sync.Mutex
	enc  *json.Encoder
}

// send writes one message. An app that stops reading is dropped after a short timeout,
// so it can never stall the helper (events are sent from the DNS and routing paths).
func (c *client) send(v any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	err := c.enc.Encode(v)
	if err != nil {
		c.conn.Close()
	}
	return err
}

func (s *Server) logf(format string, args ...any) {
	if s.Log != nil {
		s.Log(fmt.Sprintf(format, args...))
	}
}

func (s *Server) Start() error {
	_ = os.Remove(s.Path)
	l, err := net.Listen("unix", s.Path)
	if err != nil {
		return err
	}
	// Anyone may reach accept(); peerAllowed decides who stays connected.
	if err := os.Chmod(s.Path, 0o666); err != nil {
		l.Close()
		return err
	}
	s.mu.Lock()
	s.listener = l
	s.clients = map[*client]struct{}{}
	s.mu.Unlock()
	go s.acceptLoop(l)
	return nil
}

func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener != nil {
		s.listener.Close()
	}
	for c := range s.clients {
		c.conn.Close()
	}
	_ = os.Remove(s.Path)
}

func (s *Server) ClientCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.clients)
}

func (s *Server) acceptLoop(l net.Listener) {
	for {
		conn, err := l.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				s.logf("ipc accept: %v", err)
			}
			return
		}
		uid, err := peerUID(conn)
		if err != nil || !(uid == 0 || uid == uint32(os.Getuid()) || s.AllowUIDs[uid]) {
			s.logf("ipc: refused connection from uid %d", uid)
			conn.Close()
			continue
		}
		c := &client{conn: conn, enc: json.NewEncoder(conn)}
		s.mu.Lock()
		s.clients[c] = struct{}{}
		s.mu.Unlock()
		go s.serve(c)
		if s.OnConnect != nil {
			s.OnConnect()
		}
	}
}

func peerUID(conn net.Conn) (uint32, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var credErr error
	err = raw.Control(func(fd uintptr) {
		cred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if err != nil {
			credErr = err
			return
		}
		uid = cred.Uid
	})
	if err != nil {
		return 0, err
	}
	return uid, credErr
}

func (s *Server) serve(c *client) {
	defer func() {
		s.mu.Lock()
		delete(s.clients, c)
		s.mu.Unlock()
		c.conn.Close()
	}()
	sc := bufio.NewScanner(c.conn)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var req Request
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			_ = c.send(response{Error: "bad request: " + err.Error()})
			continue
		}
		go func(req Request) {
			result, err := s.Handler(req.Method, req.Params)
			resp := response{ID: req.ID, Result: result}
			if err != nil {
				resp.Error = err.Error()
				resp.Result = nil
			} else if result == nil {
				resp.Result = struct{}{}
			}
			_ = c.send(resp)
		}(req)
	}
}

// Broadcast pushes an event to every connected app.
func (s *Server) Broadcast(name string, data any) {
	s.mu.Lock()
	clients := make([]*client, 0, len(s.clients))
	for c := range s.clients {
		clients = append(clients, c)
	}
	s.mu.Unlock()
	for _, c := range clients {
		_ = c.send(event{Event: name, Data: data})
	}
}
