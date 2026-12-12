package sshagent

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"

	"golang.org/x/crypto/ssh/agent"
)

// Server runs an ephemeral SSH agent listener on a per-invocation local endpoint
// (Windows Named Pipe with current-user-SID-only SDDL ACL, or Unix 0600 domain socket
// inside a 0700 temp directory).
type Server struct {
	// PipePath is the endpoint path suitable for the SSH_AUTH_SOCK environment variable
	// (e.g., \\.\pipe\agy-1pass-ssh-<hex> on Windows, or /tmp/.../agent.sock on Unix).
	PipePath string

	// IdentityAgentArg is the endpoint value safe to pass to `ssh -o IdentityAgent=<val>`
	// (e.g., //./pipe/agy-1pass-ssh-<hex> on Windows OpenSSH so readconf.c does not
	// unescape backslashes, or /tmp/.../agent.sock on Unix).
	IdentityAgentArg string

	agent   agent.ExtendedAgent
	ln      net.Listener
	cleanup func()

	closeOnce sync.Once
	wg        sync.WaitGroup

	mu    sync.Mutex
	conns map[net.Conn]struct{}
}

// StartServer binds an ephemeral OS-secured listener and begins serving a immediately.
// Callers MUST defer srv.Close() so the endpoint is torn down as soon as the Git
// subprocess finishes.
func StartServer(a agent.ExtendedAgent) (*Server, error) {
	if a == nil {
		return nil, errors.New("ssh agent is nil")
	}

	ln, pipePath, identityAgentArg, cleanup, err := listenEphemeral()
	if err != nil {
		return nil, err
	}

	s := &Server{
		PipePath:         pipePath,
		IdentityAgentArg: identityAgentArg,
		agent:            a,
		ln:               ln,
		cleanup:          cleanup,
		conns:            make(map[net.Conn]struct{}),
	}

	s.wg.Add(1)
	go s.acceptLoop()

	return s, nil
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.trackConn(conn, true)
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer s.trackConn(c, false)
			defer func() { _ = c.Close() }()
			err := agent.ServeAgent(s.agent, c)
			if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				// Errors from agent methods are already logged/handled inside ServeAgent;
				// silently close broken client pipes on shutdown.
				return
			}
		}(conn)
	}
}

func (s *Server) trackConn(c net.Conn, add bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if add {
		s.conns[c] = struct{}{}
	} else {
		delete(s.conns, c)
	}
}

// Close tears down the listener, closes any active client connections, waits for all
// handler goroutines to exit, and removes any temporary socket directory.
func (s *Server) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		if s.ln != nil {
			closeErr = s.ln.Close()
		}
		s.mu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()

		s.wg.Wait()

		if s.cleanup != nil {
			s.cleanup()
		}
	})
	return closeErr
}

func randomHexToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random ssh agent token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}
