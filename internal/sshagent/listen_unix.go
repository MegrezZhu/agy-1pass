//go:build !windows

package sshagent

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
)

func listenEphemeral() (ln net.Listener, pipePath string, identityAgentArg string, cleanup func(), err error) {
	dir, err := os.MkdirTemp("", "agy-1pass-ssh-*")
	if err != nil {
		return nil, "", "", nil, fmt.Errorf("create temp ssh agent directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, "", "", nil, fmt.Errorf("chmod temp ssh agent directory: %w", err)
	}

	sockPath := filepath.Join(dir, "agent.sock")
	ln, err = net.Listen("unix", sockPath)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, "", "", nil, fmt.Errorf("listen on Unix ssh agent socket %q: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.RemoveAll(dir)
		return nil, "", "", nil, fmt.Errorf("chmod Unix ssh agent socket %q: %w", sockPath, err)
	}

	cleanup = func() {
		_ = os.RemoveAll(dir)
	}
	return ln, sockPath, sockPath, cleanup, nil
}
