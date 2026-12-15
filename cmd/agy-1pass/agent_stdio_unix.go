//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
)

func dialDesktopSSHAgent(ctx context.Context) (net.Conn, error) {
	sock := strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK"))
	if sock == "" {
		return nil, errors.New("SSH_AUTH_SOCK is not set (configure 1Password Desktop SSH Agent socket before running `agy-1pass ssh agent-stdio` in desktop mode)")
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", sock)
	if err != nil {
		return nil, fmt.Errorf("connect to SSH_AUTH_SOCK %q: %w", sock, err)
	}
	return conn, nil
}
