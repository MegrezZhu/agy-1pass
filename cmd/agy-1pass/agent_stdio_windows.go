//go:build windows

package main

import (
	"context"
	"fmt"
	"net"

	"github.com/Microsoft/go-winio"
)

const windowsOpenSSHAgentPipe = `\\.\pipe\openssh-ssh-agent`

func dialDesktopSSHAgent(ctx context.Context) (net.Conn, error) {
	conn, err := winio.DialPipeContext(ctx, windowsOpenSSHAgentPipe)
	if err != nil {
		return nil, fmt.Errorf("connect to Windows SSH agent pipe %s (is 1Password Desktop SSH Agent enabled?): %w", windowsOpenSSHAgentPipe, err)
	}
	return conn, nil
}
