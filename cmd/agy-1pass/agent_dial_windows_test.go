//go:build windows

package main

import (
	"net"
	"time"

	"github.com/Microsoft/go-winio"
)

func dialTestAgentSock(sockPath string) (net.Conn, error) {
	timeout := 5 * time.Second
	return winio.DialPipe(sockPath, &timeout)
}
