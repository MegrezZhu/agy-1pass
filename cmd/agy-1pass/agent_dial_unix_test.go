//go:build !windows

package main

import (
	"net"
	"time"
)

func dialTestAgentSock(sockPath string) (net.Conn, error) {
	return net.DialTimeout("unix", sockPath, 5*time.Second)
}
