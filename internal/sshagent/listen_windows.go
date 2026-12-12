//go:build windows

package sshagent

import (
	"errors"
	"fmt"
	"net"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func listenEphemeral() (ln net.Listener, pipePath string, identityAgentArg string, cleanup func(), err error) {
	sddl, err := currentUserOnlySDDL()
	if err != nil {
		return nil, "", "", nil, err
	}

	suffix, err := randomHexToken(16)
	if err != nil {
		return nil, "", "", nil, err
	}

	pipeName := "agy-1pass-ssh-" + suffix
	pipePath = `\\.\pipe\` + pipeName
	// Windows OpenSSH readconf.c strips a leading backslash when parsing
	// `-o IdentityAgent=\\.\pipe\...`, whereas `//./pipe/...` is preserved verbatim
	// and accepted natively by Windows OpenSSH's Win32 CreateFile pipe client.
	identityAgentArg = "//./pipe/" + pipeName

	ln, err = winio.ListenPipe(pipePath, &winio.PipeConfig{
		SecurityDescriptor: sddl,
		MessageMode:        false,
		InputBufferSize:    65536,
		OutputBufferSize:   65536,
	})
	if err != nil {
		return nil, "", "", nil, fmt.Errorf("listen on Windows named pipe %q: %w", pipePath, err)
	}

	return ln, pipePath, identityAgentArg, nil, nil
}

// currentUserOnlySDDL builds a protected DACL granting Generic All (GA) access
// strictly to the current Windows process user's SID and denying all others.
func currentUserOnlySDDL() (string, error) {
	tok := windows.GetCurrentProcessToken()
	user, err := tok.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("query current Windows user SID: %w", err)
	}
	if user == nil || user.User.Sid == nil {
		return "", errors.New("current Windows process token returned empty user SID")
	}
	sid := user.User.Sid.String()
	if sid == "" {
		return "", errors.New("failed to format current Windows user SID")
	}
	return fmt.Sprintf("D:P(A;;GA;;;%s)", sid), nil
}
