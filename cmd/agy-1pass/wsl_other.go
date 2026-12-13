//go:build !windows

package main

import (
	"context"
	"errors"
)

type wslSignPrep struct {
	args        []string
	hasWSLPaths bool
}

func (p *wslSignPrep) Cleanup() {}

func (p *wslSignPrep) FinalizeSignOutputs() error { return nil }

func hasPOSIXWSLPaths(_ []string) bool { return false }

func prepareGitSignArgsForHost(_ context.Context, signArgs []string, _ bool, _ cliDeps) (*wslSignPrep, error) {
	return &wslSignPrep{
		args: append([]string(nil), signArgs...),
	}, nil
}

func findOPSSHSignWSLBinary() (string, error) {
	return "", errors.New("op-ssh-sign-wsl.exe is Windows-only")
}
