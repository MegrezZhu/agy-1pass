//go:build windows

package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type stagedSigCopy struct {
	localPayloadPath string
	destSigPath      string
}

type wslSignPrep struct {
	args          []string
	hasWSLPaths   bool
	stageDir      string
	stagedOutputs []stagedSigCopy
}

func (p *wslSignPrep) Cleanup() {
	if p != nil && p.stageDir != "" {
		_ = os.RemoveAll(p.stageDir)
	}
}

func (p *wslSignPrep) FinalizeSignOutputs() error {
	if p == nil {
		return nil
	}
	for _, item := range p.stagedOutputs {
		srcSig := item.localPayloadPath + ".sig"
		sigBytes, err := os.ReadFile(srcSig)
		if err != nil {
			return fmt.Errorf("read staged signature %q: %w", srcSig, err)
		}
		if err := os.WriteFile(item.destSigPath, sigBytes, 0o644); err != nil {
			return fmt.Errorf("copy signature back to WSL path %q: %w", item.destSigPath, err)
		}
	}
	return nil
}

func isPOSIXWSLPath(p string) bool {
	return strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//")
}

func hasPOSIXWSLPaths(signArgs []string) bool {
	locs := findSSHKeygenPathArgs(signArgs)
	for _, loc := range locs {
		if isPOSIXWSLPath(loc.path) {
			return true
		}
	}
	return false
}

type sshKeygenPathArg struct {
	argIndex   int
	flagPrefix string // "", "-f", "-s", "-r" when attached form like "-f/tmp/key"
	path       string
	isPayload  bool
}

// findSSHKeygenPathArgs locates every file-path argument in `ssh-keygen -Y ...`:
// `-f <file>`, `-s <sig>`, `-r <krl>` (both split and attached forms) plus
// trailing positional payload file(s).
func findSSHKeygenPathArgs(args []string) []sshKeygenPathArg {
	var out []sshKeygenPathArg
	afterDoubleDash := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if afterDoubleDash {
			out = append(out, sshKeygenPathArg{argIndex: i, path: a, isPayload: true})
			continue
		}
		if a == "--" {
			afterDoubleDash = true
			continue
		}
		switch a {
		case "-f", "-s", "-r":
			if i+1 < len(args) {
				out = append(out, sshKeygenPathArg{argIndex: i + 1, path: args[i+1]})
				i++
			}
			continue
		case "-Y", "-n", "-I", "-O":
			// Non-path options that consume the next argument.
			i++
			continue
		}
		if strings.HasPrefix(a, "-f") && len(a) > 2 {
			out = append(out, sshKeygenPathArg{argIndex: i, flagPrefix: "-f", path: a[2:]})
			continue
		}
		if strings.HasPrefix(a, "-s") && len(a) > 2 {
			out = append(out, sshKeygenPathArg{argIndex: i, flagPrefix: "-s", path: a[2:]})
			continue
		}
		if strings.HasPrefix(a, "-r") && len(a) > 2 {
			out = append(out, sshKeygenPathArg{argIndex: i, flagPrefix: "-r", path: a[2:]})
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			continue
		}
		out = append(out, sshKeygenPathArg{argIndex: i, path: a, isPayload: true})
	}
	return out
}

func translateWSLPath(
	ctx context.Context,
	posixPath string,
	getenv func(string) string,
	runWslPath func(context.Context, string) (string, error),
) (string, error) {
	if !isPOSIXWSLPath(posixPath) {
		return posixPath, nil
	}

	// Fast path 1: /mnt/<single-ascii-letter>[/...] -> <UPPER>:\... (zero subprocesses).
	if len(posixPath) >= 6 && strings.HasPrefix(posixPath, "/mnt/") {
		drive := posixPath[5]
		isAlpha := (drive >= 'a' && drive <= 'z') || (drive >= 'A' && drive <= 'Z')
		if isAlpha && (len(posixPath) == 6 || posixPath[6] == '/') {
			driveUpper := strings.ToUpper(string(drive))
			if len(posixPath) == 6 {
				return driveUpper + `:\`, nil
			}
			rest := strings.TrimPrefix(posixPath[6:], "/")
			return driveUpper + `:\` + filepath.FromSlash(rest), nil
		}
	}

	// Fast path 2: WSL_DISTRO_NAME env var -> \\wsl.localhost\<distro>\<path>.
	if getenv != nil {
		if distro := strings.TrimSpace(getenv("WSL_DISTRO_NAME")); distro != "" {
			rel := filepath.FromSlash(strings.TrimPrefix(posixPath, "/"))
			return `\\wsl.localhost\` + distro + `\` + rel, nil
		}
	}

	// Fallback: invoke wsl.exe -e wslpath -w <posixPath>.
	if runWslPath == nil {
		runWslPath = defaultRunWslPath
	}
	winPath, err := runWslPath(ctx, posixPath)
	if err != nil {
		return "", fmt.Errorf("translate WSL path %q: %w", posixPath, err)
	}
	return strings.TrimSpace(winPath), nil
}

func defaultRunWslPath(ctx context.Context, posixPath string) (string, error) {
	wCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(wCtx, "wsl.exe", "-e", "wslpath", "-w", posixPath)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return "", fmt.Errorf("wsl.exe -e wslpath -w failed: %s (%w)", msg, err)
		}
		return "", fmt.Errorf("wsl.exe -e wslpath -w failed: %w", err)
	}
	out := strings.TrimSpace(stdout.String())
	if out == "" {
		return "", fmt.Errorf("wsl.exe -e wslpath -w returned empty path for %q", posixPath)
	}
	return out, nil
}

// prepareGitSignArgsForHost translates WSL POSIX paths on Windows for ssh-keygen.exe /
// op-ssh-sign.exe and transparently stages UNC (\\wsl.localhost\...) files into a 0700
// local Windows temp directory (copying .sig outputs back on -Y sign) so Windows OpenSSH
// never hits 9P UNC ACL warnings or file-locking errors.
func prepareGitSignArgsForHost(ctx context.Context, signArgs []string, isSign bool, deps cliDeps) (*wslSignPrep, error) {
	prep := &wslSignPrep{
		args: append([]string(nil), signArgs...),
	}
	locs := findSSHKeygenPathArgs(signArgs)
	if len(locs) == 0 {
		return prep, nil
	}

	getenv := deps.getenv
	if getenv == nil {
		getenv = os.Getenv
	}

	type translatedArg struct {
		loc        sshKeygenPathArg
		translated string
	}
	var translatedList []translatedArg
	needsStage := false

	for _, loc := range locs {
		if !isPOSIXWSLPath(loc.path) {
			continue
		}
		prep.hasWSLPaths = true
		winPath, err := translateWSLPath(ctx, loc.path, getenv, deps.runWslPath)
		if err != nil {
			return nil, err
		}
		translatedList = append(translatedList, translatedArg{loc: loc, translated: winPath})
		if strings.HasPrefix(winPath, `\\`) {
			needsStage = true
		}
	}

	if !prep.hasWSLPaths {
		return prep, nil
	}

	if needsStage {
		stageDir, err := os.MkdirTemp("", "agy-1pass-wsl-*")
		if err != nil {
			return nil, fmt.Errorf("create Windows WSL staging dir: %w", err)
		}
		_ = os.Chmod(stageDir, 0o700)
		prep.stageDir = stageDir
	}

	for idx, item := range translatedList {
		finalPath := item.translated
		if prep.stageDir != "" && strings.HasPrefix(item.translated, `\\`) {
			data, readErr := os.ReadFile(item.translated)
			if readErr == nil {
				base := filepath.Base(item.translated)
				if base == "" || base == "." || base == `\` {
					base = "file"
				}
				localPath := filepath.Join(prep.stageDir, fmt.Sprintf("%02d-%s", idx, base))
				if writeErr := os.WriteFile(localPath, data, 0o600); writeErr != nil {
					prep.Cleanup()
					return nil, fmt.Errorf("stage WSL file %q locally: %w", item.loc.path, writeErr)
				}
				finalPath = localPath
				if isSign && item.loc.isPayload {
					prep.stagedOutputs = append(prep.stagedOutputs, stagedSigCopy{
						localPayloadPath: localPath,
						destSigPath:      item.translated + ".sig",
					})
				}
			}
		}
		if item.loc.flagPrefix != "" {
			prep.args[item.loc.argIndex] = item.loc.flagPrefix + finalPath
		} else {
			prep.args[item.loc.argIndex] = finalPath
		}
	}

	return prep, nil
}

// findOPSSHSignWSLBinary locates 1Password's WSL-aware op-ssh-sign-wsl.exe on Windows.
func findOPSSHSignWSLBinary() (string, error) {
	if envPath := strings.TrimSpace(os.Getenv("OP_SSH_SIGN_PATH")); envPath != "" {
		if fileExists(envPath) {
			return envPath, nil
		}
		return "", fmt.Errorf("OP_SSH_SIGN_PATH points to %q, which does not exist", envPath)
	}
	if p, err := exec.LookPath("op-ssh-sign-wsl.exe"); err == nil {
		return p, nil
	}
	if p, err := exec.LookPath("op-ssh-sign-wsl"); err == nil {
		return p, nil
	}
	var candidates []string
	if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
		candidates = append(candidates, filepath.Join(localAppData, "1Password", "app", "8", "op-ssh-sign-wsl.exe"))
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, "AppData", "Local", "1Password", "app", "8", "op-ssh-sign-wsl.exe"))
	}
	for _, c := range candidates {
		if fileExists(c) {
			return c, nil
		}
	}
	return "", fmt.Errorf("op-ssh-sign-wsl.exe not found (checked OP_SSH_SIGN_PATH, PATH, and %s)", strings.Join(candidates, ", "))
}
