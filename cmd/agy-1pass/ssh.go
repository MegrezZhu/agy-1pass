package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"agy-1pass/internal/opclient"
	"agy-1pass/internal/policy"
	"agy-1pass/internal/sshagent"
	"agy-1pass/internal/tokenstore"
)

const (
	maxSSHRetryStderrCaptureBytes = 64 * 1024
	maxSSHAgentFrameBytes         = 16 << 20 // 16 MiB, matches x/crypto/ssh/agent
)

type passthroughMatch struct {
	matched        bool
	explicitPolicy string
	workspaceDir   string
	hostOverride   string
	subcmd         string // "-Y", "ssh-exec", "ssh-sign", "ssh-run", "ssh-agent-stdio", "scp", "sftp"
	rest           []string
	err            error
}

// matchPassthroughSubcommand checks whether args invokes a passthrough SSH/SCP/SFTP/signing
// command (`-Y ...`, `ssh exec ...`, `ssh sign ...`, `ssh run ...`, `scp ...`, `sftp ...`),
// parsing ONLY leading agy-1pass flags before the passthrough arguments so native `ssh`,
// `scp`, `sftp`, `ssh-keygen`, and arbitrary command flags are NEVER swallowed.
func matchPassthroughSubcommand(args []string) passthroughMatch {
	if len(args) == 0 {
		return passthroughMatch{}
	}
	// Fast path: Git invokes `gpg.ssh.program` directly as `agy-1pass -Y sign ...`.
	if args[0] == "-Y" {
		return passthroughMatch{matched: true, subcmd: "-Y", rest: args}
	}

	var explicitPolicy, workspaceDir string
	idx := 0
	for idx < len(args) {
		p, w, consumed, ok, parseErr := consumeOneGlobalFlag(args[idx:])
		if parseErr != nil {
			// Let extractGlobalFlags report malformed global flags cleanly.
			return passthroughMatch{}
		}
		if !ok {
			break
		}
		if p != "" {
			explicitPolicy = p
		}
		if w != "" {
			workspaceDir = w
		}
		idx += consumed
	}
	if idx >= len(args) {
		return passthroughMatch{}
	}

	switch args[idx] {
	case "-Y":
		return passthroughMatch{
			matched:        true,
			explicitPolicy: explicitPolicy,
			workspaceDir:   workspaceDir,
			subcmd:         "-Y",
			rest:           args[idx:],
		}

	case "scp", "sftp":
		cmd := args[idx]
		p, w, _, rest, err := consumeLeadingPassthroughFlags(args[idx+1:], explicitPolicy, workspaceDir, false)
		return passthroughMatch{
			matched:        true,
			explicitPolicy: p,
			workspaceDir:   w,
			subcmd:         cmd,
			rest:           rest,
			err:            err,
		}

	case "ssh":
		// Peek past optional --policy / --workspace flags immediately after `ssh`
		// so both `agy-1pass ssh --policy p exec ...` and `agy-1pass ssh exec --policy p ...` work.
		j := idx + 1
		sshPolicy := explicitPolicy
		sshWorkspace := workspaceDir
		for j < len(args) {
			p, w, consumed, ok, parseErr := consumeOneGlobalFlag(args[j:])
			if parseErr != nil {
				return passthroughMatch{}
			}
			if !ok {
				break
			}
			if p != "" {
				sshPolicy = p
			}
			if w != "" {
				sshWorkspace = w
			}
			j += consumed
		}
		if j >= len(args) {
			return passthroughMatch{}
		}
		switch args[j] {
		case "exec":
			p, w, _, rest, err := consumeLeadingPassthroughFlags(args[j+1:], sshPolicy, sshWorkspace, false)
			return passthroughMatch{
				matched:        true,
				explicitPolicy: p,
				workspaceDir:   w,
				subcmd:         "ssh-exec",
				rest:           rest,
				err:            err,
			}
		case "sign":
			p, w, _, rest, err := consumeLeadingPassthroughFlags(args[j+1:], sshPolicy, sshWorkspace, false)
			return passthroughMatch{
				matched:        true,
				explicitPolicy: p,
				workspaceDir:   w,
				subcmd:         "ssh-sign",
				rest:           rest,
				err:            err,
			}
		case "run":
			p, w, host, rest, err := consumeLeadingPassthroughFlags(args[j+1:], sshPolicy, sshWorkspace, true)
			return passthroughMatch{
				matched:        true,
				explicitPolicy: p,
				workspaceDir:   w,
				hostOverride:   host,
				subcmd:         "ssh-run",
				rest:           rest,
				err:            err,
			}
		case "agent-stdio":
			p, w, host, rest, err := consumeLeadingPassthroughFlags(args[j+1:], sshPolicy, sshWorkspace, true)
			if err == nil && len(rest) > 0 {
				err = fmt.Errorf("unexpected argument %q for ssh agent-stdio", rest[0])
			}
			return passthroughMatch{
				matched:        true,
				explicitPolicy: p,
				workspaceDir:   w,
				hostOverride:   host,
				subcmd:         "ssh-agent-stdio",
				rest:           rest,
				err:            err,
			}
		default:
			// Normal subcommands (`ssh list`, `ssh refresh`, `ssh help`) use standard dispatch.
			return passthroughMatch{}
		}

	default:
		return passthroughMatch{}
	}
}

func consumeLeadingPassthroughFlags(
	subArgs []string,
	explicitPolicy, workspaceDir string,
	allowHostFlag bool,
) (outPolicy, outWorkspace, outHost string, rest []string, err error) {
	outPolicy = explicitPolicy
	outWorkspace = workspaceDir
	j := 0
	for j < len(subArgs) {
		if subArgs[j] == "--" {
			j++
			break
		}
		if allowHostFlag {
			if subArgs[j] == "--host" {
				if j+1 >= len(subArgs) || strings.TrimSpace(subArgs[j+1]) == "" {
					return "", "", "", nil, errors.New("--host requires a hostname argument")
				}
				outHost = strings.TrimSpace(subArgs[j+1])
				j += 2
				continue
			}
			if strings.HasPrefix(subArgs[j], "--host=") {
				val := strings.TrimSpace(strings.TrimPrefix(subArgs[j], "--host="))
				if val == "" {
					return "", "", "", nil, errors.New("--host requires a non-empty hostname")
				}
				outHost = val
				j++
				continue
			}
		}
		p, w, consumed, ok, parseErr := consumeOneGlobalFlag(subArgs[j:])
		if parseErr != nil {
			return "", "", "", nil, parseErr
		}
		if !ok {
			break
		}
		if p != "" {
			outPolicy = p
		}
		if w != "" {
			outWorkspace = w
		}
		j += consumed
	}
	return outPolicy, outWorkspace, outHost, subArgs[j:], nil
}

func consumeOneGlobalFlag(args []string) (explicitPolicy, workspaceDir string, consumed int, ok bool, err error) {
	if len(args) == 0 {
		return "", "", 0, false, nil
	}
	arg := args[0]
	switch {
	case arg == "--policy":
		if len(args) < 2 || strings.TrimSpace(args[1]) == "" {
			return "", "", 0, true, errors.New("--policy requires a file path argument")
		}
		return strings.TrimSpace(args[1]), "", 2, true, nil
	case strings.HasPrefix(arg, "--policy="):
		val := strings.TrimSpace(strings.TrimPrefix(arg, "--policy="))
		if val == "" {
			return "", "", 0, true, errors.New("--policy requires a non-empty file path")
		}
		return val, "", 1, true, nil
	case arg == "--workspace":
		if len(args) < 2 || strings.TrimSpace(args[1]) == "" {
			return "", "", 0, true, errors.New("--workspace requires a directory path argument")
		}
		return "", strings.TrimSpace(args[1]), 2, true, nil
	case strings.HasPrefix(arg, "--workspace="):
		val := strings.TrimSpace(strings.TrimPrefix(arg, "--workspace="))
		if val == "" {
			return "", "", 0, true, errors.New("--workspace requires a non-empty directory path")
		}
		return "", val, 1, true, nil
	default:
		return "", "", 0, false, nil
	}
}

func makeOpClient(policyPath string, deps cliDeps) opclient.Client {
	if deps.newOpClient != nil {
		return deps.newOpClient(policyPath, deps.keyring)
	}
	store := tokenstore.New(policyPath, deps.keyring)
	return opclient.NewSDKClient(opclient.AuthConfig{
		AuthModeFunc: func() string {
			pol, err := policy.LoadPolicy(policyPath)
			if err != nil {
				return ""
			}
			return pol.AuthMode
		},
		AccountNameFunc: func() string {
			pol, err := policy.LoadPolicy(policyPath)
			if err != nil {
				return ""
			}
			return pol.DefaultAccount
		},
		ServiceAccountTokenFunc: func() (string, string, error) {
			tok, err := store.Get()
			if err != nil {
				return "", "", err
			}
			return tok, "OS keyring", nil
		},
		IntegrationName:    opclient.DefaultIntegrationName,
		IntegrationVersion: version,
	})
}

func effectivePolicyForDir(pol *policy.Policy, workspaceDir string) (*policy.Policy, string, error) {
	target := strings.TrimSpace(workspaceDir)
	if target == "" {
		cwd, err := os.Getwd()
		if err == nil {
			target = cwd
		}
	}
	if target == "" {
		return pol, "", nil
	}
	norm, err := policy.NormalizeWorkspacePath(target)
	if err != nil {
		if strings.TrimSpace(workspaceDir) != "" {
			return nil, "", fmt.Errorf("invalid --workspace path %q: %w", workspaceDir, err)
		}
		return pol, "", nil
	}
	eff, matched := pol.EffectivePolicy(norm)
	return eff, matched, nil
}

func runSSH(args []string, explicitPolicy, workspaceDir string, stdout, stderr io.Writer, deps cliDeps) error {
	if len(args) == 0 {
		printSSHUsage(stderr)
		return errors.New("missing ssh subcommand (expected exec, run, agent-stdio, sign, list, or refresh)")
	}

	policyPath, _ := policy.ResolvePolicyPath(explicitPolicy)
	cachePath := sshagent.CachePath(policyPath)

	switch args[0] {
	case "list":
		if len(args) > 1 {
			return fmt.Errorf("unexpected argument %q for ssh list", args[1])
		}
		pol, err := policy.LoadPolicy(policyPath)
		if err != nil {
			return fmt.Errorf("failed to load policy %q (fail-closed): %w", policyPath, err)
		}
		effPol, _, err := effectivePolicyForDir(pol, workspaceDir)
		if err != nil {
			return err
		}
		if len(effPol.AllowedVaults) == 0 {
			return fmt.Errorf("%w: run `agy-1pass policy allow-vault \"<vault>\"` (or pass `--workspace <dir>`)", sshagent.ErrNoAllowedVaults)
		}

		info, err := sshagent.CacheInfo(policyPath, effPol)
		if err != nil {
			return err
		}
		if !info.Exists {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			if _, rErr := sshagent.RefreshCache(ctx, cachePath, makeOpClient(policyPath, deps), effPol); rErr != nil {
				return rErr
			}
			info, err = sshagent.CacheInfo(policyPath, effPol)
			if err != nil {
				return err
			}
		}

		ageText := "just now"
		if !info.UpdatedAt.IsZero() {
			ageText = sshagent.FormatAge(info.Age)
		}
		if info.Stale {
			fmt.Fprintf(stdout, "SSH public-key cache: %d key(s), updated %s (stale — will auto-refresh on next SSH/Git operation or run `agy-1pass ssh refresh`)\n", len(info.Entries), ageText)
		} else {
			fmt.Fprintf(stdout, "SSH public-key cache: %d key(s), updated %s\n", len(info.Entries), ageText)
		}

		if len(info.Entries) == 0 {
			fmt.Fprintf(stdout, "No SSH keys cached for allowlisted vault(s) (%s).\nRun `agy-1pass ssh refresh` after adding an SSH Key item to an allowlisted vault.\n", strings.Join(effPol.AllowedVaults, ", "))
			return nil
		}
		for _, e := range info.Entries {
			fmt.Fprintf(stdout, "%s\t[vault: %s]\t%s\n  %s\n", e.ItemTitle, e.VaultTitle, e.Fingerprint, e.PublicKey)
		}
		return nil

	case "refresh":
		if len(args) > 1 {
			return fmt.Errorf("unexpected argument %q for ssh refresh", args[1])
		}
		pol, err := policy.LoadPolicy(policyPath)
		if err != nil {
			return fmt.Errorf("failed to load policy %q (fail-closed): %w", policyPath, err)
		}
		effPol, _, err := effectivePolicyForDir(pol, workspaceDir)
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		cache, err := sshagent.RefreshCache(ctx, cachePath, makeOpClient(policyPath, deps), effPol)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Refreshed SSH public-key cache at %s (%d key(s) in allowlisted vault(s))\n", cachePath, len(cache.Entries))
		for _, e := range cache.Entries {
			fmt.Fprintf(stdout, "  - %s (vault: %s) %s\n", e.ItemTitle, e.VaultTitle, e.Fingerprint)
		}
		return nil

	case "help", "--help", "-h":
		printSSHUsage(stdout)
		return nil

	default:
		printSSHUsage(stderr)
		return fmt.Errorf("unknown ssh subcommand: %q", args[0])
	}
}

func runSSHExec(sshArgs []string, explicitPolicy, workspaceDir string, stdin io.Reader, stdout, stderr io.Writer, deps cliDeps) int {
	findSSH := deps.findSSHBin
	if findSSH == nil {
		findSSH = findSSHBinary
	}
	return runOpenSSHClient("ssh exec", sshArgs, explicitPolicy, workspaceDir, findSSH, extractSSHTargetHost, func(code int) bool {
		return code == 255
	}, stdin, stdout, stderr, deps)
}

func runSCP(scpArgs []string, explicitPolicy, workspaceDir string, stdin io.Reader, stdout, stderr io.Writer, deps cliDeps) int {
	findSCP := deps.findSCPBin
	if findSCP == nil {
		findSCP = findSCPBinary
	}
	return runOpenSSHClient("scp", scpArgs, explicitPolicy, workspaceDir, findSCP, extractSCPTargetHost, func(code int) bool {
		return code == 1 || code == 255
	}, stdin, stdout, stderr, deps)
}

func runSFTP(sftpArgs []string, explicitPolicy, workspaceDir string, stdin io.Reader, stdout, stderr io.Writer, deps cliDeps) int {
	findSFTP := deps.findSFTPBin
	if findSFTP == nil {
		findSFTP = findSFTPBinary
	}
	return runOpenSSHClient("sftp", sftpArgs, explicitPolicy, workspaceDir, findSFTP, extractSFTPTargetHost, func(code int) bool {
		return code == 1 || code == 255
	}, stdin, stdout, stderr, deps)
}

func runOpenSSHClient(
	label string,
	clientArgs []string,
	explicitPolicy, workspaceDir string,
	findBin func() (string, error),
	extractHost func([]string) string,
	isRetryableExitCode func(int) bool,
	stdin io.Reader,
	stdout, stderr io.Writer,
	deps cliDeps,
) int {
	policyPath, _ := policy.ResolvePolicyPath(explicitPolicy)
	pol, err := policy.LoadPolicy(policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "agy-1pass %s error: failed to load policy %q (fail-closed): %v\n", label, policyPath, err)
		return 1
	}

	getenv := deps.getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	authStatus := opclient.InspectAuthStatus(pol, tokenstore.New(policyPath, deps.keyring).Exists(), getenv)

	binPath, err := findBin()
	if err != nil {
		fmt.Fprintf(stderr, "agy-1pass %s error: %v\n", label, err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	execFn := deps.execSubprocess
	if execFn == nil {
		execFn = defaultExecSubprocess
	}
	environFn := deps.environ
	if environFn == nil {
		environFn = os.Environ
	}

	switch authStatus.EffectiveBackend {
	case "desktop":
		// Preserve 1Password Desktop SSH Agent + Windows Hello without overriding IdentityAgent.
		childEnv := buildSanitizedChildEnv(environFn(), nil)
		return execFn(ctx, binPath, clientArgs, childEnv, stdin, stdout, stderr)

	case "service-account":
		effPol, _, err := effectivePolicyForDir(pol, workspaceDir)
		if err != nil {
			fmt.Fprintf(stderr, "agy-1pass %s error: %v\n", label, err)
			return 1
		}
		if len(effPol.AllowedVaults) == 0 {
			fmt.Fprintf(stderr, "agy-1pass %s error: %v: run `agy-1pass policy allow-vault \"<vault>\"` (or `--workspace <dir>`)\n", label, sshagent.ErrNoAllowedVaults)
			return 1
		}

		cachePath := sshagent.CachePath(policyPath)
		client := makeOpClient(policyPath, deps)

		targetHost := extractHost(clientArgs)
		keyFilter, _ := effPol.ResolveSSHHostKey(targetHost)

		// Soft TTL check: 0 1Password discovery calls on warm happy path!
		refreshedThisRun := false
		var initialEntries []sshagent.CacheEntry
		cacheInfo, infoErr := sshagent.CacheInfo(policyPath, effPol)
		if infoErr == nil && cacheInfo != nil && cacheInfo.Exists && !cacheInfo.Stale && len(cacheInfo.Entries) > 0 {
			initialEntries = sshagent.FilterEntriesByKeySelector(cacheInfo.Entries, keyFilter)
		} else {
			rCtx, rCancel := context.WithTimeout(ctx, 60*time.Second)
			refreshed, rErr := sshagent.RefreshCache(rCtx, cachePath, client, effPol)
			rCancel()
			if rErr != nil {
				fmt.Fprintf(stderr, "agy-1pass %s error: refresh SSH public-key cache: %v\n", label, rErr)
				return 1
			}
			refreshedThisRun = true
			initialEntries = sshagent.FilterEntriesByKeySelector(refreshed.Entries, keyFilter)
		}
		initialFPs := sshagent.FingerprintSet(initialEntries)

		runOnce := func(alreadyRefreshed bool, errWriter io.Writer) int {
			ag, err := sshagent.NewAgent(ctx, sshagent.AgentConfig{
				CachePath:        cachePath,
				Client:           client,
				Policy:           effPol,
				KeyFilter:        keyFilter,
				AlreadyRefreshed: alreadyRefreshed,
			})
			if err != nil {
				fmt.Fprintf(stderr, "agy-1pass %s error: %v\n", label, err)
				return 1
			}
			srv, err := sshagent.StartServer(ag)
			if err != nil {
				fmt.Fprintf(stderr, "agy-1pass %s error: start ephemeral SSH agent: %v\n", label, err)
				return 1
			}
			defer func() { _ = srv.Close() }()

			fullArgs := make([]string, 0, len(clientArgs)+2)
			fullArgs = append(fullArgs, "-o", "IdentityAgent="+srv.IdentityAgentArg)
			fullArgs = append(fullArgs, clientArgs...)

			childEnv := buildSanitizedChildEnv(environFn(), map[string]string{
				"SSH_AUTH_SOCK": srv.PipePath,
			})
			return execFn(ctx, binPath, fullArgs, childEnv, stdin, stdout, errWriter)
		}

		stderrCapture := newBoundedBuffer(maxSSHRetryStderrCaptureBytes)
		teeStderr := io.MultiWriter(stderr, stderrCapture)
		exitCode := runOnce(refreshedThisRun, teeStderr)

		// Sad-path self-healing: if auth failed (publickey / too many auth failures)
		// using a warm cache that hasn't been refreshed yet this run, refresh ONCE and retry
		// ONLY if the offered key set actually changed!
		if isRetryableExitCode(exitCode) && !refreshedThisRun && isSSHAuthKeyFailure(stderrCapture.String()) {
			rCtx, rCancel := context.WithTimeout(ctx, 60*time.Second)
			refreshed, rErr := sshagent.RefreshCache(rCtx, cachePath, client, effPol)
			rCancel()
			if rErr == nil {
				newEntries := sshagent.FilterEntriesByKeySelector(refreshed.Entries, keyFilter)
				newFPs := sshagent.FingerprintSet(newEntries)
				if !sshagent.FingerprintSetsEqual(initialFPs, newFPs) {
					fmt.Fprintln(stderr, "[agy-1pass] SSH auth failed with cached keys; refreshed cache from 1Password and retrying once...")
					return runOnce(true, stderr)
				}
			}
		}

		return exitCode

	default:
		fmt.Fprintf(stderr,
			"agy-1pass %s error: 1Password authentication is %s (authMode=%q); run `agy-1pass auth set-service-account` or `agy-1pass policy set-account`\n",
			label, authStatus.EffectiveBackend, authStatus.AuthMode,
		)
		return 1
	}
}

func runSSHRun(cmdArgs []string, explicitPolicy, workspaceDir, hostOverride string, stdin io.Reader, stdout, stderr io.Writer, deps cliDeps) int {
	if len(cmdArgs) == 0 || strings.TrimSpace(cmdArgs[0]) == "" {
		fmt.Fprintln(stderr, "agy-1pass ssh run error: missing command (usage: agy-1pass ssh run [--policy <path>] [--workspace <dir>] [--host <host>] -- <cmd> [args...])")
		return 2
	}

	policyPath, _ := policy.ResolvePolicyPath(explicitPolicy)
	pol, err := policy.LoadPolicy(policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "agy-1pass ssh run error: failed to load policy %q (fail-closed): %v\n", policyPath, err)
		return 1
	}

	getenv := deps.getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	authStatus := opclient.InspectAuthStatus(pol, tokenstore.New(policyPath, deps.keyring).Exists(), getenv)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	execFn := deps.execSubprocess
	if execFn == nil {
		execFn = defaultExecSubprocess
	}
	environFn := deps.environ
	if environFn == nil {
		environFn = os.Environ
	}

	switch authStatus.EffectiveBackend {
	case "desktop":
		// Execute directly without a shell wrapper, inheriting default Desktop SSH_AUTH_SOCK.
		childEnv := buildSanitizedChildEnv(environFn(), nil)
		return execFn(ctx, cmdArgs[0], cmdArgs[1:], childEnv, stdin, stdout, stderr)

	case "service-account":
		effPol, _, err := effectivePolicyForDir(pol, workspaceDir)
		if err != nil {
			fmt.Fprintf(stderr, "agy-1pass ssh run error: %v\n", err)
			return 1
		}
		if len(effPol.AllowedVaults) == 0 {
			fmt.Fprintf(stderr, "agy-1pass ssh run error: %v: run `agy-1pass policy allow-vault \"<vault>\"` (or `--workspace <dir>`)\n", sshagent.ErrNoAllowedVaults)
			return 1
		}

		cachePath := sshagent.CachePath(policyPath)
		client := makeOpClient(policyPath, deps)

		keyFilter := ""
		if targetHost := normalizeSSHDestinationHost(hostOverride); targetHost != "" {
			keyFilter, _ = effPol.ResolveSSHHostKey(targetHost)
		}

		refreshedThisRun := false
		cacheInfo, infoErr := sshagent.CacheInfo(policyPath, effPol)
		if infoErr != nil || cacheInfo == nil || !cacheInfo.Exists || cacheInfo.Stale || len(cacheInfo.Entries) == 0 {
			rCtx, rCancel := context.WithTimeout(ctx, 60*time.Second)
			_, rErr := sshagent.RefreshCache(rCtx, cachePath, client, effPol)
			rCancel()
			if rErr != nil {
				fmt.Fprintf(stderr, "agy-1pass ssh run error: refresh SSH public-key cache: %v\n", rErr)
				return 1
			}
			refreshedThisRun = true
		}

		ag, err := sshagent.NewAgent(ctx, sshagent.AgentConfig{
			CachePath:        cachePath,
			Client:           client,
			Policy:           effPol,
			KeyFilter:        keyFilter,
			AlreadyRefreshed: refreshedThisRun,
		})
		if err != nil {
			fmt.Fprintf(stderr, "agy-1pass ssh run error: %v\n", err)
			return 1
		}
		srv, err := sshagent.StartServer(ag)
		if err != nil {
			fmt.Fprintf(stderr, "agy-1pass ssh run error: start ephemeral SSH agent: %v\n", err)
			return 1
		}
		defer func() { _ = srv.Close() }()

		childEnv := buildSanitizedChildEnv(environFn(), map[string]string{
			"SSH_AUTH_SOCK": srv.PipePath,
		})
		// Execute directly without any shell wrapper.
		return execFn(ctx, cmdArgs[0], cmdArgs[1:], childEnv, stdin, stdout, stderr)

	default:
		fmt.Fprintf(stderr,
			"agy-1pass ssh run error: 1Password authentication is %s (authMode=%q); run `agy-1pass auth set-service-account` or `agy-1pass policy set-account`\n",
			authStatus.EffectiveBackend, authStatus.AuthMode,
		)
		return 1
	}
}

type stdioReadWriter struct {
	r io.Reader
	w io.Writer
}

func (s stdioReadWriter) Read(p []byte) (int, error) {
	return s.r.Read(p)
}

func (s stdioReadWriter) Write(p []byte) (int, error) {
	return s.w.Write(p)
}

// runSSHAgentStdio speaks the binary OpenSSH agent protocol directly over stdin/stdout.
// SECURITY & PROTOCOL INVARIANT: NEVER writes logs, hints, or text to stdout (only stderr).
func runSSHAgentStdio(explicitPolicy, workspaceDir, hostOverride string, stdin io.Reader, stdout, stderr io.Writer, deps cliDeps) int {
	policyPath, _ := policy.ResolvePolicyPath(explicitPolicy)
	pol, err := policy.LoadPolicy(policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "agy-1pass ssh agent-stdio error: failed to load policy %q (fail-closed): %v\n", policyPath, err)
		return 1
	}

	getenv := deps.getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	authStatus := opclient.InspectAuthStatus(pol, tokenstore.New(policyPath, deps.keyring).Exists(), getenv)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch authStatus.EffectiveBackend {
	case "desktop":
		dialFn := deps.dialDesktopAgent
		if dialFn == nil {
			dialFn = dialDesktopSSHAgent
		}
		conn, err := dialFn(ctx)
		if err != nil {
			fmt.Fprintf(stderr, "agy-1pass ssh agent-stdio error: %v\n", err)
			return 1
		}
		defer func() { _ = conn.Close() }()

		if err := proxySSHAgentFrames(ctx, conn, stdin, stdout); err != nil {
			fmt.Fprintf(stderr, "agy-1pass ssh agent-stdio error: %v\n", err)
			return 1
		}
		return 0

	case "service-account":
		effPol, _, err := effectivePolicyForDir(pol, workspaceDir)
		if err != nil {
			fmt.Fprintf(stderr, "agy-1pass ssh agent-stdio error: %v\n", err)
			return 1
		}
		if len(effPol.AllowedVaults) == 0 {
			fmt.Fprintf(stderr, "agy-1pass ssh agent-stdio error: %v: run `agy-1pass policy allow-vault \"<vault>\"` (or `--workspace <dir>`)\n", sshagent.ErrNoAllowedVaults)
			return 1
		}

		cachePath := sshagent.CachePath(policyPath)
		client := makeOpClient(policyPath, deps)

		keyFilter := ""
		if targetHost := normalizeSSHDestinationHost(hostOverride); targetHost != "" {
			keyFilter, _ = effPol.ResolveSSHHostKey(targetHost)
		}

		refreshedThisRun := false
		cacheInfo, infoErr := sshagent.CacheInfo(policyPath, effPol)
		if infoErr != nil || cacheInfo == nil || !cacheInfo.Exists || cacheInfo.Stale || len(cacheInfo.Entries) == 0 {
			rCtx, rCancel := context.WithTimeout(ctx, 60*time.Second)
			_, rErr := sshagent.RefreshCache(rCtx, cachePath, client, effPol)
			rCancel()
			if rErr != nil {
				fmt.Fprintf(stderr, "agy-1pass ssh agent-stdio error: refresh SSH public-key cache: %v\n", rErr)
				return 1
			}
			refreshedThisRun = true
		}

		ag, err := sshagent.NewAgent(ctx, sshagent.AgentConfig{
			CachePath:        cachePath,
			Client:           client,
			Policy:           effPol,
			KeyFilter:        keyFilter,
			AlreadyRefreshed: refreshedThisRun,
		})
		if err != nil {
			fmt.Fprintf(stderr, "agy-1pass ssh agent-stdio error: %v\n", err)
			return 1
		}

		if err := agent.ServeAgent(ag, stdioReadWriter{r: stdin, w: stdout}); err != nil && !errors.Is(err, io.EOF) {
			fmt.Fprintf(stderr, "agy-1pass ssh agent-stdio error: %v\n", err)
			return 1
		}
		return 0

	default:
		fmt.Fprintf(stderr,
			"agy-1pass ssh agent-stdio error: 1Password authentication is %s (authMode=%q); run `agy-1pass auth set-service-account` or `agy-1pass policy set-account`\n",
			authStatus.EffectiveBackend, authStatus.AuthMode,
		)
		return 1
	}
}

// proxySSHAgentFrames proxies length-prefixed OpenSSH agent messages strictly one
// request/response frame pair at a time, avoiding named-pipe half-close hangs on Windows.
func proxySSHAgentFrames(ctx context.Context, conn net.Conn, stdin io.Reader, stdout io.Writer) error {
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	var hdr [4]byte
	for {
		if _, err := io.ReadFull(stdin, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("read agent request length: %w", err)
		}
		reqLen := binary.BigEndian.Uint32(hdr[:])
		if reqLen == 0 || reqLen > maxSSHAgentFrameBytes {
			return fmt.Errorf("invalid agent request frame length: %d", reqLen)
		}
		reqBuf := make([]byte, 4+reqLen)
		copy(reqBuf[:4], hdr[:])
		if _, err := io.ReadFull(stdin, reqBuf[4:]); err != nil {
			return fmt.Errorf("read agent request body: %w", err)
		}
		if _, err := conn.Write(reqBuf); err != nil {
			return fmt.Errorf("forward request to desktop SSH agent: %w", err)
		}

		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return fmt.Errorf("read desktop SSH agent response length: %w", err)
		}
		respLen := binary.BigEndian.Uint32(hdr[:])
		if respLen == 0 || respLen > maxSSHAgentFrameBytes {
			return fmt.Errorf("invalid desktop SSH agent response length: %d", respLen)
		}
		respBuf := make([]byte, 4+respLen)
		copy(respBuf[:4], hdr[:])
		if _, err := io.ReadFull(conn, respBuf[4:]); err != nil {
			return fmt.Errorf("read desktop SSH agent response body: %w", err)
		}
		if _, err := stdout.Write(respBuf); err != nil {
			return fmt.Errorf("write agent response to stdout: %w", err)
		}
	}
}

func runSSHSign(signArgs []string, explicitPolicy, workspaceDir string, stdin io.Reader, stdout, stderr io.Writer, deps cliDeps) int {
	policyPath, _ := policy.ResolvePolicyPath(explicitPolicy)
	pol, err := policy.LoadPolicy(policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "agy-1pass ssh sign error: failed to load policy %q (fail-closed): %v\n", policyPath, err)
		return 1
	}

	getenv := deps.getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	authStatus := opclient.InspectAuthStatus(pol, tokenstore.New(policyPath, deps.keyring).Exists(), getenv)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	execFn := deps.execSubprocess
	if execFn == nil {
		execFn = defaultExecSubprocess
	}
	environFn := deps.environ
	if environFn == nil {
		environFn = os.Environ
	}

	isSignOp := isSSHKeygenSignOperation(signArgs)

	switch authStatus.EffectiveBackend {
	case "desktop":
		// On Windows with WSL POSIX paths, prefer 1Password's op-ssh-sign-wsl.exe (which
		// speaks POSIX paths natively); otherwise fall back to op-ssh-sign.exe with translated paths.
		if runtime.GOOS == "windows" && hasPOSIXWSLPaths(signArgs) {
			findWSLSign := deps.findOPSSHSignWSL
			if findWSLSign == nil {
				findWSLSign = findOPSSHSignWSLBinary
			}
			if wslBin, wErr := findWSLSign(); wErr == nil && wslBin != "" {
				childEnv := buildSanitizedChildEnv(environFn(), nil)
				return execFn(ctx, wslBin, signArgs, childEnv, stdin, stdout, stderr)
			}
		}

		findSign := deps.findOPSSHSign
		if findSign == nil {
			findSign = findOPSSHSignBinary
		}
		signBin, err := findSign()
		if err != nil {
			fmt.Fprintf(stderr, "agy-1pass ssh sign error: %v\n", err)
			return 1
		}

		prep, err := prepareGitSignArgsForHost(ctx, signArgs, isSignOp, deps)
		if err != nil {
			fmt.Fprintf(stderr, "agy-1pass ssh sign error: %v\n", err)
			return 1
		}
		defer prep.Cleanup()

		childEnv := buildSanitizedChildEnv(environFn(), nil)
		exitCode := execFn(ctx, signBin, prep.args, childEnv, stdin, stdout, stderr)
		if exitCode == 0 && isSignOp {
			if fErr := prep.FinalizeSignOutputs(); fErr != nil {
				fmt.Fprintf(stderr, "agy-1pass ssh sign error: %v\n", fErr)
				return 1
			}
		}
		return exitCode

	case "service-account":
		findKeygen := deps.findKeygenBin
		if findKeygen == nil {
			findKeygen = findSSHKeygenBinary
		}
		keygenBin, err := findKeygen()
		if err != nil {
			fmt.Fprintf(stderr, "agy-1pass ssh sign error: %v\n", err)
			return 1
		}

		prep, err := prepareGitSignArgsForHost(ctx, signArgs, isSignOp, deps)
		if err != nil {
			fmt.Fprintf(stderr, "agy-1pass ssh sign error: %v\n", err)
			return 1
		}
		defer prep.Cleanup()

		// Non-signing operations (-Y verify, -Y find-principals, -Y check-novalidate)
		// bypass the ephemeral SSH agent completely with ZERO 1Password API calls!
		if !isSignOp {
			childEnv := buildSanitizedChildEnv(environFn(), nil)
			return execFn(ctx, keygenBin, prep.args, childEnv, stdin, stdout, stderr)
		}

		effPol, _, err := effectivePolicyForDir(pol, workspaceDir)
		if err != nil {
			fmt.Fprintf(stderr, "agy-1pass ssh sign error: %v\n", err)
			return 1
		}
		if len(effPol.AllowedVaults) == 0 {
			fmt.Fprintf(stderr, "agy-1pass ssh sign error: %v: run `agy-1pass policy allow-vault \"<vault>\"` (or `--workspace <dir>`)\n", sshagent.ErrNoAllowedVaults)
			return 1
		}

		ag, err := sshagent.NewAgent(ctx, sshagent.AgentConfig{
			CachePath: sshagent.CachePath(policyPath),
			Client:    makeOpClient(policyPath, deps),
			Policy:    effPol,
		})
		if err != nil {
			fmt.Fprintf(stderr, "agy-1pass ssh sign error: %v\n", err)
			return 1
		}

		// Pre-flight cache-miss / soft-TTL refresh BEFORE ssh-keygen starts so
		// ssh-keygen's agent.List() immediately sees newly added or renamed signing keys!
		if pubKey := parseSignPubKeyFromArgs(prep.args); pubKey != nil {
			pCtx, pCancel := context.WithTimeout(ctx, 60*time.Second)
			_ = ag.EnsurePublicKey(pCtx, pubKey)
			pCancel()
		}

		srv, err := sshagent.StartServer(ag)
		if err != nil {
			fmt.Fprintf(stderr, "agy-1pass ssh sign error: start ephemeral SSH agent: %v\n", err)
			return 1
		}
		defer func() { _ = srv.Close() }()

		childEnv := buildSanitizedChildEnv(environFn(), map[string]string{
			"SSH_AUTH_SOCK": srv.PipePath,
		})
		exitCode := execFn(ctx, keygenBin, prep.args, childEnv, stdin, stdout, stderr)
		if exitCode == 0 {
			if fErr := prep.FinalizeSignOutputs(); fErr != nil {
				fmt.Fprintf(stderr, "agy-1pass ssh sign error: %v\n", fErr)
				return 1
			}
		}
		return exitCode

	default:
		fmt.Fprintf(stderr,
			"agy-1pass ssh sign error: 1Password authentication is %s (authMode=%q); run `agy-1pass auth set-service-account` or `agy-1pass policy set-account`\n",
			authStatus.EffectiveBackend, authStatus.AuthMode,
		)
		return 1
	}
}

func isSSHKeygenSignOperation(args []string) bool {
	for i := 0; i < len(args); i++ {
		if args[i] == "-Y" && i+1 < len(args) {
			return args[i+1] == "sign"
		}
		if strings.HasPrefix(args[i], "-Y") && len(args[i]) > 2 {
			return args[i][2:] == "sign"
		}
	}
	return false
}

func parseSignPubKeyFromArgs(args []string) ssh.PublicKey {
	var keyPath string
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			break
		}
		if args[i] == "-f" && i+1 < len(args) {
			keyPath = args[i+1]
			break
		}
		if strings.HasPrefix(args[i], "-f") && len(args[i]) > 2 {
			keyPath = args[i][2:]
			break
		}
	}
	if strings.TrimSpace(keyPath) == "" {
		return nil
	}
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		return nil
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(bytes.TrimSpace(raw))
	if err != nil {
		return nil
	}
	return pub
}

func isSSHAuthKeyFailure(stderrText string) bool {
	lower := strings.ToLower(stderrText)
	return strings.Contains(lower, "permission denied (publickey)") ||
		strings.Contains(lower, "too many authentication failures")
}

// extractSSHTargetHost parses OpenSSH argv to extract the target hostname for
// sshHostKeys lookup (skipping all standard options that take an argument,
// handling ssh://user@host:port/path, user@host, and [host]:port).
func extractSSHTargetHost(args []string) string {
	// OpenSSH flags that consume a separate option argument (from ssh(1)).
	const optsWithArg = "BbcDEeFIiJLlmOopPpQRSWw"

	var dest string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				dest = args[i+1]
			}
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags := a[1:]
			consumedNext := false
			for j := 0; j < len(flags); j++ {
				if strings.IndexByte(optsWithArg, flags[j]) >= 0 {
					// If this option is the last char in the cluster (e.g. "-p" or "-Tp"),
					// its value is the next argv element; otherwise the remainder of flags is its value.
					if j == len(flags)-1 {
						consumedNext = true
					}
					break
				}
			}
			if consumedNext {
				i++
			}
			continue
		}
		dest = a
		break
	}

	return normalizeSSHDestinationHost(dest)
}

// extractSCPTargetHost parses OpenSSH scp(1) argv and returns the first remote
// target host (supporting [user@]host:path, [user@][ipv6]:path, and scp://user@host:port/path
// while ignoring local paths including Windows drive letters like C:\foo).
func extractSCPTargetHost(args []string) string {
	const scpOptsWithArg = "cDFiJloPSX"

	var positionals []string
	afterDoubleDash := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if afterDoubleDash {
			positionals = append(positionals, a)
			continue
		}
		if a == "--" {
			afterDoubleDash = true
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags := a[1:]
			consumedNext := false
			for j := 0; j < len(flags); j++ {
				if strings.IndexByte(scpOptsWithArg, flags[j]) >= 0 {
					if j == len(flags)-1 {
						consumedNext = true
					}
					break
				}
			}
			if consumedNext {
				i++
			}
			continue
		}
		positionals = append(positionals, a)
	}

	for _, arg := range positionals {
		if h := parseRemoteSpecHost(arg, "scp://", false); h != "" {
			return h
		}
	}
	return ""
}

// extractSFTPTargetHost parses OpenSSH sftp(1) argv and returns the remote target
// host (supporting [user@]host[:path], [user@][ipv6][:path], and sftp://user@host:port/path).
func extractSFTPTargetHost(args []string) string {
	const sftpOptsWithArg = "BbcDFiJloPRSsX"

	var dest string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				dest = args[i+1]
			}
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags := a[1:]
			consumedNext := false
			for j := 0; j < len(flags); j++ {
				if strings.IndexByte(sftpOptsWithArg, flags[j]) >= 0 {
					if j == len(flags)-1 {
						consumedNext = true
					}
					break
				}
			}
			if consumedNext {
				i++
			}
			continue
		}
		dest = a
		break
	}
	if dest == "" {
		return ""
	}
	return parseRemoteSpecHost(dest, "sftp://", true)
}

func parseRemoteSpecHost(raw, uriScheme string, allowBareHost bool) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(s), uriScheme) {
		u, err := url.Parse(s)
		if err != nil {
			return ""
		}
		return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	}

	// Look for remote `host:path` syntax (or bare host when allowBareHost is true, e.g. sftp).
	colonIdx := findRemoteHostColon(s)
	if colonIdx < 0 {
		if !allowBareHost {
			return ""
		}
		return normalizeSSHDestinationHost(s)
	}

	hostPart := s[:colonIdx]
	// Reject Windows drive letters (C:\foo, D:/bar) and local paths containing slashes before ':'.
	if len(hostPart) == 1 && ((hostPart[0] >= 'a' && hostPart[0] <= 'z') || (hostPart[0] >= 'A' && hostPart[0] <= 'Z')) {
		return ""
	}
	if strings.ContainsAny(hostPart, `/\`) {
		return ""
	}
	return normalizeSSHDestinationHost(hostPart)
}

// findRemoteHostColon locates the ':' separating [user@]host (or [user@][ipv6]) from :path.
func findRemoteHostColon(s string) int {
	inBracket := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '[':
			inBracket = true
		case ']':
			inBracket = false
		case ':':
			if !inBracket {
				return i
			}
		}
	}
	return -1
}

func normalizeSSHDestinationHost(dest string) string {
	dest = strings.TrimSpace(dest)
	if dest == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(dest), "ssh://") {
		u, err := url.Parse(dest)
		if err != nil {
			return ""
		}
		return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	}
	// Strip user@ prefix (using LastIndex in case username contains '@').
	if idx := strings.LastIndex(dest, "@"); idx >= 0 {
		dest = dest[idx+1:]
	}
	if h, _, err := net.SplitHostPort(dest); err == nil {
		dest = h
	} else if strings.HasPrefix(dest, "[") && strings.HasSuffix(dest, "]") {
		dest = dest[1 : len(dest)-1]
	}
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(dest), "."))
}

type boundedBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
}

func newBoundedBuffer(limit int) *boundedBuffer {
	return &boundedBuffer{limit: limit}
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = b.buf.Write(p[:rem])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func defaultExecSubprocess(ctx context.Context, bin string, args []string, env []string, stdin io.Reader, stdout, stderr io.Writer) int {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	fmt.Fprintf(stderr, "agy-1pass: failed to execute %q: %v\n", bin, err)
	return 1
}

// buildSanitizedChildEnv strips sensitive 1Password broker credentials (such as
// OP_SERVICE_ACCOUNT_TOKEN) from inherited env and applies explicit overrides.
func buildSanitizedChildEnv(base []string, overrides map[string]string) []string {
	caseInsensitive := runtime.GOOS == "windows"
	normalize := func(k string) string {
		if caseInsensitive {
			return strings.ToUpper(k)
		}
		return k
	}

	result := make([]string, 0, len(base)+len(overrides))
	idxByKey := make(map[string]int, len(base)+len(overrides))

	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if !ok || k == "" {
			// Preserve special Windows drive-letter entries like "=C:=C:\..." verbatim.
			result = append(result, entry)
			continue
		}
		if isStrippedBrokerEnvKey(k) {
			continue
		}
		norm := normalize(k)
		if idx, exists := idxByKey[norm]; exists {
			result[idx] = entry
		} else {
			idxByKey[norm] = len(result)
			result = append(result, entry)
		}
	}

	if len(overrides) == 0 {
		return result
	}

	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		entry := k + "=" + overrides[k]
		norm := normalize(k)
		if idx, exists := idxByKey[norm]; exists {
			result[idx] = entry
		} else {
			idxByKey[norm] = len(result)
			result = append(result, entry)
		}
	}

	return result
}

func isStrippedBrokerEnvKey(k string) bool {
	upper := strings.ToUpper(strings.TrimSpace(k))
	switch upper {
	case "OP_SERVICE_ACCOUNT_TOKEN", "OP_CONNECT_TOKEN", "OP_CONNECT_HOST", "OP_RUN_NO_MASKING":
		return true
	}
	return strings.HasPrefix(upper, "OP_SESSION_")
}

func findOpenSSHBinary(name string) (string, error) {
	if runtime.GOOS == "windows" {
		sysRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
		if sysRoot == "" {
			sysRoot = `C:\Windows`
		}
		winBin := filepath.Join(sysRoot, "System32", "OpenSSH", name+".exe")
		if fileExists(winBin) {
			return winBin, nil
		}
	}
	p, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("OpenSSH `%s` executable not found on PATH", name)
	}
	return p, nil
}

func findSSHBinary() (string, error) {
	return findOpenSSHBinary("ssh")
}

func findSCPBinary() (string, error) {
	return findOpenSSHBinary("scp")
}

func findSFTPBinary() (string, error) {
	return findOpenSSHBinary("sftp")
}

func findSSHKeygenBinary() (string, error) {
	return findOpenSSHBinary("ssh-keygen")
}

func findOPSSHSignBinary() (string, error) {
	if envPath := strings.TrimSpace(os.Getenv("OP_SSH_SIGN_PATH")); envPath != "" {
		if fileExists(envPath) {
			return envPath, nil
		}
		return "", fmt.Errorf("OP_SSH_SIGN_PATH points to %q, which does not exist", envPath)
	}
	if p, err := exec.LookPath("op-ssh-sign"); err == nil {
		return p, nil
	}
	var candidates []string
	switch runtime.GOOS {
	case "windows":
		if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
			candidates = append(candidates, filepath.Join(localAppData, "1Password", "app", "8", "op-ssh-sign.exe"))
		}
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			candidates = append(candidates, filepath.Join(home, "AppData", "Local", "1Password", "app", "8", "op-ssh-sign.exe"))
		}
	case "darwin":
		candidates = append(candidates, "/Applications/1Password.app/Contents/MacOS/op-ssh-sign")
	default:
		candidates = append(candidates, "/opt/1Password/op-ssh-sign", "/usr/bin/op-ssh-sign")
	}
	for _, c := range candidates {
		if fileExists(c) {
			return c, nil
		}
	}
	return "", fmt.Errorf("1Password `op-ssh-sign` executable not found (checked OP_SSH_SIGN_PATH, PATH, and %s)", strings.Join(candidates, ", "))
}

func printSSHUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  agy-1pass ssh [--policy <path>] [--workspace <dir>] list
  agy-1pass ssh [--policy <path>] [--workspace <dir>] refresh
  agy-1pass ssh exec [--policy <path>] [--workspace <dir>] [--] <ssh-args...>
  agy-1pass ssh run [--policy <path>] [--workspace <dir>] [--host <host>] [--] <cmd> [args...]
  agy-1pass ssh agent-stdio [--policy <path>] [--workspace <dir>] [--host <host>]
  agy-1pass ssh sign [--policy <path>] [--workspace <dir>] [--] -Y <ssh-keygen-args...>
  agy-1pass -Y <ssh-keygen-args...>
  agy-1pass scp [--policy <path>] [--workspace <dir>] [--] <scp-args...>
  agy-1pass sftp [--policy <path>] [--workspace <dir>] [--] <sftp-args...>
`)
}
