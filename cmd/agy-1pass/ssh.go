package main

import (
	"bytes"
	"context"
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

	"agy-1pass/internal/opclient"
	"agy-1pass/internal/policy"
	"agy-1pass/internal/sshagent"
	"agy-1pass/internal/tokenstore"
)

const maxSSHRetryStderrCaptureBytes = 64 * 1024

// matchPassthroughSubcommand checks whether args invokes a passthrough Git/SSH subcommand
// (`-Y ...`, `git-ssh ...`, or `git-sign ...`), parsing ONLY leading `--policy` / `--workspace`
// flags before the passthrough arguments so `ssh` and `ssh-keygen` flags are NEVER swallowed.
func matchPassthroughSubcommand(args []string) (matched bool, explicitPolicy, workspaceDir, subcmd string, rest []string, err error) {
	if len(args) == 0 {
		return false, "", "", "", nil, nil
	}
	// Fast path: Git invokes `gpg.ssh.program` directly as `agy-1pass -Y sign ...`.
	if args[0] == "-Y" {
		return true, "", "", "-Y", args, nil
	}

	// Consume only leading --policy / --workspace flags before the subcommand token.
	idx := 0
	for idx < len(args) {
		p, w, consumed, ok, parseErr := consumeOneGlobalFlag(args[idx:])
		if parseErr != nil {
			return false, "", "", "", nil, nil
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
		return false, "", "", "", nil, nil
	}

	cmd := args[idx]
	switch cmd {
	case "-Y":
		return true, explicitPolicy, workspaceDir, "-Y", args[idx:], nil
	case "git-ssh", "git-sign":
		subArgs := args[idx+1:]
		// Allow optional leading --policy / --workspace flags immediately after git-ssh/git-sign,
		// stopping at `--` (consumed) or the first non-agy flag/argument.
		j := 0
		for j < len(subArgs) {
			if subArgs[j] == "--" {
				j++
				break
			}
			p, w, consumed, ok, parseErr := consumeOneGlobalFlag(subArgs[j:])
			if parseErr != nil {
				return true, "", "", cmd, nil, parseErr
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
			j += consumed
		}
		return true, explicitPolicy, workspaceDir, cmd, subArgs[j:], nil
	default:
		return false, "", "", "", nil, nil
	}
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
		return errors.New("missing ssh subcommand (expected list or refresh)")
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
			fmt.Fprintf(stdout, "SSH public-key cache: %d key(s), updated %s (stale — will auto-refresh on next git push/commit or run `agy-1pass ssh refresh`)\n", len(info.Entries), ageText)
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

func runGitSSH(sshArgs []string, explicitPolicy, workspaceDir string, stdin io.Reader, stdout, stderr io.Writer, deps cliDeps) int {
	policyPath, _ := policy.ResolvePolicyPath(explicitPolicy)
	pol, err := policy.LoadPolicy(policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "agy-1pass git-ssh error: failed to load policy %q (fail-closed): %v\n", policyPath, err)
		return 1
	}

	getenv := deps.getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	authStatus := opclient.InspectAuthStatus(pol, tokenstore.New(policyPath, deps.keyring).Exists(), getenv)

	findSSH := deps.findSSHBin
	if findSSH == nil {
		findSSH = findSSHBinary
	}
	sshBin, err := findSSH()
	if err != nil {
		fmt.Fprintf(stderr, "agy-1pass git-ssh error: %v\n", err)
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
		return execFn(ctx, sshBin, sshArgs, childEnv, stdin, stdout, stderr)

	case "service-account":
		effPol, _, err := effectivePolicyForDir(pol, workspaceDir)
		if err != nil {
			fmt.Fprintf(stderr, "agy-1pass git-ssh error: %v\n", err)
			return 1
		}
		if len(effPol.AllowedVaults) == 0 {
			fmt.Fprintf(stderr, "agy-1pass git-ssh error: %v: run `agy-1pass policy allow-vault \"<vault>\"` (or `--workspace <dir>`)\n", sshagent.ErrNoAllowedVaults)
			return 1
		}

		cachePath := sshagent.CachePath(policyPath)
		client := makeOpClient(policyPath, deps)

		targetHost := extractSSHTargetHost(sshArgs)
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
				fmt.Fprintf(stderr, "agy-1pass git-ssh error: refresh SSH public-key cache: %v\n", rErr)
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
				fmt.Fprintf(stderr, "agy-1pass git-ssh error: %v\n", err)
				return 1
			}
			srv, err := sshagent.StartServer(ag)
			if err != nil {
				fmt.Fprintf(stderr, "agy-1pass git-ssh error: start ephemeral SSH agent: %v\n", err)
				return 1
			}
			defer func() { _ = srv.Close() }()

			fullArgs := make([]string, 0, len(sshArgs)+2)
			fullArgs = append(fullArgs, "-o", "IdentityAgent="+srv.IdentityAgentArg)
			fullArgs = append(fullArgs, sshArgs...)

			childEnv := buildSanitizedChildEnv(environFn(), map[string]string{
				"SSH_AUTH_SOCK": srv.PipePath,
			})
			return execFn(ctx, sshBin, fullArgs, childEnv, stdin, stdout, errWriter)
		}

		stderrCapture := newBoundedBuffer(maxSSHRetryStderrCaptureBytes)
		teeStderr := io.MultiWriter(stderr, stderrCapture)
		exitCode := runOnce(refreshedThisRun, teeStderr)

		// Sad-path self-healing: if ssh failed auth (255 + publickey / too many auth failures)
		// using a warm cache that hasn't been refreshed yet this run, refresh ONCE and retry
		// ONLY if the offered key set actually changed!
		if exitCode == 255 && !refreshedThisRun && isSSHAuthKeyFailure(stderrCapture.String()) {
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
			"agy-1pass git-ssh error: 1Password authentication is %s (authMode=%q); run `agy-1pass auth set-service-account` or `agy-1pass policy set-account`\n",
			authStatus.EffectiveBackend, authStatus.AuthMode,
		)
		return 1
	}
}

func runGitSign(signArgs []string, explicitPolicy, workspaceDir string, stdin io.Reader, stdout, stderr io.Writer, deps cliDeps) int {
	policyPath, _ := policy.ResolvePolicyPath(explicitPolicy)
	pol, err := policy.LoadPolicy(policyPath)
	if err != nil {
		fmt.Fprintf(stderr, "agy-1pass git-sign error: failed to load policy %q (fail-closed): %v\n", policyPath, err)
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
			fmt.Fprintf(stderr, "agy-1pass git-sign error: %v\n", err)
			return 1
		}

		prep, err := prepareGitSignArgsForHost(ctx, signArgs, isSignOp, deps)
		if err != nil {
			fmt.Fprintf(stderr, "agy-1pass git-sign error: %v\n", err)
			return 1
		}
		defer prep.Cleanup()

		childEnv := buildSanitizedChildEnv(environFn(), nil)
		exitCode := execFn(ctx, signBin, prep.args, childEnv, stdin, stdout, stderr)
		if exitCode == 0 && isSignOp {
			if fErr := prep.FinalizeSignOutputs(); fErr != nil {
				fmt.Fprintf(stderr, "agy-1pass git-sign error: %v\n", fErr)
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
			fmt.Fprintf(stderr, "agy-1pass git-sign error: %v\n", err)
			return 1
		}

		prep, err := prepareGitSignArgsForHost(ctx, signArgs, isSignOp, deps)
		if err != nil {
			fmt.Fprintf(stderr, "agy-1pass git-sign error: %v\n", err)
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
			fmt.Fprintf(stderr, "agy-1pass git-sign error: %v\n", err)
			return 1
		}
		if len(effPol.AllowedVaults) == 0 {
			fmt.Fprintf(stderr, "agy-1pass git-sign error: %v: run `agy-1pass policy allow-vault \"<vault>\"` (or `--workspace <dir>`)\n", sshagent.ErrNoAllowedVaults)
			return 1
		}

		ag, err := sshagent.NewAgent(ctx, sshagent.AgentConfig{
			CachePath: sshagent.CachePath(policyPath),
			Client:    makeOpClient(policyPath, deps),
			Policy:    effPol,
		})
		if err != nil {
			fmt.Fprintf(stderr, "agy-1pass git-sign error: %v\n", err)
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
			fmt.Fprintf(stderr, "agy-1pass git-sign error: start ephemeral SSH agent: %v\n", err)
			return 1
		}
		defer func() { _ = srv.Close() }()

		childEnv := buildSanitizedChildEnv(environFn(), map[string]string{
			"SSH_AUTH_SOCK": srv.PipePath,
		})
		exitCode := execFn(ctx, keygenBin, prep.args, childEnv, stdin, stdout, stderr)
		if exitCode == 0 {
			if fErr := prep.FinalizeSignOutputs(); fErr != nil {
				fmt.Fprintf(stderr, "agy-1pass git-sign error: %v\n", fErr)
				return 1
			}
		}
		return exitCode

	default:
		fmt.Fprintf(stderr,
			"agy-1pass git-sign error: 1Password authentication is %s (authMode=%q); run `agy-1pass auth set-service-account` or `agy-1pass policy set-account`\n",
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

func findSSHBinary() (string, error) {
	if runtime.GOOS == "windows" {
		sysRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
		if sysRoot == "" {
			sysRoot = `C:\Windows`
		}
		winSSH := filepath.Join(sysRoot, "System32", "OpenSSH", "ssh.exe")
		if fileExists(winSSH) {
			return winSSH, nil
		}
	}
	p, err := exec.LookPath("ssh")
	if err != nil {
		return "", errors.New("OpenSSH `ssh` executable not found on PATH")
	}
	return p, nil
}

func findSSHKeygenBinary() (string, error) {
	if runtime.GOOS == "windows" {
		sysRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
		if sysRoot == "" {
			sysRoot = `C:\Windows`
		}
		winKeygen := filepath.Join(sysRoot, "System32", "OpenSSH", "ssh-keygen.exe")
		if fileExists(winKeygen) {
			return winKeygen, nil
		}
	}
	p, err := exec.LookPath("ssh-keygen")
	if err != nil {
		return "", errors.New("OpenSSH `ssh-keygen` executable not found on PATH")
	}
	return p, nil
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
  agy-1pass git-ssh [--policy <path>] [--workspace <dir>] [--] <ssh-args...>
  agy-1pass -Y <ssh-keygen-args...>
  agy-1pass git-sign [--policy <path>] [--workspace <dir>] [--] -Y <ssh-keygen-args...>
`)
}
