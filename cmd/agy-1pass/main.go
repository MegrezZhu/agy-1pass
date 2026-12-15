package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode"

	"golang.org/x/term"

	"agy-1pass/internal/hook"
	"agy-1pass/internal/mcpserver"
	"agy-1pass/internal/opclient"
	"agy-1pass/internal/policy"
	"agy-1pass/internal/tokenstore"
)

// version is the build version of agy-1pass (overridden at release time via -ldflags "-X main.version=...").
var version = "0.3.0"

const internalVerifySubcommand = "__verify-desktop-account"

// cliDeps groups external 1Password detection/validation/keyring/exec hooks for deterministic CLI tests.
type cliDeps struct {
	detectViaMCP      func(ctx context.Context) (*opclient.DetectedAccount, error)
	detectViaOPCLI    func(ctx context.Context) ([]opclient.DetectedAccount, error)
	validateAccount   opclient.ValidateFunc
	retryValidateAcct opclient.ValidateFunc
	validateSAToken   func(ctx context.Context, token string) error
	keyring           tokenstore.Keyring
	newOpClient       func(policyPath string, keyring tokenstore.Keyring) opclient.Client
	getenv            func(string) string
	environ           func() []string
	execSubprocess    func(ctx context.Context, bin string, args []string, env []string, stdin io.Reader, stdout, stderr io.Writer) int
	findSSHBin        func() (string, error)
	findSCPBin        func() (string, error)
	findSFTPBin       func() (string, error)
	findKeygenBin     func() (string, error)
	findOPSSHSign     func() (string, error)
	findOPSSHSignWSL  func() (string, error)
	dialDesktopAgent  func(ctx context.Context) (net.Conn, error)
	runWslPath        func(ctx context.Context, posixPath string) (string, error)
	readSecret        func(stdin io.Reader, stderr io.Writer, prompt string) ([]byte, error)
	lookPath          func(file string) (string, error)
	findDesktopIPC    func() (string, []string)
}

func defaultCLIDeps() cliDeps {
	return cliDeps{
		detectViaMCP:      opclient.DetectAccountViaMCP,
		detectViaOPCLI:    opclient.DetectAccountsViaOPCLI,
		validateAccount:   opclient.ValidateDesktopAccount,
		retryValidateAcct: validateDesktopAccountInSubprocess,
		validateSAToken:   opclient.ValidateServiceAccountToken,
		keyring:           nil, // defaults to tokenstore.OSKeyring
	}
}

func main() {
	// Ensure default stdlib logger never pollutes stdout (critical for stdio MCP and PreToolUse hook).
	log.SetOutput(os.Stderr)

	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runWithDeps(args, stdin, stdout, stderr, defaultCLIDeps())
}

func runWithDeps(args []string, stdin io.Reader, stdout, stderr io.Writer, deps cliDeps) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	// Fast path for Antigravity PreToolUse hook: zero flag parsing, zero SDK or policy reads.
	if args[0] == "hook" {
		if err := hook.Run(stdin, stdout); err != nil {
			fmt.Fprintf(stderr, "agy-1pass hook error: %v\n", err)
			return 1
		}
		return 0
	}

	// Hidden internal helper used by retry validation so each desktop account retry runs
	// in a fresh process (working around onepassword-sdk-go v0.5.0's singleton coreLib.accountName).
	if args[0] == internalVerifySubcommand {
		data, err := io.ReadAll(io.LimitReader(stdin, 4096))
		if err != nil {
			fmt.Fprintf(stderr, "read account candidate: %v\n", err)
			return 1
		}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if err := opclient.ValidateDesktopAccount(ctx, string(data)); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		return 0
	}

	// Passthrough SSH / SCP / SFTP / Commit Signing entrypoints BEFORE extractGlobalFlags so
	// native ssh, scp, sftp, ssh-keygen, and wrapped command flags are never swallowed.
	if pm := matchPassthroughSubcommand(args); pm.matched {
		if pm.err != nil {
			fmt.Fprintf(stderr, "agy-1pass %s error: %v\n", pm.subcmd, pm.err)
			return 2
		}
		switch pm.subcmd {
		case "ssh-exec":
			return runSSHExec(pm.rest, pm.explicitPolicy, pm.workspaceDir, stdin, stdout, stderr, deps)
		case "scp":
			return runSCP(pm.rest, pm.explicitPolicy, pm.workspaceDir, stdin, stdout, stderr, deps)
		case "sftp":
			return runSFTP(pm.rest, pm.explicitPolicy, pm.workspaceDir, stdin, stdout, stderr, deps)
		case "ssh-run":
			return runSSHRun(pm.rest, pm.explicitPolicy, pm.workspaceDir, pm.hostOverride, stdin, stdout, stderr, deps)
		case "ssh-agent-stdio":
			return runSSHAgentStdio(pm.explicitPolicy, pm.workspaceDir, pm.hostOverride, stdin, stdout, stderr, deps)
		case "ssh-sign", "-Y":
			return runSSHSign(pm.rest, pm.explicitPolicy, pm.workspaceDir, stdin, stdout, stderr, deps)
		}
	}

	// Extract optional global --policy <path> and --workspace <dir> flags from anywhere before dispatch.
	explicitPolicy, workspaceDir, rest, err := extractGlobalFlags(args)
	if err != nil {
		fmt.Fprintf(stderr, "agy-1pass error: %v\n", err)
		return 2
	}
	if len(rest) == 0 {
		printUsage(stderr)
		return 2
	}

	switch rest[0] {
	case "mcp":
		if workspaceDir != "" {
			fmt.Fprintln(stderr, "agy-1pass mcp error: --workspace is not supported on mcp (workspaces are matched dynamically per tool call from policy.json)")
			return 2
		}
		if err := runMCP(explicitPolicy, stderr); err != nil {
			fmt.Fprintf(stderr, "agy-1pass mcp error: %v\n", err)
			return 1
		}
		return 0

	case "init":
		if err := runInit(rest[1:], explicitPolicy, workspaceDir, stdin, stdout, stderr, deps); err != nil {
			fmt.Fprintf(stderr, "agy-1pass init error: %v\n", err)
			return 1
		}
		return 0

	case "policy":
		if err := runPolicy(rest[1:], explicitPolicy, workspaceDir, stdin, stdout, stderr, deps); err != nil {
			fmt.Fprintf(stderr, "agy-1pass policy error: %v\n", err)
			return 1
		}
		return 0

	case "auth":
		if workspaceDir != "" {
			fmt.Fprintln(stderr, "agy-1pass auth error: --workspace is not supported on auth (authentication settings are global across the policy file)")
			return 2
		}
		if err := runAuth(rest[1:], explicitPolicy, stdin, stdout, stderr, deps); err != nil {
			fmt.Fprintf(stderr, "agy-1pass auth error: %v\n", err)
			return 1
		}
		return 0

	case "ssh":
		if err := runSSH(rest[1:], explicitPolicy, workspaceDir, stdout, stderr, deps); err != nil {
			fmt.Fprintf(stderr, "agy-1pass ssh error: %v\n", err)
			return 1
		}
		return 0

	case "doctor":
		if len(rest) > 1 {
			fmt.Fprintf(stderr, "agy-1pass doctor error: unexpected argument %q\n", rest[1])
			return 2
		}
		if err := runDoctor(explicitPolicy, workspaceDir, stdout, deps); err != nil {
			fmt.Fprintf(stderr, "agy-1pass doctor error: %v\n", err)
			return 1
		}
		return 0

	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "agy-1pass %s\n", version)
		return 0

	case "help", "--help", "-h":
		printUsage(stdout)
		return 0

	default:
		fmt.Fprintf(stderr, "unknown subcommand: %q\n\n", rest[0])
		printUsage(stderr)
		return 2
	}
}

func extractGlobalFlags(args []string) (explicitPolicy string, workspaceDir string, remaining []string, err error) {
	remaining = make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			remaining = append(remaining, args[i:]...)
			break
		}
		if arg == "--policy" {
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" {
				return "", "", nil, errors.New("--policy requires a file path argument")
			}
			explicitPolicy = strings.TrimSpace(args[i+1])
			i++
			continue
		}
		if strings.HasPrefix(arg, "--policy=") {
			val := strings.TrimSpace(strings.TrimPrefix(arg, "--policy="))
			if val == "" {
				return "", "", nil, errors.New("--policy requires a non-empty file path")
			}
			explicitPolicy = val
			continue
		}
		if arg == "--workspace" {
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" {
				return "", "", nil, errors.New("--workspace requires a directory path argument")
			}
			workspaceDir = strings.TrimSpace(args[i+1])
			i++
			continue
		}
		if strings.HasPrefix(arg, "--workspace=") {
			val := strings.TrimSpace(strings.TrimPrefix(arg, "--workspace="))
			if val == "" {
				return "", "", nil, errors.New("--workspace requires a non-empty directory path")
			}
			workspaceDir = val
			continue
		}
		remaining = append(remaining, arg)
	}
	return explicitPolicy, workspaceDir, remaining, nil
}

func runMCP(explicitPolicy string, stderr io.Writer) error {
	log.SetOutput(stderr)

	policyPath, policySource := policy.ResolvePolicyPath(explicitPolicy)
	store := tokenstore.New(policyPath, nil)
	client := opclient.NewSDKClient(opclient.AuthConfig{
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

	broker, err := mcpserver.New(mcpserver.Config{
		PolicyPath:   policyPath,
		PolicySource: policySource,
		Version:      version,
		OpClient:     client,
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := broker.RunStdio(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

func runPolicy(args []string, explicitPolicy, workspaceDir string, stdin io.Reader, stdout, stderr io.Writer, deps cliDeps) error {
	if len(args) == 0 {
		printPolicyUsage(stderr)
		return errors.New("missing policy subcommand")
	}

	policyPath, policySource := policy.ResolvePolicyPath(explicitPolicy)

	switch args[0] {
	case "show":
		pol, err := policy.LoadPolicy(policyPath)
		if err != nil {
			return err
		}
		exists := fileExists(policyPath)
		status := "present"
		if !exists {
			status = "not initialized (default-deny)"
		}
		authStatus := opclient.InspectAuthStatus(pol, tokenstore.New(policyPath, deps.keyring).Exists(), os.Getenv)
		if workspaceDir != "" {
			normWS, err := policy.NormalizeWorkspacePath(workspaceDir)
			if err != nil {
				return err
			}
			eff, matched := pol.EffectivePolicy(normWS)
			data, err := json.MarshalIndent(eff, "", "  ")
			if err != nil {
				return err
			}
			matchLabel := matched
			if matchLabel == "" {
				matchLabel = "(none - global allowlists only)"
			}
			fmt.Fprintf(stdout, "Policy path: %s (%s; source: %s)\nAuth:        mode=%s, effective=%s, service-account=%s\nWorkspace:   %s (matched: %s)\nEffective policy:\n%s\n", policyPath, status, policySource, authStatus.AuthMode, authStatus.EffectiveBackend, formatSAStatus(authStatus), normWS, matchLabel, string(data))
			return nil
		}
		data, err := json.MarshalIndent(pol, "", "  ")
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Policy path: %s (%s; source: %s)\nAuth:        mode=%s, effective=%s, service-account=%s\n%s\n", policyPath, status, policySource, authStatus.AuthMode, authStatus.EffectiveBackend, formatSAStatus(authStatus), string(data))
		return nil

	case "init":
		if workspaceDir != "" {
			return errors.New("--workspace is not supported on init: policy.json is initialized once globally (add per-workspace allowlists with allow-vault, allow-env, or allow-host)")
		}
		if fileExists(policyPath) {
			if _, err := policy.LoadPolicy(policyPath); err != nil {
				return fmt.Errorf("policy file already exists at %q but is invalid: %w", policyPath, err)
			}
			fmt.Fprintf(stdout, "Policy already exists at %s (run `agy-1pass policy show` to inspect)\n", policyPath)
			return nil
		}
		pol := &policy.Policy{
			AllowedVaults:       []string{},
			AllowedEnvironments: []string{},
			AllowedHosts:        map[string][]string{},
		}
		if err := policy.SavePolicy(policyPath, pol); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Initialized default-deny policy at %s\n", policyPath)
		return nil

	case "set-account":
		if workspaceDir != "" {
			return errors.New("--workspace is not supported on set-account: defaultAccount is global across the policy file")
		}
		return runPolicySetAccount(args[1:], policyPath, stdin, stdout, stderr, deps)

	case "set-auth-mode":
		if workspaceDir != "" {
			return errors.New("--workspace is not supported on set-auth-mode: authMode is global across the policy file")
		}
		if len(args) != 2 || strings.TrimSpace(args[1]) == "" {
			return errors.New("usage: agy-1pass policy [--policy <path>] set-auth-mode <auto|service-account|desktop|desktop-first>")
		}
		normMode, err := policy.NormalizeAuthMode(args[1])
		if err != nil {
			return err
		}
		pol, err := policy.LoadPolicy(policyPath)
		if err != nil {
			return err
		}
		pol.AuthMode = normMode
		if err := policy.SavePolicy(policyPath, pol); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Set authMode=%q in %s\n", normMode, policyPath)
		return nil

	case "allow-vault":
		if len(args) != 2 || strings.TrimSpace(args[1]) == "" {
			return errors.New("usage: agy-1pass policy [--workspace <dir>] allow-vault <vault-id-or-name>")
		}
		vault := strings.TrimSpace(args[1])
		if vault == "*" {
			return errors.New("refusing wildcard \"*\" vault allowlist: specify an explicit vault ID or name")
		}
		pol, err := policy.LoadPolicy(policyPath)
		if err != nil {
			return err
		}
		if workspaceDir != "" {
			wsKey, err := pol.EnsureWorkspace(workspaceDir)
			if err != nil {
				return err
			}
			ws := pol.Workspaces[wsKey]
			ws.AllowedVaults = appendUnique(ws.AllowedVaults, vault)
			pol.Workspaces[wsKey] = ws
			if err := policy.SavePolicy(policyPath, pol); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Allowlisted vault %q for workspace %q in %s\n", vault, wsKey, policyPath)
			return nil
		}
		pol.AllowedVaults = appendUnique(pol.AllowedVaults, vault)
		if err := policy.SavePolicy(policyPath, pol); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Allowlisted vault %q in %s\n", vault, policyPath)
		return nil

	case "allow-env":
		if len(args) != 2 || strings.TrimSpace(args[1]) == "" {
			return errors.New("usage: agy-1pass policy [--workspace <dir>] allow-env <env-id-or-name>")
		}
		env := strings.TrimSpace(args[1])
		if env == "*" {
			return errors.New("refusing wildcard \"*\" Environment allowlist: specify an explicit Environment ID or name")
		}
		pol, err := policy.LoadPolicy(policyPath)
		if err != nil {
			return err
		}
		if workspaceDir != "" {
			wsKey, err := pol.EnsureWorkspace(workspaceDir)
			if err != nil {
				return err
			}
			ws := pol.Workspaces[wsKey]
			ws.AllowedEnvironments = appendUnique(ws.AllowedEnvironments, env)
			pol.Workspaces[wsKey] = ws
			if err := policy.SavePolicy(policyPath, pol); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Allowlisted Environment %q for workspace %q in %s\n", env, wsKey, policyPath)
			return nil
		}
		pol.AllowedEnvironments = appendUnique(pol.AllowedEnvironments, env)
		if err := policy.SavePolicy(policyPath, pol); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Allowlisted Environment %q in %s\n", env, policyPath)
		return nil

	case "allow-host":
		if len(args) != 3 || strings.TrimSpace(args[1]) == "" || strings.TrimSpace(args[2]) == "" {
			return errors.New("usage: agy-1pass policy [--workspace <dir>] allow-host <alias-or-ref> <hostname>")
		}
		key := strings.TrimSpace(args[1])
		if strings.HasPrefix(key, "op://") {
			if _, err := policy.ParseOpRef(key); err != nil {
				return fmt.Errorf("invalid op:// reference %q: %w", key, err)
			}
		}
		hostPat, err := validateHostPattern(args[2])
		if err != nil {
			return err
		}
		pol, err := policy.LoadPolicy(policyPath)
		if err != nil {
			return err
		}
		if workspaceDir != "" {
			wsKey, err := pol.EnsureWorkspace(workspaceDir)
			if err != nil {
				return err
			}
			ws := pol.Workspaces[wsKey]
			if ws.AllowedHosts == nil {
				ws.AllowedHosts = make(map[string][]string)
			}
			ws.AllowedHosts[key] = appendUniqueFold(ws.AllowedHosts[key], hostPat)
			pol.Workspaces[wsKey] = ws
			if err := policy.SavePolicy(policyPath, pol); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Allowlisted host %q for %q in workspace %q (%s)\n", hostPat, key, wsKey, policyPath)
			return nil
		}
		if pol.AllowedHosts == nil {
			pol.AllowedHosts = make(map[string][]string)
		}
		pol.AllowedHosts[key] = appendUniqueFold(pol.AllowedHosts[key], hostPat)
		if err := policy.SavePolicy(policyPath, pol); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Allowlisted host %q for %q in %s\n", hostPat, key, policyPath)
		return nil

	case "set-ssh-host":
		if len(args) != 3 || strings.TrimSpace(args[1]) == "" || strings.TrimSpace(args[2]) == "" {
			return errors.New("usage: agy-1pass policy [--workspace <dir>] set-ssh-host <host> <key-title-id-or-fingerprint>")
		}
		hostPat, err := policy.NormalizeSSHHostPattern(args[1])
		if err != nil {
			return err
		}
		selector := strings.TrimSpace(args[2])
		pol, err := policy.LoadPolicy(policyPath)
		if err != nil {
			return err
		}
		if workspaceDir != "" {
			wsKey, err := pol.EnsureWorkspace(workspaceDir)
			if err != nil {
				return err
			}
			ws := pol.Workspaces[wsKey]
			if ws.SSHHostKeys == nil {
				ws.SSHHostKeys = make(map[string]string)
			}
			ws.SSHHostKeys[hostPat] = selector
			pol.Workspaces[wsKey] = ws
			if err := policy.SavePolicy(policyPath, pol); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Mapped SSH host %q -> key %q for workspace %q in %s\n", hostPat, selector, wsKey, policyPath)
			return nil
		}
		if pol.SSHHostKeys == nil {
			pol.SSHHostKeys = make(map[string]string)
		}
		pol.SSHHostKeys[hostPat] = selector
		if err := policy.SavePolicy(policyPath, pol); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Mapped SSH host %q -> key %q in %s\n", hostPat, selector, policyPath)
		return nil

	case "unset-ssh-host":
		if len(args) != 2 || strings.TrimSpace(args[1]) == "" {
			return errors.New("usage: agy-1pass policy [--workspace <dir>] unset-ssh-host <host>")
		}
		hostPat, err := policy.NormalizeSSHHostPattern(args[1])
		if err != nil {
			return err
		}
		pol, err := policy.LoadPolicy(policyPath)
		if err != nil {
			return err
		}
		if workspaceDir != "" {
			wsKey, err := pol.EnsureWorkspace(workspaceDir)
			if err != nil {
				return err
			}
			ws := pol.Workspaces[wsKey]
			if _, ok := ws.SSHHostKeys[hostPat]; !ok {
				fmt.Fprintf(stdout, "No SSH host key mapping found for %q in workspace %q (%s)\n", hostPat, wsKey, policyPath)
				return nil
			}
			delete(ws.SSHHostKeys, hostPat)
			pol.Workspaces[wsKey] = ws
			if err := policy.SavePolicy(policyPath, pol); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "Removed SSH host key mapping for %q in workspace %q (%s)\n", hostPat, wsKey, policyPath)
			return nil
		}
		if _, ok := pol.SSHHostKeys[hostPat]; !ok {
			fmt.Fprintf(stdout, "No SSH host key mapping found for %q in %s\n", hostPat, policyPath)
			return nil
		}
		delete(pol.SSHHostKeys, hostPat)
		if err := policy.SavePolicy(policyPath, pol); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Removed SSH host key mapping for %q in %s\n", hostPat, policyPath)
		return nil

	case "help", "--help", "-h":
		printPolicyUsage(stdout)
		return nil

	default:
		printPolicyUsage(stderr)
		return fmt.Errorf("unknown policy subcommand: %q", args[0])
	}
}

func runPolicySetAccount(args []string, policyPath string, stdin io.Reader, stdout, stderr io.Writer, deps cliDeps) error {
	var detectFlag bool
	var noVerify bool
	var positional []string

	for _, a := range args {
		switch a {
		case "--detect":
			detectFlag = true
		case "--no-verify":
			noVerify = true
		default:
			if strings.HasPrefix(a, "-") {
				return fmt.Errorf("unknown flag for set-account: %q (supported: --detect, --no-verify, --policy <path>)", a)
			}
			positional = append(positional, a)
		}
	}

	if len(positional) > 1 {
		return errors.New("usage: agy-1pass policy set-account [--detect | --no-verify] [<account-name-or-id>]")
	}
	if detectFlag && len(positional) > 0 {
		return errors.New("cannot specify both --detect and an explicit account name")
	}
	if detectFlag && noVerify {
		return errors.New("--no-verify cannot be combined with --detect")
	}

	validateOpts := opclient.ValidateOptions{
		ValidateFunc:      deps.validateAccount,
		RetryValidateFunc: deps.retryValidateAcct,
	}

	// Auto-detect mode: no positional argument or --detect.
	if detectFlag || len(positional) == 0 {
		if noVerify {
			return errors.New("--no-verify requires an explicit <account-name-or-id>")
		}
		return runPolicySetAccountDetect(policyPath, stdin, stdout, stderr, deps, validateOpts)
	}

	account := strings.TrimSpace(positional[0])
	if account == "" {
		return errors.New("account name or ID must not be empty")
	}

	pol, err := policy.LoadPolicy(policyPath)
	if err != nil {
		return err
	}

	if noVerify {
		pol.DefaultAccount = account
		if err := policy.SavePolicy(policyPath, pol); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Set defaultAccount=%q in %s (verification skipped via --no-verify)\n", account, policyPath)
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	resolved, usedAlt, err := opclient.ValidateDesktopAccountWithRetry(ctx, account, validateOpts)
	if err != nil {
		return err
	}

	pol.DefaultAccount = resolved
	if err := policy.SavePolicy(policyPath, pol); err != nil {
		return err
	}

	if usedAlt {
		if strings.ContainsRune(resolved, '\u2019') {
			fmt.Fprintf(stdout, "Verified and saved defaultAccount=%q using curly apostrophe (\u2019) in %s\n", resolved, policyPath)
		} else {
			fmt.Fprintf(stdout, "Verified and saved defaultAccount=%q using ASCII apostrophe (') in %s\n", resolved, policyPath)
		}
		return nil
	}
	fmt.Fprintf(stdout, "Verified and saved defaultAccount=%q in %s\n", resolved, policyPath)
	return nil
}

func runPolicySetAccountDetect(
	policyPath string,
	stdin io.Reader,
	stdout, stderr io.Writer,
	deps cliDeps,
	validateOpts opclient.ValidateOptions,
) error {
	pol, err := policy.LoadPolicy(policyPath)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), opclient.DefaultMCPDetectTimeout)
	defer cancel()

	detectMCP := deps.detectViaMCP
	if detectMCP == nil {
		detectMCP = opclient.DetectAccountViaMCP
	}
	detectOP := deps.detectViaOPCLI
	if detectOP == nil {
		detectOP = opclient.DetectAccountsViaOPCLI
	}

	fmt.Fprintln(stderr, "Detecting 1Password Desktop account via 1password-mcp (approve in 1Password Desktop if prompted)...")
	detected, err := detectMCP(ctx)
	if err != nil {
		if !errors.Is(err, opclient.ErrMCPNotFound) {
			return fmt.Errorf("auto-detect via 1password-mcp failed: %w", err)
		}

		// Fallback to `op account list --format json` when 1password-mcp is not on PATH.
		accounts, opErr := detectOP(ctx)
		if opErr != nil {
			if errors.Is(opErr, opclient.ErrOPCLINotFound) {
				return errors.New(
					"cannot auto-detect 1Password account: neither `1password-mcp` nor `op` CLI was found on PATH.\n" +
						"Enable 1Password Desktop > Settings > Developer > Integrate with MCP clients (recommended), " +
						"or pass your account name/ID explicitly: `agy-1pass policy set-account \"<account-name-or-id>\"`",
				)
			}
			return fmt.Errorf("fallback auto-detect via `op account list` failed: %w", opErr)
		}
		if len(accounts) == 0 {
			return errors.New("`op account list` returned no signed-in 1Password accounts; sign into 1Password or pass `<account-name-or-id>` explicitly")
		}

		chosen, pickErr := pickDetectedAccount(accounts, stdin, stderr)
		if pickErr != nil {
			return pickErr
		}
		detected = &chosen
	}

	verified, err := opclient.SelectAndValidateDetectedAccount(ctx, detected, validateOpts)
	if err != nil {
		return fmt.Errorf("detected account (%s) failed 1Password Desktop SDK validation: %w", formatDetectedLabel(*detected), err)
	}

	pol.DefaultAccount = verified
	if err := policy.SavePolicy(policyPath, pol); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Verified and saved defaultAccount=%q (detected via %s) in %s\n", verified, detected.Source, policyPath)
	return nil
}

func pickDetectedAccount(accounts []opclient.DetectedAccount, stdin io.Reader, stderr io.Writer) (opclient.DetectedAccount, error) {
	if len(accounts) == 1 {
		fmt.Fprintf(stderr, "Found 1Password account via op CLI: %s\n", formatDetectedLabel(accounts[0]))
		return accounts[0], nil
	}

	fmt.Fprintln(stderr, "Multiple 1Password accounts found via op CLI:")
	for i, acct := range accounts {
		fmt.Fprintf(stderr, "  %d) %s\n", i+1, formatDetectedLabel(acct))
	}
	fmt.Fprintf(stderr, "Select account [1-%d]: ", len(accounts))

	reader := bufio.NewReader(stdin)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return opclient.DetectedAccount{}, fmt.Errorf("read account selection: %w", err)
	}
	choiceStr := strings.TrimSpace(line)
	idx, convErr := strconv.Atoi(choiceStr)
	if convErr != nil || idx < 1 || idx > len(accounts) {
		return opclient.DetectedAccount{}, fmt.Errorf("invalid selection %q: enter a number between 1 and %d", choiceStr, len(accounts))
	}
	return accounts[idx-1], nil
}

func formatDetectedLabel(a opclient.DetectedAccount) string {
	var parts []string
	if a.AccountName != "" {
		parts = append(parts, a.AccountName)
	}
	if a.URL != "" {
		parts = append(parts, a.URL)
	}
	if a.Email != "" {
		parts = append(parts, a.Email)
	}
	if a.AccountID != "" {
		parts = append(parts, "id="+a.AccountID)
	}
	if len(parts) == 0 {
		return "(unknown)"
	}
	return strings.Join(parts, ", ")
}

func validateDesktopAccountInSubprocess(ctx context.Context, account string) error {
	exe, err := os.Executable()
	if err != nil {
		return opclient.ValidateDesktopAccount(ctx, account)
	}
	cmd := exec.CommandContext(ctx, exe, internalVerifySubcommand)
	cmd.Stdin = strings.NewReader(account)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return errors.New(msg)
		}
		return err
	}
	return nil
}

func runAuth(args []string, explicitPolicy string, stdin io.Reader, stdout, stderr io.Writer, deps cliDeps) error {
	if len(args) == 0 {
		printAuthUsage(stderr)
		return errors.New("missing auth subcommand")
	}
	policyPath, policySource := policy.ResolvePolicyPath(explicitPolicy)
	store := tokenstore.New(policyPath, deps.keyring)

	switch args[0] {
	case "set-service-account":
		var useStdin bool
		var noVerify bool
		for _, a := range args[1:] {
			switch a {
			case "--stdin":
				useStdin = true
			case "--no-verify":
				noVerify = true
			default:
				if strings.HasPrefix(a, "-") {
					return fmt.Errorf("unknown flag for set-service-account: %q (supported: --stdin, --no-verify, --policy <path>)", a)
				}
				return errors.New(
					"refusing Service Account token as a CLI argument (CLI arguments are visible in OS process lists and shell history). " +
						"Run `agy-1pass auth set-service-account` for a hidden prompt or pipe the token via `--stdin`",
				)
			}
		}

		rawBytes, err := readHiddenOrStdinSecret(stdin, stderr, useStdin, "Enter 1Password Service Account token (input hidden): ")
		if err != nil {
			return err
		}
		defer tokenstore.WipeBytes(rawBytes)

		token, err := opclient.ValidateServiceAccountTokenFormat(string(rawBytes))
		if err != nil {
			return err
		}

		if !noVerify {
			validateSA := deps.validateSAToken
			if validateSA == nil {
				validateSA = opclient.ValidateServiceAccountToken
			}
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			if err := validateSA(ctx, token); err != nil {
				return err
			}
		}

		if err := store.Set(token); err != nil {
			return err
		}
		if noVerify {
			fmt.Fprintf(stdout, "Stored encrypted Service Account token envelope at %s (decryption key stored in OS keyring; verification skipped via --no-verify)\n", store.EnvelopePath())
		} else {
			fmt.Fprintf(stdout, "Verified and stored encrypted Service Account token envelope at %s (decryption key stored in OS keyring)\n", store.EnvelopePath())
		}
		return nil

	case "clear-service-account":
		if len(args) > 1 {
			return fmt.Errorf("unexpected argument %q for clear-service-account", args[1])
		}
		if err := store.Clear(); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Cleared stored Service Account token envelope (%s) and OS keyring decryption key\n", store.EnvelopePath())
		return nil

	case "status":
		if len(args) > 1 {
			return fmt.Errorf("unexpected argument %q for auth status", args[1])
		}
		pol, err := policy.LoadPolicy(policyPath)
		if err != nil {
			return fmt.Errorf("failed to load policy %q (fail-closed): %w", policyPath, err)
		}
		st := opclient.InspectAuthStatus(pol, store.Exists(), os.Getenv)
		fmt.Fprintf(stdout, "Policy path:       %s (%s)\n", policyPath, policySource)
		fmt.Fprintf(stdout, "Auth mode:         %s\n", st.AuthMode)
		fmt.Fprintf(stdout, "Effective backend: %s\n", st.EffectiveBackend)
		fmt.Fprintf(stdout, "Service account:   %s\n", formatSAStatus(st))
		if pol.DefaultAccount != "" {
			fmt.Fprintf(stdout, "Desktop account:   configured (%s)\n", pol.DefaultAccount)
		} else if envAcct := strings.TrimSpace(os.Getenv(opclient.EnvAccountName)); envAcct != "" {
			fmt.Fprintf(stdout, "Desktop account:   configured (%s via %s)\n", envAcct, opclient.EnvAccountName)
		} else {
			fmt.Fprintf(stdout, "Desktop account:   not configured\n")
		}
		return nil

	case "help", "--help", "-h":
		printAuthUsage(stdout)
		return nil

	default:
		printAuthUsage(stderr)
		return fmt.Errorf("unknown auth subcommand: %q", args[0])
	}
}

func readHiddenOrStdinSecret(stdin io.Reader, stderr io.Writer, forceStdin bool, prompt string) ([]byte, error) {
	if !forceStdin {
		if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
			fmt.Fprint(stderr, prompt)
			b, err := term.ReadPassword(int(f.Fd()))
			fmt.Fprintln(stderr)
			if err != nil {
				return nil, fmt.Errorf("read hidden token: %w", err)
			}
			return b, nil
		}
	}
	if stdin == nil {
		return nil, errors.New("stdin is nil")
	}
	b, err := io.ReadAll(io.LimitReader(stdin, 64*1024))
	if err != nil {
		return nil, fmt.Errorf("read token from stdin: %w", err)
	}
	return b, nil
}

func formatSAStatus(st opclient.AuthStatus) string {
	if st.ServiceAccountConfigured {
		return fmt.Sprintf("configured (%s)", st.ServiceAccountSource)
	}
	return "not configured"
}

func runDoctor(explicitPolicy, workspaceDir string, stdout io.Writer, deps cliDeps) error {
	fmt.Fprintf(stdout, "agy-1pass doctor (read-only)\n")
	fmt.Fprintf(stdout, "----------------------------\n")
	fmt.Fprintf(stdout, "Version:      %s\n", version)
	fmt.Fprintf(stdout, "OS/Arch:      %s/%s\n", runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(stdout, "Go runtime:   %s\n", runtime.Version())
	if exe, err := os.Executable(); err == nil {
		fmt.Fprintf(stdout, "Executable:   %s\n", exe)
	}

	if mcpPath, err := exec.LookPath("1password-mcp"); err == nil {
		fmt.Fprintf(stdout, "1password-mcp: found (%s)\n", mcpPath)
	} else {
		fmt.Fprintf(stdout, "1password-mcp: NOT found on PATH (optional for Environments MCP & account auto-detect; enable in 1Password Desktop > Settings > Developer > Integrate with MCP clients)\n")
	}

	ipcPath, searched := opclient.FindDesktopIPCLibrary()
	if ipcPath != "" {
		fmt.Fprintf(stdout, "SDK IPC lib:  found (%s)\n", ipcPath)
	} else {
		fmt.Fprintf(stdout, "SDK IPC lib:  NOT found (checked: %s)\n", strings.Join(searched, ", "))
	}

	pluginData := strings.TrimSpace(os.Getenv(policy.EnvPluginData))
	if pluginData != "" {
		fmt.Fprintf(stdout, "PLUGIN_DATA:  %s\n", pluginData)
	} else {
		fmt.Fprintf(stdout, "PLUGIN_DATA:  not set\n")
	}

	policyPath, policySource := policy.ResolvePolicyPath(explicitPolicy)
	fmt.Fprintf(stdout, "Policy path:  %s (%s)\n", policyPath, policySource)

	exists := fileExists(policyPath)
	pol, err := policy.LoadPolicy(policyPath)
	if err != nil {
		fmt.Fprintf(stdout, "Policy state: ERROR (fail-closed): %v\n", err)
	} else if !exists {
		fmt.Fprintf(stdout, "Policy state: not created yet (default-deny; run `agy-1pass policy init`)\n")
	} else {
		fmt.Fprintf(stdout, "Policy state: loaded (valid JSON)\n")
	}

	if pol != nil {
		authStatus := opclient.InspectAuthStatus(pol, tokenstore.New(policyPath, deps.keyring).Exists(), os.Getenv)
		fmt.Fprintf(stdout, "Auth mode:    %s\n", authStatus.AuthMode)
		fmt.Fprintf(stdout, "Eff backend:  %s\n", authStatus.EffectiveBackend)
		fmt.Fprintf(stdout, "Service acct: %s\n", formatSAStatus(authStatus))
		if pol.DefaultAccount != "" {
			fmt.Fprintf(stdout, "Default acct: %s\n", pol.DefaultAccount)
		} else {
			fmt.Fprintf(stdout, "Default acct: not set (run `agy-1pass policy set-account` to auto-detect)\n")
		}
		fmt.Fprintf(stdout, "Vaults (%d):   %s\n", len(pol.AllowedVaults), formatList(pol.AllowedVaults))
		fmt.Fprintf(stdout, "Envs (%d):     %s\n", len(pol.AllowedEnvironments), formatList(pol.AllowedEnvironments))
		fmt.Fprintf(stdout, "Host rules:   %d binding(s)\n", len(pol.AllowedHosts))
		if len(pol.AllowedHosts) > 0 {
			keys := make([]string, 0, len(pol.AllowedHosts))
			for k := range pol.AllowedHosts {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				fmt.Fprintf(stdout, "  - %s -> %s\n", k, strings.Join(pol.AllowedHosts[k], ", "))
			}
		}
		fmt.Fprintf(stdout, "SSH host keys: %d rule(s)\n", len(pol.SSHHostKeys))
		if len(pol.SSHHostKeys) > 0 {
			sshHosts := make([]string, 0, len(pol.SSHHostKeys))
			for h := range pol.SSHHostKeys {
				sshHosts = append(sshHosts, h)
			}
			sort.Strings(sshHosts)
			for _, h := range sshHosts {
				fmt.Fprintf(stdout, "  - %s -> %s\n", h, pol.SSHHostKeys[h])
			}
		}
		fmt.Fprintf(stdout, "Workspaces:   %d configured\n", len(pol.Workspaces))
		if len(pol.Workspaces) > 0 {
			wsKeys := make([]string, 0, len(pol.Workspaces))
			for k := range pol.Workspaces {
				wsKeys = append(wsKeys, k)
			}
			sort.Strings(wsKeys)
			for _, k := range wsKeys {
				ws := pol.Workspaces[k]
				fmt.Fprintf(stdout, "  - %s (vaults=%d, envs=%d, hosts=%d, sshHostKeys=%d)\n", k, len(ws.AllowedVaults), len(ws.AllowedEnvironments), len(ws.AllowedHosts), len(ws.SSHHostKeys))
			}
		}

		if workspaceDir != "" {
			normWS, normErr := policy.NormalizeWorkspacePath(workspaceDir)
			if normErr != nil {
				return normErr
			}
			eff, matched := pol.EffectivePolicy(normWS)
			matchLabel := matched
			if matchLabel == "" {
				matchLabel = "(none - global allowlists only)"
			}
			fmt.Fprintf(stdout, "Target WS:    %s (matched: %s)\n", normWS, matchLabel)
			fmt.Fprintf(stdout, "Eff vaults (%d): %s\n", len(eff.AllowedVaults), formatList(eff.AllowedVaults))
			fmt.Fprintf(stdout, "Eff envs (%d):   %s\n", len(eff.AllowedEnvironments), formatList(eff.AllowedEnvironments))
			fmt.Fprintf(stdout, "Eff hosts:    %d binding(s)\n", len(eff.AllowedHosts))
			fmt.Fprintf(stdout, "Eff SSH keys: %d rule(s)\n", len(eff.SSHHostKeys))
		}
	}

	// SECURITY: Never print secret token values — report set/unset status only.
	if acctEnv := strings.TrimSpace(os.Getenv(opclient.EnvAccountName)); acctEnv != "" {
		fmt.Fprintf(stdout, "%s: set (%s)\n", opclient.EnvAccountName, acctEnv)
	} else {
		fmt.Fprintf(stdout, "%s: not set\n", opclient.EnvAccountName)
	}
	if strings.TrimSpace(os.Getenv(opclient.EnvServiceAccountToken)) != "" {
		fmt.Fprintf(stdout, "%s: set (value redacted)\n", opclient.EnvServiceAccountToken)
	} else {
		fmt.Fprintf(stdout, "%s: not set\n", opclient.EnvServiceAccountToken)
	}

	return nil
}

func validateHostPattern(raw string) (string, error) {
	pat := strings.TrimSpace(strings.ToLower(raw))
	if pat == "" {
		return "", errors.New("hostname must not be empty")
	}
	for _, r := range pat {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", fmt.Errorf("hostname %q contains whitespace or control characters", raw)
		}
	}
	if strings.Contains(pat, "://") || strings.ContainsAny(pat, "/\\@?") {
		return "", fmt.Errorf("hostname %q must be a bare host or single-level wildcard (e.g. api.openai.com or *.example.com), not a URL", raw)
	}
	if pat == "*" {
		return "", errors.New("blanket wildcard \"*\" hostnames are forbidden; specify an exact host (e.g. api.openai.com) or strict single-level subdomain (*.example.com)")
	}

	if !strings.ContainsRune(pat, '*') {
		if h, _, err := net.SplitHostPort(pat); err == nil {
			pat = h
		} else if strings.HasPrefix(pat, "[") && strings.HasSuffix(pat, "]") {
			pat = pat[1 : len(pat)-1]
		}
		pat = strings.TrimSuffix(pat, ".")
		if pat == "" {
			return "", fmt.Errorf("invalid hostname %q", raw)
		}
		if _, err := netip.ParseAddr(pat); err != nil {
			if strings.ContainsRune(pat, ':') || strings.HasPrefix(pat, ".") || strings.HasSuffix(pat, ".") || strings.Contains(pat, "..") {
				return "", fmt.Errorf("invalid hostname %q", raw)
			}
		}
		return pat, nil
	}

	pat = strings.TrimSuffix(pat, ".")
	if strings.ContainsRune(pat, ':') || !strings.HasPrefix(pat, "*.") {
		return "", fmt.Errorf("invalid wildcard host pattern %q: only strict single-level subdomain patterns like *.example.com are allowed", raw)
	}
	base := pat[2:]
	if base == "" || strings.ContainsRune(base, '*') || strings.HasPrefix(base, ".") || strings.HasSuffix(base, ".") || strings.Contains(base, "..") || !strings.ContainsRune(base, '.') {
		return "", fmt.Errorf("invalid wildcard host pattern %q: base domain must have at least two DNS labels (e.g. *.example.com)", raw)
	}
	return pat, nil
}

func appendUnique(slice []string, item string) []string {
	for _, existing := range slice {
		if existing == item {
			return slice
		}
	}
	return append(slice, item)
}

func appendUniqueFold(slice []string, item string) []string {
	for _, existing := range slice {
		if strings.EqualFold(existing, item) {
			return slice
		}
	}
	return append(slice, item)
}

func formatList(items []string) string {
	if len(items) == 0 {
		return "(none - default-deny)"
	}
	return strings.Join(items, ", ")
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `agy-1pass %s - Secretless 1Password broker & PreToolUse guardrail for Antigravity

Usage:
  agy-1pass [--policy <path>] [--workspace <dir>] <command> [args]

Commands:
  init                        Interactive setup wizard (auth, vault/env picker, host rules, SSH cache)
  mcp                         Start the stdio MCP secretless broker server (logs to stderr)
  hook                        Run Antigravity PreToolUse guardrail (reads stdin JSON, writes stdout JSON)
  auth <subcommand> [args]    Manage OS-keyring-encrypted 1Password Service Account token & auth status
  policy <subcommand> [args]  Inspect or update local default-deny policy.json
  ssh <subcommand> [args]     SSH commands: exec, run, agent-stdio, sign, list, refresh (also agy-1pass -Y ...)
  scp <scp-args...>           Run OpenSSH scp using agy-1pass ephemeral SSH agent or Desktop auth
  sftp <sftp-args...>         Run OpenSSH sftp using agy-1pass ephemeral SSH agent or Desktop auth
  doctor                      Read-only environment, IPC library, and policy health check
  version                     Print version string

Global Flags:
  --policy <path>             Override policy.json path (highest precedence over PLUGIN_DATA and auto-detect)
  --workspace <dir>           Scope policy allow/show or doctor effective view to a workspace directory
`, version)
}

func printAuthUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  agy-1pass auth [--policy <path>] set-service-account [--stdin] [--no-verify]
  agy-1pass auth [--policy <path>] clear-service-account
  agy-1pass auth [--policy <path>] status
`)
}

func printPolicyUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  agy-1pass policy [--policy <path>] [--workspace <dir>] show
  agy-1pass policy [--policy <path>] init
  agy-1pass policy [--policy <path>] set-auth-mode <auto|service-account|desktop|desktop-first>
  agy-1pass policy [--policy <path>] set-account [--detect]
  agy-1pass policy [--policy <path>] set-account [--no-verify] <account-name-or-id>
  agy-1pass policy [--policy <path>] [--workspace <dir>] allow-vault <vault-id-or-name>
  agy-1pass policy [--policy <path>] [--workspace <dir>] allow-env <env-id-or-name>
  agy-1pass policy [--policy <path>] [--workspace <dir>] allow-host <alias-or-ref> <hostname>
  agy-1pass policy [--policy <path>] [--workspace <dir>] set-ssh-host <host> <key-title-id-or-fingerprint>
  agy-1pass policy [--policy <path>] [--workspace <dir>] unset-ssh-host <host>
`)
}
