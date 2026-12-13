package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"agy-1pass/internal/opclient"
	"agy-1pass/internal/policy"
	"agy-1pass/internal/sshagent"
	"agy-1pass/internal/tokenstore"
)

func runInit(args []string, explicitPolicy, workspaceDir string, stdin io.Reader, stdout, stderr io.Writer, deps cliDeps) error {
	for _, a := range args {
		if a == "-h" || a == "--help" || a == "help" {
			printInitUsage(stdout)
			return nil
		}
		return fmt.Errorf("unexpected argument %q for init (usage: agy-1pass init [--policy <path>] [--workspace <dir>])", a)
	}

	if stdin == nil {
		return errors.New("stdin is nil")
	}
	reader := bufio.NewReader(stdin)

	policyPath, policySource := policy.ResolvePolicyPath(explicitPolicy)
	var normWS string
	if strings.TrimSpace(workspaceDir) != "" {
		var err error
		normWS, err = policy.NormalizeWorkspacePath(workspaceDir)
		if err != nil {
			return fmt.Errorf("invalid --workspace path %q: %w", workspaceDir, err)
		}
	}

	polExists := fileExists(policyPath)
	pol, err := policy.LoadPolicy(policyPath)
	if err != nil {
		return fmt.Errorf("failed to load existing policy %q (fail-closed): %w", policyPath, err)
	}

	getenv := deps.getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	lookPath := deps.lookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	findIPC := deps.findDesktopIPC
	if findIPC == nil {
		findIPC = opclient.FindDesktopIPCLibrary
	}

	store := tokenstore.New(policyPath, deps.keyring)
	initialStatus := opclient.InspectAuthStatus(pol, store.Exists(), getenv)

	// --- Step 1: Preflight ---
	fmt.Fprintf(stdout, "agy-1pass interactive setup wizard\n")
	fmt.Fprintf(stdout, "==================================\n")
	fmt.Fprintf(stdout, "Policy path:   %s (%s)\n", policyPath, policySource)
	if polExists {
		fmt.Fprintf(stdout, "Policy state:  loaded existing policy.json (non-destructive update)\n")
	} else {
		fmt.Fprintf(stdout, "Policy state:  new default-deny policy will be created\n")
	}
	if normWS != "" {
		fmt.Fprintf(stdout, "Policy scope:  workspace %s\n", normWS)
	} else {
		fmt.Fprintf(stdout, "Policy scope:  global allowlists\n")
	}

	if mcpPath, err := lookPath("1password-mcp"); err == nil {
		fmt.Fprintf(stdout, "1password-mcp: found (%s)\n", mcpPath)
	} else {
		fmt.Fprintf(stdout, "1password-mcp: not found on PATH (optional — enable in 1Password Desktop > Settings > Developer > Integrate with MCP clients)\n")
	}
	if ipcPath, _ := findIPC(); ipcPath != "" {
		fmt.Fprintf(stdout, "SDK IPC lib:   found (%s)\n", ipcPath)
	} else {
		fmt.Fprintf(stdout, "SDK IPC lib:   not found (needed for Desktop App auth; enable 1Password Desktop > Settings > Developer > Integrate with other apps)\n")
	}
	fmt.Fprintf(stdout, "Current auth:  mode=%s, effective=%s, service-account=%s\n\n", initialStatus.AuthMode, initialStatus.EffectiveBackend, formatSAStatus(initialStatus))

	// --- Step 2: Authentication Setup ---
	fmt.Fprintf(stdout, "Step 1/5 — Authentication Mode\n")
	fmt.Fprintf(stdout, "  [1] 1Password Desktop App (Windows Hello / Touch ID)\n")
	fmt.Fprintf(stdout, "  [2] Service Account (headless / remote, OS keyring)\n")
	fmt.Fprintf(stdout, "  [3] Both (recommended: auto = Service Account > Desktop)\n")
	fmt.Fprintf(stdout, "  [4] Keep current / Skip\n")

	defaultChoice := "3"
	if initialStatus.EffectiveBackend != "not configured" && initialStatus.EffectiveBackend != "invalid authMode" {
		defaultChoice = "4"
	}
	authChoice, err := promptLine(reader, stdout, fmt.Sprintf("Select authentication mode [1-4] (default %s): ", defaultChoice))
	if err != nil {
		return err
	}
	if authChoice == "" {
		authChoice = defaultChoice
	}

	switch authChoice {
	case "1":
		if err := wizardSetupDesktop(reader, stdout, stderr, pol, deps); err != nil {
			return err
		}
		pol.AuthMode = policy.AuthModeDesktop
	case "2":
		if err := wizardSetupServiceAccount(reader, stdin, stdout, stderr, store, deps); err != nil {
			return err
		}
		pol.AuthMode = policy.AuthModeServiceAccount
	case "3":
		if err := wizardSetupServiceAccount(reader, stdin, stdout, stderr, store, deps); err != nil {
			return err
		}
		if err := wizardSetupDesktop(reader, stdout, stderr, pol, deps); err != nil {
			return err
		}
		pol.AuthMode = policy.AuthModeAuto
	case "4":
		fmt.Fprintln(stdout, "Keeping current authentication configuration.")
	default:
		return fmt.Errorf("invalid authentication mode selection %q (expected 1, 2, 3, or 4)", authChoice)
	}

	// Save policy now so newly chosen authMode / defaultAccount is active for Steps 3-6.
	if err := policy.SavePolicy(policyPath, pol); err != nil {
		return fmt.Errorf("save policy after auth setup: %w", err)
	}

	client := makeOpClient(policyPath, deps)
	currentAuthStatus := opclient.InspectAuthStatus(pol, store.Exists(), getenv)
	canQueryOP := currentAuthStatus.EffectiveBackend == "service-account" || currentAuthStatus.EffectiveBackend == "desktop"

	// Helper to mutate target allowlists (workspace-scoped or global).
	addVault := func(v string) error {
		v = strings.TrimSpace(v)
		if v == "" {
			return nil
		}
		if v == "*" {
			return errors.New("refusing wildcard \"*\" vault allowlist")
		}
		if normWS != "" {
			wsKey, err := pol.EnsureWorkspace(normWS)
			if err != nil {
				return err
			}
			ws := pol.Workspaces[wsKey]
			ws.AllowedVaults = appendUnique(ws.AllowedVaults, v)
			pol.Workspaces[wsKey] = ws
			return nil
		}
		pol.AllowedVaults = appendUnique(pol.AllowedVaults, v)
		return nil
	}

	addEnv := func(e string) error {
		e = strings.TrimSpace(e)
		if e == "" {
			return nil
		}
		if e == "*" {
			return errors.New("refusing wildcard \"*\" Environment allowlist")
		}
		if normWS != "" {
			wsKey, err := pol.EnsureWorkspace(normWS)
			if err != nil {
				return err
			}
			ws := pol.Workspaces[wsKey]
			ws.AllowedEnvironments = appendUnique(ws.AllowedEnvironments, e)
			pol.Workspaces[wsKey] = ws
			return nil
		}
		pol.AllowedEnvironments = appendUnique(pol.AllowedEnvironments, e)
		return nil
	}

	addHost := func(key, hostPat string) error {
		if normWS != "" {
			wsKey, err := pol.EnsureWorkspace(normWS)
			if err != nil {
				return err
			}
			ws := pol.Workspaces[wsKey]
			if ws.AllowedHosts == nil {
				ws.AllowedHosts = make(map[string][]string)
			}
			ws.AllowedHosts[key] = appendUniqueFold(ws.AllowedHosts[key], hostPat)
			pol.Workspaces[wsKey] = ws
			return nil
		}
		if pol.AllowedHosts == nil {
			pol.AllowedHosts = make(map[string][]string)
		}
		pol.AllowedHosts[key] = appendUniqueFold(pol.AllowedHosts[key], hostPat)
		return nil
	}

	// --- Step 3: Interactive Vault Picker ---
	fmt.Fprintf(stdout, "\nStep 2/5 — Allowlisted Vaults\n")
	effBeforeVaults := effectivePolicySnapshot(pol, normWS)
	vaultsListed := false
	if canQueryOP {
		vCtx, vCancel := context.WithTimeout(context.Background(), 30*time.Second)
		vaults, vErr := client.ListVaults(vCtx)
		vCancel()
		if vErr == nil && len(vaults) > 0 {
			vaultsListed = true
			for i, v := range vaults {
				tag := ""
				if effBeforeVaults.IsVaultAllowed(v.ID, v.Title) {
					tag = " [already allowed]"
				}
				fmt.Fprintf(stdout, "  [%d] %s (%s)%s\n", i+1, v.Title, v.ID, tag)
			}
			sel, err := promptLine(reader, stdout, "Select vaults to allow (comma-separated numbers, e.g. 1,2, or Enter to skip): ")
			if err != nil {
				return err
			}
			if sel != "" {
				idxs, err := parseCommaIndices(sel, len(vaults))
				if err != nil {
					return fmt.Errorf("vault selection: %w", err)
				}
				for _, idx := range idxs {
					v := vaults[idx]
					choice := strings.TrimSpace(v.Title)
					if choice == "" {
						choice = v.ID
					}
					if err := addVault(choice); err != nil {
						return err
					}
					fmt.Fprintf(stdout, "  Allowlisted vault: %s\n", choice)
				}
			}
		} else if vErr != nil {
			fmt.Fprintf(stderr, "Note: could not list vaults automatically (%v); falling back to manual entry.\n", vErr)
		}
	}
	if !vaultsListed {
		manual, err := promptLine(reader, stdout, "Enter vault name(s) or ID(s) to allow (comma-separated, or Enter to skip): ")
		if err != nil {
			return err
		}
		if manual != "" {
			for _, part := range strings.Split(manual, ",") {
				v := strings.TrimSpace(part)
				if v == "" {
					continue
				}
				if err := addVault(v); err != nil {
					return err
				}
				fmt.Fprintf(stdout, "  Allowlisted vault: %s\n", v)
			}
		}
	}

	// --- Step 4: Interactive Environment Picker ---
	fmt.Fprintf(stdout, "\nStep 3/5 — Allowlisted 1Password Environments\n")
	effBeforeEnvs := effectivePolicySnapshot(pol, normWS)
	if canQueryOP {
		eCtx, eCancel := context.WithTimeout(context.Background(), 30*time.Second)
		envs, eErr := client.ListEnvironments(eCtx)
		eCancel()
		if eErr == nil && len(envs) > 0 {
			for i, e := range envs {
				tag := ""
				if effBeforeEnvs.IsEnvironmentAllowed(e.ID, e.Name) {
					tag = " [already allowed]"
				}
				fmt.Fprintf(stdout, "  [%d] %s (%s)%s\n", i+1, e.Name, e.ID, tag)
			}
			sel, err := promptLine(reader, stdout, "Select Environments to allow (comma-separated numbers, e.g. 1,2, or Enter to skip): ")
			if err != nil {
				return err
			}
			if sel != "" {
				idxs, err := parseCommaIndices(sel, len(envs))
				if err != nil {
					return fmt.Errorf("environment selection: %w", err)
				}
				for _, idx := range idxs {
					e := envs[idx]
					choice := strings.TrimSpace(e.Name)
					if choice == "" {
						choice = e.ID
					}
					if err := addEnv(choice); err != nil {
						return err
					}
					fmt.Fprintf(stdout, "  Allowlisted Environment: %s\n", choice)
				}
			}
		} else if eErr != nil {
			fmt.Fprintf(stdout, "  Could not list 1Password Environments automatically (%v); skipping (add later via `agy-1pass policy allow-env`).\n", eErr)
		} else {
			fmt.Fprintf(stdout, "  No accessible 1Password Environments found (add later via `agy-1pass policy allow-env`).\n")
		}
	} else {
		fmt.Fprintf(stdout, "  Skipping Environment picker (authentication not configured yet).\n")
	}

	// --- Step 5: Optional HTTPS Host Allowlist Rule ---
	fmt.Fprintf(stdout, "\nStep 4/5 — HTTPS Host Allowlist Rule\n")
	addHostAns, err := promptYesNo(reader, stdout, "Add an HTTPS host allowlist rule now? [y/N]: ", false)
	if err != nil {
		return err
	}
	if addHostAns {
		key, err := promptLine(reader, stdout, "  Secret alias or op:// reference (e.g. OPENAI_API_KEY or op://<vault>/<item>/<field>): ")
		if err != nil {
			return err
		}
		if key == "" {
			return errors.New("host allowlist key must not be empty")
		}
		if strings.HasPrefix(key, "op://") {
			if _, err := policy.ParseOpRef(key); err != nil {
				return fmt.Errorf("invalid op:// reference %q: %w", key, err)
			}
		}
		rawHost, err := promptLine(reader, stdout, "  Allowed hostname (e.g. api.openai.com or *.example.com; '*' forbidden): ")
		if err != nil {
			return err
		}
		hostPat, err := validateHostPattern(rawHost)
		if err != nil {
			return err
		}
		if err := addHost(key, hostPat); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "  Allowlisted host %q for %q\n", hostPat, key)
	}

	// --- Step 6: Optional Git SSH Cache Refresh ---
	fmt.Fprintf(stdout, "\nStep 5/5 — Git SSH Push & Commit Signing Cache\n")
	effAfter := effectivePolicySnapshot(pol, normWS)
	if canQueryOP && len(effAfter.AllowedVaults) > 0 {
		refreshAns, err := promptYesNo(reader, stdout, "Refresh SSH public-key cache for Git push & commit signing? [y/N]: ", false)
		if err != nil {
			return err
		}
		if refreshAns {
			sCtx, sCancel := context.WithTimeout(context.Background(), 60*time.Second)
			cache, sErr := sshagent.RefreshCache(sCtx, sshagent.CachePath(policyPath), client, effAfter)
			sCancel()
			if sErr != nil {
				fmt.Fprintf(stderr, "Warning: SSH cache refresh failed (%v); you can retry later with `agy-1pass ssh refresh`.\n", sErr)
			} else {
				fmt.Fprintf(stdout, "  Cached %d SSH public key(s) at %s\n", len(cache.Entries), sshagent.CachePath(policyPath))
				for _, e := range cache.Entries {
					fmt.Fprintf(stdout, "    - %s (vault: %s) %s\n", e.ItemTitle, e.VaultTitle, e.Fingerprint)
				}
				printGitSSHSetupSnippet(stdout, cache.Entries)
			}
		}
	} else {
		fmt.Fprintf(stdout, "  Skipping SSH cache refresh (no allowlisted vaults or auth not configured).\n")
	}

	// --- Step 7: Save & Summary ---
	if err := policy.SavePolicy(policyPath, pol); err != nil {
		return fmt.Errorf("save policy %q: %w", policyPath, err)
	}

	finalStatus := opclient.InspectAuthStatus(pol, store.Exists(), getenv)
	finalEff := effectivePolicySnapshot(pol, normWS)
	fmt.Fprintf(stdout, "\nSetup complete!\n")
	fmt.Fprintf(stdout, "---------------\n")
	fmt.Fprintf(stdout, "Policy saved:  %s\n", policyPath)
	fmt.Fprintf(stdout, "Auth mode:     %s (effective: %s; service-account: %s)\n", finalStatus.AuthMode, finalStatus.EffectiveBackend, formatSAStatus(finalStatus))
	if normWS != "" {
		fmt.Fprintf(stdout, "Workspace:     %s\n", normWS)
	}
	fmt.Fprintf(stdout, "Vaults (%d):    %s\n", len(finalEff.AllowedVaults), formatList(finalEff.AllowedVaults))
	fmt.Fprintf(stdout, "Envs (%d):      %s\n", len(finalEff.AllowedEnvironments), formatList(finalEff.AllowedEnvironments))
	fmt.Fprintf(stdout, "Host rules:    %d binding(s)\n", len(finalEff.AllowedHosts))
	fmt.Fprintf(stdout, "Next steps:    Run `agy-1pass doctor` to verify health, then restart Antigravity (or start a new conversation) if you just installed agy-1pass.\n")
	return nil
}

func wizardSetupDesktop(reader *bufio.Reader, stdout, stderr io.Writer, pol *policy.Policy, deps cliDeps) error {
	ctx, cancel := context.WithTimeout(context.Background(), opclient.DefaultMCPDetectTimeout)
	defer cancel()

	validateOpts := opclient.ValidateOptions{
		ValidateFunc:      deps.validateAccount,
		RetryValidateFunc: deps.retryValidateAcct,
	}

	detectMCP := deps.detectViaMCP
	if detectMCP == nil {
		detectMCP = opclient.DetectAccountViaMCP
	}
	detectOP := deps.detectViaOPCLI
	if detectOP == nil {
		detectOP = opclient.DetectAccountsViaOPCLI
	}

	fmt.Fprintln(stdout, "  Detecting 1Password Desktop account (approve in 1Password Desktop if prompted)...")
	detected, err := detectMCP(ctx)
	if err != nil && errors.Is(err, opclient.ErrMCPNotFound) {
		accounts, opErr := detectOP(ctx)
		if opErr == nil && len(accounts) > 0 {
			chosen, pickErr := pickDetectedAccountFromReader(accounts, reader, stdout)
			if pickErr == nil {
				detected = &chosen
				err = nil
			}
		}
	}

	if err == nil && detected != nil {
		verified, vErr := opclient.SelectAndValidateDetectedAccount(ctx, detected, validateOpts)
		if vErr == nil {
			pol.DefaultAccount = verified
			fmt.Fprintf(stdout, "  Verified Desktop account: %s (detected via %s)\n", verified, detected.Source)
			return nil
		}
		fmt.Fprintf(stderr, "  Auto-detected Desktop account failed validation (%v); falling back to manual entry.\n", vErr)
	} else if err != nil {
		fmt.Fprintf(stderr, "  Auto-detection unavailable (%v); falling back to manual entry.\n", err)
	}

	manual, err := promptLine(reader, stdout, "  Enter 1Password Desktop Account ID or Name (or Enter to skip): ")
	if err != nil {
		return err
	}
	if manual == "" {
		if pol.DefaultAccount != "" {
			fmt.Fprintf(stdout, "  Keeping existing Desktop account: %s\n", pol.DefaultAccount)
			return nil
		}
		return errors.New("desktop account setup skipped with no existing defaultAccount")
	}

	vCtx, vCancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer vCancel()
	resolved, _, err := opclient.ValidateDesktopAccountWithRetry(vCtx, manual, validateOpts)
	if err != nil {
		return fmt.Errorf("validate Desktop account %q: %w", manual, err)
	}
	pol.DefaultAccount = resolved
	fmt.Fprintf(stdout, "  Verified Desktop account: %s\n", resolved)
	return nil
}

func wizardSetupServiceAccount(reader *bufio.Reader, rawStdin io.Reader, stdout, stderr io.Writer, store *tokenstore.Store, deps cliDeps) error {
	rawBytes, err := readWizardSecret(reader, rawStdin, stderr, "  Enter 1Password Service Account token (input hidden): ", deps.readSecret)
	if err != nil {
		return err
	}
	defer tokenstore.WipeBytes(rawBytes)

	token, err := opclient.ValidateServiceAccountTokenFormat(string(rawBytes))
	if err != nil {
		return err
	}

	validateSA := deps.validateSAToken
	if validateSA == nil {
		validateSA = opclient.ValidateServiceAccountToken
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := validateSA(ctx, token); err != nil {
		return fmt.Errorf("verify Service Account token: %w", err)
	}

	if err := store.Set(token); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "  Verified and stored encrypted Service Account token at %s (key in OS keyring)\n", store.EnvelopePath())
	return nil
}

func readWizardSecret(reader *bufio.Reader, rawStdin io.Reader, stderr io.Writer, prompt string, custom func(io.Reader, io.Writer, string) ([]byte, error)) ([]byte, error) {
	if custom != nil {
		return custom(rawStdin, stderr, prompt)
	}
	if f, ok := rawStdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(stderr, prompt)
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(stderr)
		if err != nil {
			return nil, fmt.Errorf("read hidden token: %w", err)
		}
		return b, nil
	}
	fmt.Fprint(stderr, prompt)
	line, err := reader.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("read token: %w", err)
	}
	return line, nil
}

func pickDetectedAccountFromReader(accounts []opclient.DetectedAccount, reader *bufio.Reader, stdout io.Writer) (opclient.DetectedAccount, error) {
	if len(accounts) == 1 {
		return accounts[0], nil
	}
	fmt.Fprintln(stdout, "  Multiple 1Password accounts found:")
	for i, acct := range accounts {
		fmt.Fprintf(stdout, "    [%d] %s\n", i+1, formatDetectedLabel(acct))
	}
	choiceStr, err := promptLine(reader, stdout, fmt.Sprintf("  Select account [1-%d]: ", len(accounts)))
	if err != nil {
		return opclient.DetectedAccount{}, err
	}
	idx, convErr := strconv.Atoi(choiceStr)
	if convErr != nil || idx < 1 || idx > len(accounts) {
		return opclient.DetectedAccount{}, fmt.Errorf("invalid account selection %q", choiceStr)
	}
	return accounts[idx-1], nil
}

func promptLine(reader *bufio.Reader, out io.Writer, prompt string) (string, error) {
	fmt.Fprint(out, prompt)
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read input: %w", err)
	}
	return strings.TrimSpace(line), nil
}

func promptYesNo(reader *bufio.Reader, out io.Writer, prompt string, defaultYes bool) (bool, error) {
	ans, err := promptLine(reader, out, prompt)
	if err != nil {
		return false, err
	}
	if ans == "" {
		return defaultYes, nil
	}
	switch strings.ToLower(ans) {
	case "y", "yes":
		return true, nil
	case "n", "no":
		return false, nil
	default:
		return defaultYes, nil
	}
}

func parseCommaIndices(raw string, max int) ([]int, error) {
	parts := strings.Split(raw, ",")
	seen := make(map[int]struct{}, len(parts))
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		s := strings.TrimSpace(p)
		if s == "" {
			continue
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > max {
			return nil, fmt.Errorf("invalid selection %q (expected numbers between 1 and %d)", s, max)
		}
		idx := n - 1
		if _, dup := seen[idx]; dup {
			continue
		}
		seen[idx] = struct{}{}
		out = append(out, idx)
	}
	return out, nil
}

func effectivePolicySnapshot(pol *policy.Policy, normWS string) *policy.Policy {
	if normWS == "" {
		return pol
	}
	eff, _ := pol.EffectivePolicy(normWS)
	return eff
}

func printGitSSHSetupSnippet(w io.Writer, entries []sshagent.CacheEntry) {
	exeHint := "agy-1pass"
	if exe, err := os.Executable(); err == nil && strings.TrimSpace(exe) != "" {
		exeHint = filepath.ToSlash(exe)
	}
	signingKeyHint := "key::<paste public key from agy-1pass ssh list>"
	if len(entries) > 0 {
		signingKeyHint = "key::" + entries[0].PublicKey
	}
	fmt.Fprintf(w, "\n  Ready-to-paste repo-local Git config (your ~/.gitconfig was NOT modified):\n")
	fmt.Fprintf(w, "    git config core.sshCommand \"agy-1pass ssh exec\"\n")
	fmt.Fprintf(w, "    git config gpg.format ssh\n")
	fmt.Fprintf(w, "    git config gpg.ssh.program %q\n", exeHint)
	fmt.Fprintf(w, "    git config user.signingkey %q\n", signingKeyHint)
	fmt.Fprintf(w, "    git config commit.gpgsign true\n")
}

func printInitUsage(w io.Writer) {
	fmt.Fprintf(w, `Usage:
  agy-1pass init [--policy <path>] [--workspace <dir>]

Interactive terminal wizard to initialize or update policy.json, configure
1Password Desktop and/or Service Account authentication, pick allowlisted
vaults and Environments, add HTTPS host rules, and refresh the SSH key cache.
`)
}
