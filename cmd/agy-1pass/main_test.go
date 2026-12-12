package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"agy-1pass/internal/opclient"
	"agy-1pass/internal/policy"
	"agy-1pass/internal/tokenstore"
)

type memKeyring struct {
	mu      sync.Mutex
	entries map[string]string
}

func newMemKeyring() *memKeyring {
	return &memKeyring{entries: make(map[string]string)}
}

func (m *memKeyring) Set(service, user, secret string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries[service+"\x00"+user] = secret
	return nil
}

func (m *memKeyring) Get(service, user string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.entries[service+"\x00"+user]
	if !ok {
		return "", tokenstore.ErrNotFound
	}
	return v, nil
}

func (m *memKeyring) Delete(service, user string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := service + "\x00" + user
	if _, ok := m.entries[k]; !ok {
		return tokenstore.ErrNotFound
	}
	delete(m.entries, k)
	return nil
}

func TestCLI_PolicyFlagBeforeAndAfterSubcommand(t *testing.T) {
	tmpPolicy := filepath.Join(t.TempDir(), "custom-policy.json")

	// 1. policy --policy <path> init
	var stdout, stderr bytes.Buffer
	code := runWithDeps([]string{"policy", "--policy", tmpPolicy, "init"}, strings.NewReader(""), &stdout, &stderr, cliDeps{})
	if code != 0 {
		t.Fatalf("policy init failed (code %d): stderr=%q", code, stderr.String())
	}

	// 2. doctor --policy <path> reports explicit path and source (--policy)
	stdout.Reset()
	stderr.Reset()
	code = runWithDeps([]string{"doctor", "--policy", tmpPolicy}, strings.NewReader(""), &stdout, &stderr, cliDeps{})
	if code != 0 {
		t.Fatalf("doctor failed (code %d): stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), tmpPolicy) || !strings.Contains(stdout.String(), "(--policy)") {
		t.Fatalf("expected doctor to show explicit policy path and source (--policy), got:\n%s", stdout.String())
	}

	// 3. --policy=<path> policy show
	stdout.Reset()
	stderr.Reset()
	code = runWithDeps([]string{"--policy=" + tmpPolicy, "policy", "show"}, strings.NewReader(""), &stdout, &stderr, cliDeps{})
	if code != 0 || !strings.Contains(stdout.String(), "source: --policy") {
		t.Fatalf("policy show failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestCLI_SetAccount_NoVerify(t *testing.T) {
	tmpPolicy := filepath.Join(t.TempDir(), "policy.json")
	validateCalled := false
	deps := cliDeps{
		validateAccount: func(_ context.Context, _ string) error {
			validateCalled = true
			return errors.New("should not be called with --no-verify")
		},
	}

	var stdout, stderr bytes.Buffer
	code := runWithDeps(
		[]string{"policy", "--policy", tmpPolicy, "set-account", "--no-verify", "Offline Account"},
		strings.NewReader(""),
		&stdout, &stderr, deps,
	)
	if code != 0 {
		t.Fatalf("set-account --no-verify failed (code %d): stderr=%q", code, stderr.String())
	}
	if validateCalled {
		t.Fatalf("expected Desktop validation to be skipped under --no-verify")
	}

	pol, err := policy.LoadPolicy(tmpPolicy)
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	if pol.DefaultAccount != "Offline Account" {
		t.Fatalf("DefaultAccount = %q, want Offline Account", pol.DefaultAccount)
	}
}

func TestCLI_SetAccount_CurlyApostropheRetryAndNotFoundHints(t *testing.T) {
	t.Run("retries ASCII apostrophe with curly apostrophe and saves", func(t *testing.T) {
		tmpPolicy := filepath.Join(t.TempDir(), "policy.json")
		deps := cliDeps{
			validateAccount: func(_ context.Context, acct string) error {
				if acct == "Alice's Family" {
					return errors.New("1Password Desktop verification failed: Account not found")
				}
				return nil
			},
			retryValidateAcct: func(_ context.Context, acct string) error {
				if acct == "Alice\u2019s Family" {
					return nil
				}
				return errors.New("Account not found")
			},
		}

		var stdout, stderr bytes.Buffer
		code := runWithDeps(
			[]string{"policy", "--policy", tmpPolicy, "set-account", "Alice's Family"},
			strings.NewReader(""),
			&stdout, &stderr, deps,
		)
		if code != 0 {
			t.Fatalf("expected curly-apostrophe retry to succeed, code=%d stderr=%q", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "curly apostrophe") {
			t.Fatalf("expected curly apostrophe notice in stdout, got: %q", stdout.String())
		}

		pol, err := policy.LoadPolicy(tmpPolicy)
		if err != nil {
			t.Fatalf("LoadPolicy: %v", err)
		}
		if pol.DefaultAccount != "Alice\u2019s Family" {
			t.Fatalf("DefaultAccount = %q, want %q", pol.DefaultAccount, "Alice\u2019s Family")
		}
	})

	t.Run("failing verification does not overwrite policy and prints hints", func(t *testing.T) {
		tmpPolicy := filepath.Join(t.TempDir(), "policy.json")
		deps := cliDeps{
			validateAccount: func(_ context.Context, _ string) error {
				return errors.New("Account not found")
			},
			retryValidateAcct: func(_ context.Context, _ string) error {
				return errors.New("Account not found")
			},
		}

		var stdout, stderr bytes.Buffer
		code := runWithDeps(
			[]string{"policy", "--policy", tmpPolicy, "set-account", "Wrong's Name"},
			strings.NewReader(""),
			&stdout, &stderr, deps,
		)
		if code == 0 {
			t.Fatalf("expected non-zero exit when verification fails")
		}
		errMsg := stderr.String()
		for _, want := range []string{"agy-1pass policy set-account", "Integrate with other apps", "\u2019"} {
			if !strings.Contains(errMsg, want) {
				t.Errorf("expected hint %q in stderr:\n%s", want, errMsg)
			}
		}
		if fileExists(tmpPolicy) {
			t.Fatalf("policy file should not be written when account verification fails")
		}
	})
}

func TestCLI_SetAccount_AutoDetectViaMCPAndOPCLIFallback(t *testing.T) {
	t.Run("no args detects via 1password-mcp and validates before saving", func(t *testing.T) {
		tmpPolicy := filepath.Join(t.TempDir(), "policy.json")
		var validated string
		deps := cliDeps{
			detectViaMCP: func(_ context.Context) (*opclient.DetectedAccount, error) {
				return &opclient.DetectedAccount{
					AccountID:   "ACCTUUID123456789012345678",
					AccountName: "Alice\u2019s Family",
					Source:      "1password-mcp",
				}, nil
			},
			validateAccount: func(_ context.Context, acct string) error {
				validated = acct
				return nil
			},
		}

		var stdout, stderr bytes.Buffer
		code := runWithDeps(
			[]string{"policy", "--policy", tmpPolicy, "set-account"},
			strings.NewReader(""),
			&stdout, &stderr, deps,
		)
		if code != 0 {
			t.Fatalf("set-account auto-detect failed (code %d): stderr=%q", code, stderr.String())
		}
		if validated != "ACCTUUID123456789012345678" {
			t.Fatalf("expected AccountID to be validated first, got %q", validated)
		}

		pol, err := policy.LoadPolicy(tmpPolicy)
		if err != nil {
			t.Fatalf("LoadPolicy: %v", err)
		}
		if pol.DefaultAccount != "ACCTUUID123456789012345678" {
			t.Fatalf("DefaultAccount = %q, want ACCTUUID123456789012345678", pol.DefaultAccount)
		}
	})

	t.Run("--detect falls back to op CLI numbered picker when 1password-mcp missing", func(t *testing.T) {
		tmpPolicy := filepath.Join(t.TempDir(), "policy.json")
		deps := cliDeps{
			detectViaMCP: func(_ context.Context) (*opclient.DetectedAccount, error) {
				return nil, opclient.ErrMCPNotFound
			},
			detectViaOPCLI: func(_ context.Context) ([]opclient.DetectedAccount, error) {
				return []opclient.DetectedAccount{
					{AccountID: "UUID_1", AccountName: "personal", URL: "my.1password.com", Source: "op-cli"},
					{AccountID: "UUID_2", AccountName: "work", URL: "acme.1password.com", Source: "op-cli"},
				}, nil
			},
			validateAccount: func(_ context.Context, acct string) error {
				if acct != "UUID_2" {
					return errors.New("unexpected account validated: " + acct)
				}
				return nil
			},
		}

		var stdout, stderr bytes.Buffer
		code := runWithDeps(
			[]string{"policy", "--policy", tmpPolicy, "set-account", "--detect"},
			strings.NewReader("2\n"),
			&stdout, &stderr, deps,
		)
		if code != 0 {
			t.Fatalf("op CLI picker failed (code %d): stderr=%q", code, stderr.String())
		}
		pol, err := policy.LoadPolicy(tmpPolicy)
		if err != nil {
			t.Fatalf("LoadPolicy: %v", err)
		}
		if pol.DefaultAccount != "UUID_2" {
			t.Fatalf("DefaultAccount = %q, want UUID_2", pol.DefaultAccount)
		}
	})

	t.Run("missing both 1password-mcp and op prints setup instructions", func(t *testing.T) {
		tmpPolicy := filepath.Join(t.TempDir(), "policy.json")
		deps := cliDeps{
			detectViaMCP: func(_ context.Context) (*opclient.DetectedAccount, error) {
				return nil, opclient.ErrMCPNotFound
			},
			detectViaOPCLI: func(_ context.Context) ([]opclient.DetectedAccount, error) {
				return nil, opclient.ErrOPCLINotFound
			},
		}

		var stdout, stderr bytes.Buffer
		code := runWithDeps(
			[]string{"policy", "--policy", tmpPolicy, "set-account"},
			strings.NewReader(""),
			&stdout, &stderr, deps,
		)
		if code == 0 {
			t.Fatalf("expected error when neither 1password-mcp nor op is available")
		}
		if !strings.Contains(stderr.String(), "Integrate with MCP clients") {
			t.Fatalf("expected MCP client integration guidance in stderr, got:\n%s", stderr.String())
		}
	})
}

func TestCLI_WorkspaceFlagOnPolicyAndDoctor(t *testing.T) {
	base := t.TempDir()
	tmpPolicy := filepath.Join(base, "policy.json")
	wsDir := filepath.Join(base, "project-alpha")
	wsSub := filepath.Join(wsDir, "cmd")
	otherDir := filepath.Join(base, "project-beta")
	for _, d := range []string{wsDir, wsSub, otherDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	normWS, err := policy.NormalizeWorkspacePath(wsDir)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath: %v", err)
	}

	// 1. allow-vault, allow-env, allow-host scoped to --workspace (test both flag orders)
	var stdout, stderr bytes.Buffer
	code := runWithDeps([]string{"policy", "--policy", tmpPolicy, "--workspace", wsDir, "allow-vault", "DevAlpha"}, strings.NewReader(""), &stdout, &stderr, cliDeps{})
	if code != 0 || !strings.Contains(stdout.String(), normWS) {
		t.Fatalf("workspace allow-vault failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = runWithDeps([]string{"policy", "--policy", tmpPolicy, "allow-env", "--workspace=" + wsDir, "alpha-dev"}, strings.NewReader(""), &stdout, &stderr, cliDeps{})
	if code != 0 || !strings.Contains(stdout.String(), normWS) {
		t.Fatalf("workspace allow-env failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = runWithDeps([]string{"--policy", tmpPolicy, "--workspace", wsDir, "policy", "allow-host", "API_KEY", "api.alpha.example.com"}, strings.NewReader(""), &stdout, &stderr, cliDeps{})
	if code != 0 || !strings.Contains(stdout.String(), normWS) {
		t.Fatalf("workspace allow-host failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// Confirm global lists remain empty (strict isolation) and workspace entry has all 3 rules.
	pol, err := policy.LoadPolicy(tmpPolicy)
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	if len(pol.AllowedVaults) != 0 || len(pol.AllowedEnvironments) != 0 || len(pol.AllowedHosts) != 0 {
		t.Fatalf("expected global allowlists to remain empty, got %+v", pol)
	}
	wsEntry, ok := pol.Workspaces[normWS]
	if !ok || len(wsEntry.AllowedVaults) != 1 || wsEntry.AllowedVaults[0] != "DevAlpha" ||
		len(wsEntry.AllowedEnvironments) != 1 || wsEntry.AllowedEnvironments[0] != "alpha-dev" ||
		len(wsEntry.AllowedHosts["API_KEY"]) != 1 || wsEntry.AllowedHosts["API_KEY"][0] != "api.alpha.example.com" {
		t.Fatalf("unexpected workspace policy entry: %+v", wsEntry)
	}

	// 2. policy show without --workspace lists workspaces map; with --workspace subdir shows effective merged policy.
	stdout.Reset()
	stderr.Reset()
	code = runWithDeps([]string{"policy", "--policy", tmpPolicy, "show"}, strings.NewReader(""), &stdout, &stderr, cliDeps{})
	if code != 0 || !strings.Contains(stdout.String(), `"workspaces"`) || !strings.Contains(stdout.String(), normWS) {
		t.Fatalf("policy show (full) failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = runWithDeps([]string{"policy", "--policy", tmpPolicy, "--workspace", wsSub, "show"}, strings.NewReader(""), &stdout, &stderr, cliDeps{})
	if code != 0 || !strings.Contains(stdout.String(), "matched: "+normWS) || !strings.Contains(stdout.String(), "DevAlpha") {
		t.Fatalf("policy show --workspace subdir failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// 3. doctor with --workspace reports configured workspaces and effective allowlists.
	stdout.Reset()
	stderr.Reset()
	code = runWithDeps([]string{"doctor", "--policy", tmpPolicy, "--workspace", wsDir}, strings.NewReader(""), &stdout, &stderr, cliDeps{})
	if code != 0 || !strings.Contains(stdout.String(), "Workspaces:   1 configured") || !strings.Contains(stdout.String(), "Eff vaults (1): DevAlpha") {
		t.Fatalf("doctor --workspace failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// 4. --workspace rejected on set-account, init, and mcp.
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"set-account", []string{"policy", "--policy", tmpPolicy, "--workspace", wsDir, "set-account", "--no-verify", "Acct"}},
		{"init", []string{"policy", "--policy", tmpPolicy, "--workspace", wsDir, "init"}},
		{"mcp", []string{"mcp", "--policy", tmpPolicy, "--workspace", wsDir}},
	} {
		t.Run("rejects_workspace_on_"+tc.name, func(t *testing.T) {
			stdout.Reset()
			stderr.Reset()
			code := runWithDeps(tc.args, strings.NewReader(""), &stdout, &stderr, cliDeps{})
			if code == 0 || !strings.Contains(stderr.String(), "--workspace is not supported") {
				t.Fatalf("expected --workspace rejection on %s, got code=%d stderr=%q", tc.name, code, stderr.String())
			}
		})
	}
}

func TestCLI_AuthAndSetAuthMode(t *testing.T) {
	const testToken = "ops_TEST_SERVICE_ACCOUNT_TOKEN_999888777"
	t.Setenv(opclient.EnvServiceAccountToken, "")
	t.Setenv(opclient.EnvAccountName, "")

	base := t.TempDir()
	tmpPolicy := filepath.Join(base, "policy.json")
	kr := newMemKeyring()

	verifiedTokens := []string{}
	deps := cliDeps{
		keyring: kr,
		validateSAToken: func(_ context.Context, tok string) error {
			verifiedTokens = append(verifiedTokens, tok)
			return nil
		},
	}

	var stdout, stderr bytes.Buffer

	// 1. Positional arg MUST be rejected with process-list/shell-history warning!
	code := runWithDeps([]string{"auth", "--policy", tmpPolicy, "set-service-account", testToken}, strings.NewReader(""), &stdout, &stderr, deps)
	if code == 0 || !strings.Contains(stderr.String(), "process lists") || !strings.Contains(stderr.String(), "shell history") {
		t.Fatalf("expected positional token arg rejection, got code=%d stderr=%q", code, stderr.String())
	}

	// 2. Non-ops_ token rejected before calling validateSAToken.
	stdout.Reset()
	stderr.Reset()
	code = runWithDeps([]string{"auth", "--policy", tmpPolicy, "set-service-account", "--stdin"}, strings.NewReader("bad_token\n"), &stdout, &stderr, deps)
	if code == 0 || len(verifiedTokens) != 0 {
		t.Fatalf("expected non-ops_ token rejected, got code=%d verified=%d stderr=%q", code, len(verifiedTokens), stderr.String())
	}

	// 3. Valid token via --stdin verifies live, stores encrypted envelope + keyring key, and NEVER prints token!
	stdout.Reset()
	stderr.Reset()
	code = runWithDeps([]string{"auth", "--policy", tmpPolicy, "set-service-account", "--stdin"}, strings.NewReader(testToken+"\n"), &stdout, &stderr, deps)
	if code != 0 || len(verifiedTokens) != 1 || verifiedTokens[0] != testToken {
		t.Fatalf("set-service-account --stdin failed: code=%d verified=%v stderr=%q", code, verifiedTokens, stderr.String())
	}
	if strings.Contains(stdout.String(), testToken) || strings.Contains(stdout.String(), "ops_") {
		t.Fatalf("set-service-account must NEVER print token value or prefix: %q", stdout.String())
	}

	// Verify decrypted round-trip via tokenstore using fake keyring.
	gotTok, err := tokenstore.New(tmpPolicy, kr).Get()
	if err != nil || gotTok != testToken {
		t.Fatalf("stored token mismatch: got %q err=%v", gotTok, err)
	}

	// 4. auth status, doctor, and policy show report configured (OS keyring) and NEVER print token!
	for _, cmdArgs := range [][]string{
		{"auth", "--policy", tmpPolicy, "status"},
		{"doctor", "--policy", tmpPolicy},
		{"policy", "--policy", tmpPolicy, "show"},
	} {
		stdout.Reset()
		stderr.Reset()
		code = runWithDeps(cmdArgs, strings.NewReader(""), &stdout, &stderr, deps)
		outStr := stdout.String()
		if code != 0 || !strings.Contains(outStr, "configured (OS keyring)") || !strings.Contains(outStr, "service-account") {
			t.Fatalf("%v unexpected output: code=%d stdout=%q stderr=%q", cmdArgs, code, outStr, stderr.String())
		}
		if strings.Contains(outStr, testToken) || strings.Contains(outStr, "ops_") {
			t.Fatalf("%v leaked token value or prefix: %q", cmdArgs, outStr)
		}
	}

	// 5. policy set-auth-mode desktop switches effective backend without deleting token; invalid mode & --workspace rejected!
	stdout.Reset()
	stderr.Reset()
	code = runWithDeps([]string{"policy", "--policy", tmpPolicy, "set-auth-mode", "desktop"}, strings.NewReader(""), &stdout, &stderr, deps)
	if code != 0 {
		t.Fatalf("set-auth-mode desktop failed: code=%d stderr=%q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code = runWithDeps([]string{"auth", "--policy", tmpPolicy, "status"}, strings.NewReader(""), &stdout, &stderr, deps)
	if code != 0 || !strings.Contains(stdout.String(), "Auth mode:         desktop") || !strings.Contains(stdout.String(), "Effective backend: not configured") || !strings.Contains(stdout.String(), "configured (OS keyring)") {
		t.Fatalf("auth status after desktop switch unexpected:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code = runWithDeps([]string{"policy", "--policy", tmpPolicy, "set-auth-mode", "bogus"}, strings.NewReader(""), &stdout, &stderr, deps); code == 0 {
		t.Fatalf("expected invalid authMode to be rejected")
	}
	stdout.Reset()
	stderr.Reset()
	if code = runWithDeps([]string{"policy", "--policy", tmpPolicy, "--workspace", base, "set-auth-mode", "auto"}, strings.NewReader(""), &stdout, &stderr, deps); code == 0 {
		t.Fatalf("expected --workspace rejected on set-auth-mode")
	}
	stdout.Reset()
	stderr.Reset()
	if code = runWithDeps([]string{"auth", "--policy", tmpPolicy, "--workspace", base, "status"}, strings.NewReader(""), &stdout, &stderr, deps); code == 0 {
		t.Fatalf("expected --workspace rejected on auth")
	}

	// 6. --no-verify skips live validator.
	stdout.Reset()
	stderr.Reset()
	code = runWithDeps([]string{"auth", "--policy", tmpPolicy, "set-service-account", "--stdin", "--no-verify"}, strings.NewReader(testToken+"\n"), &stdout, &stderr, deps)
	if code != 0 || len(verifiedTokens) != 1 {
		t.Fatalf("expected --no-verify to skip live validator, code=%d verified=%d stderr=%q", code, len(verifiedTokens), stderr.String())
	}

	// 7. clear-service-account removes both envelope and keyring entry idempotently.
	stdout.Reset()
	stderr.Reset()
	code = runWithDeps([]string{"auth", "--policy", tmpPolicy, "clear-service-account"}, strings.NewReader(""), &stdout, &stderr, deps)
	if code != 0 || tokenstore.New(tmpPolicy, kr).Exists() {
		t.Fatalf("clear-service-account failed: code=%d stderr=%q", code, stderr.String())
	}
	code = runWithDeps([]string{"auth", "--policy", tmpPolicy, "clear-service-account"}, strings.NewReader(""), &stdout, &stderr, deps)
	if code != 0 {
		t.Fatalf("second idempotent clear-service-account failed: code=%d stderr=%q", code, stderr.String())
	}
}
