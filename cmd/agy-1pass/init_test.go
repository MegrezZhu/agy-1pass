package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agy-1pass/internal/opclient"
	"agy-1pass/internal/policy"
	"agy-1pass/internal/sshagent"
	"agy-1pass/internal/tokenstore"
)

type initMockOpClient struct {
	vaults          []opclient.VaultMetadata
	vaultsErr       error
	envs            []opclient.EnvironmentMetadata
	envsErr         error
	discoveredSSH   map[string][]opclient.SSHKeyItem
	resolvedSecrets map[string]string
}

func (m *initMockOpClient) ListVaults(_ context.Context) ([]opclient.VaultMetadata, error) {
	if m.vaultsErr != nil {
		return nil, m.vaultsErr
	}
	return append([]opclient.VaultMetadata(nil), m.vaults...), nil
}

func (m *initMockOpClient) ListItems(_ context.Context, _ string) ([]opclient.ItemMetadata, error) {
	return nil, errors.New("not implemented")
}

func (m *initMockOpClient) GetItemMetadata(_ context.Context, _, _ string) (*opclient.ItemDetailMetadata, error) {
	return nil, errors.New("not implemented")
}

func (m *initMockOpClient) ListEnvironments(_ context.Context) ([]opclient.EnvironmentMetadata, error) {
	if m.envsErr != nil {
		return nil, m.envsErr
	}
	return append([]opclient.EnvironmentMetadata(nil), m.envs...), nil
}

func (m *initMockOpClient) ListEnvironmentSecretNames(_ context.Context, _ string) ([]opclient.EnvironmentSecretMetadata, error) {
	return nil, errors.New("not implemented")
}

func (m *initMockOpClient) DiscoverSSHKeys(_ context.Context, vaultIDs []string) ([]opclient.SSHKeyItem, error) {
	var out []opclient.SSHKeyItem
	for _, id := range vaultIDs {
		out = append(out, m.discoveredSSH[id]...)
	}
	return out, nil
}

func (m *initMockOpClient) ResolveSecret(_ context.Context, ref string) (string, error) {
	v, ok := m.resolvedSecrets[ref]
	if !ok {
		return "", errors.New("not found")
	}
	return v, nil
}

func (m *initMockOpClient) ResolveEnvironment(_ context.Context, _ string) (map[string]string, error) {
	return nil, errors.New("not implemented")
}

func TestCLI_Init_DesktopFlowWithPickersHostRuleAndSSHRefresh(t *testing.T) {
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "policy.json")
	pubLine, fp, privPEM := makeCLITestEd25519(t)

	mockClient := &initMockOpClient{
		vaults: []opclient.VaultMetadata{
			{ID: "v-dev", Title: "Agent-Dev"},
			{ID: "v-priv", Title: "Personal"},
		},
		envs: []opclient.EnvironmentMetadata{
			{ID: "e-dev", Name: "my-app-dev"},
			{ID: "e-prod", Name: "my-app-prod"},
		},
		discoveredSSH: map[string][]opclient.SSHKeyItem{
			"v-dev": {{
				VaultID:    "v-dev",
				VaultTitle: "Agent-Dev",
				ItemID:     "i-ssh",
				ItemTitle:  "Git Signing Key",
				PublicKey:  pubLine,
				OpRef:      "op://v-dev/i-ssh/private_key?ssh-format=openssh",
			}},
		},
		resolvedSecrets: map[string]string{
			"op://v-dev/i-ssh/private_key?ssh-format=openssh": privPEM,
		},
	}

	deps := cliDeps{
		keyring:        newMemKeyring(),
		getenv:         func(string) string { return "" },
		lookPath:       func(name string) (string, error) { return "/usr/bin/" + name, nil },
		findDesktopIPC: func() (string, []string) { return "/opt/1Password/libop_sdk_ipc_client.so", nil },
		detectViaMCP: func(_ context.Context) (*opclient.DetectedAccount, error) {
			return &opclient.DetectedAccount{
				AccountID:   "ACCT123456",
				AccountName: "Alice",
				Source:      "1password-mcp",
			}, nil
		},
		validateAccount: func(_ context.Context, acct string) error {
			if acct != "ACCT123456" {
				return errors.New("unexpected account")
			}
			return nil
		},
		newOpClient: func(_ string, _ tokenstore.Keyring) opclient.Client {
			return mockClient
		},
	}

	// Inputs:
	// 1 -> Desktop auth
	// 1 -> pick vault [1] Agent-Dev
	// 1 -> pick env [1] my-app-dev
	// y -> add HTTPS host rule
	// OPENAI_API_KEY -> alias
	// api.openai.com -> host
	// y -> refresh SSH cache
	input := strings.Join([]string{
		"1",
		"1",
		"1",
		"y",
		"OPENAI_API_KEY",
		"api.openai.com",
		"y",
		"",
	}, "\n")

	var stdout, stderr bytes.Buffer
	code := runWithDeps([]string{"init", "--policy", policyPath}, strings.NewReader(input), &stdout, &stderr, deps)
	if code != 0 {
		t.Fatalf("init desktop failed (code %d): stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	pol, err := policy.LoadPolicy(policyPath)
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	if pol.AuthMode != policy.AuthModeDesktop || pol.DefaultAccount != "ACCT123456" {
		t.Fatalf("unexpected auth config: mode=%q acct=%q", pol.AuthMode, pol.DefaultAccount)
	}
	if len(pol.AllowedVaults) != 1 || pol.AllowedVaults[0] != "Agent-Dev" {
		t.Fatalf("unexpected AllowedVaults: %v", pol.AllowedVaults)
	}
	if len(pol.AllowedEnvironments) != 1 || pol.AllowedEnvironments[0] != "my-app-dev" {
		t.Fatalf("unexpected AllowedEnvironments: %v", pol.AllowedEnvironments)
	}
	if got := pol.AllowedHosts["OPENAI_API_KEY"]; len(got) != 1 || got[0] != "api.openai.com" {
		t.Fatalf("unexpected AllowedHosts: %v", pol.AllowedHosts)
	}

	// Verify SSH cache was populated without private keys and snippet printed.
	cache, err := sshagent.LoadCache(sshagent.CachePath(policyPath), pol)
	if err != nil || len(cache.Entries) != 1 || cache.Entries[0].Fingerprint != fp {
		t.Fatalf("unexpected ssh cache: cache=%+v err=%v", cache, err)
	}
	if !strings.Contains(stdout.String(), `git config core.sshCommand "agy-1pass ssh exec"`) || strings.Contains(stdout.String(), "PRIVATE KEY") {
		t.Fatalf("expected git config snippet without private key in stdout:\n%s", stdout.String())
	}
}

func TestCLI_Init_ServiceAccountAndWorkspaceScoping(t *testing.T) {
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "policy.json")
	wsDir := filepath.Join(tmpDir, "my-repo")
	if err := os.MkdirAll(wsDir, 0o700); err != nil {
		t.Fatalf("mkdir wsDir: %v", err)
	}
	kr := newMemKeyring()
	const saTok = "ops_TEST_SERVICE_ACCOUNT_TOKEN_1234567890"
	secretBuf := []byte(saTok)

	mockClient := &initMockOpClient{
		vaults: []opclient.VaultMetadata{
			{ID: "v-ws", Title: "RepoVault"},
		},
		envs: []opclient.EnvironmentMetadata{
			{ID: "e-ws", Name: "repo-dev"},
		},
	}

	validatedTok := ""
	deps := cliDeps{
		keyring:        kr,
		getenv:         func(string) string { return "" },
		lookPath:       func(string) (string, error) { return "", errors.New("not found") },
		findDesktopIPC: func() (string, []string) { return "", nil },
		readSecret: func(_ io.Reader, _ io.Writer, _ string) ([]byte, error) {
			return secretBuf, nil
		},
		validateSAToken: func(_ context.Context, tok string) error {
			validatedTok = tok
			return nil
		},
		newOpClient: func(_ string, _ tokenstore.Keyring) opclient.Client {
			return mockClient
		},
	}

	// 2 -> Service Account, 1 -> RepoVault, 1 -> repo-dev, n -> no host rule, n -> no SSH refresh
	input := "2\n1\n1\nn\nn\n"
	var stdout, stderr bytes.Buffer
	code := runWithDeps([]string{"--policy", policyPath, "--workspace", wsDir, "init"}, strings.NewReader(input), &stdout, &stderr, deps)
	if code != 0 {
		t.Fatalf("init service-account failed (code %d): stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if validatedTok != saTok {
		t.Fatalf("expected SA token validation, got %q", validatedTok)
	}
	// Verify secret buffer was wiped in-place by defer tokenstore.WipeBytes!
	for i, b := range secretBuf {
		if b != 0 {
			t.Fatalf("plaintext secret buffer byte %d was not wiped (got %d)", i, b)
		}
	}
	if strings.Contains(stdout.String(), saTok) || strings.Contains(stderr.String(), saTok) {
		t.Fatalf("SA token leaked to stdout/stderr!")
	}

	// Stored encrypted envelope + OS keyring must round-trip cleanly.
	gotTok, err := tokenstore.New(policyPath, kr).Get()
	if err != nil || gotTok != saTok {
		t.Fatalf("tokenstore.Get = (%q, %v), want stored token", gotTok, err)
	}

	pol, err := policy.LoadPolicy(policyPath)
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	if pol.AuthMode != policy.AuthModeServiceAccount {
		t.Fatalf("AuthMode = %q, want service-account", pol.AuthMode)
	}
	if len(pol.AllowedVaults) != 0 {
		t.Fatalf("workspace-scoped init must NOT pollute global AllowedVaults: %v", pol.AllowedVaults)
	}
	normWS, err := policy.NormalizeWorkspacePath(wsDir)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath: %v", err)
	}
	eff, matched := pol.EffectivePolicy(normWS)
	if matched != normWS {
		t.Fatalf("matched workspace = %q, want %q", matched, normWS)
	}
	if len(eff.AllowedVaults) != 1 || eff.AllowedVaults[0] != "RepoVault" {
		t.Fatalf("unexpected workspace AllowedVaults: %v", eff.AllowedVaults)
	}
	if len(eff.AllowedEnvironments) != 1 || eff.AllowedEnvironments[0] != "repo-dev" {
		t.Fatalf("unexpected workspace AllowedEnvironments: %v", eff.AllowedEnvironments)
	}
}

func TestCLI_Init_BothFlowAndNonDestructiveRerun(t *testing.T) {
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "policy.json")
	kr := newMemKeyring()
	const saTok = "ops_BOTH_MODE_TOKEN_9876543210"

	// Pre-populate an existing global vault + host rule to verify non-destructive preservation!
	if err := policy.SavePolicy(policyPath, &policy.Policy{
		AllowedVaults: []string{"ExistingVault"},
		AllowedHosts:  map[string][]string{"EXISTING_KEY": {"api.existing.com"}},
	}); err != nil {
		t.Fatalf("SavePolicy seed: %v", err)
	}

	mockClient := &initMockOpClient{
		vaultsErr: errors.New("offline fallback test"),
		envs:      nil,
	}

	deps := cliDeps{
		keyring:        kr,
		getenv:         func(string) string { return "" },
		lookPath:       func(string) (string, error) { return "", errors.New("not found") },
		findDesktopIPC: func() (string, []string) { return "", nil },
		detectViaMCP:   func(_ context.Context) (*opclient.DetectedAccount, error) { return nil, opclient.ErrMCPNotFound },
		detectViaOPCLI: func(_ context.Context) ([]opclient.DetectedAccount, error) { return nil, opclient.ErrOPCLINotFound },
		validateSAToken: func(_ context.Context, _ string) error { return nil },
		validateAccount: func(_ context.Context, acct string) error {
			// Simulate curly apostrophe retry!
			if acct == "Alice\u2019s Team" {
				return nil
			}
			return errors.New("Account not found")
		},
		retryValidateAcct: func(_ context.Context, acct string) error {
			if acct == "Alice\u2019s Team" {
				return nil
			}
			return errors.New("Account not found")
		},
		newOpClient: func(_ string, _ tokenstore.Keyring) opclient.Client {
			return mockClient
		},
	}

	// 3 -> Both (auto), SA token via stdin line, manual Desktop account "Alice's Team" (triggers curly retry!),
	// manual vault "NewVault", n -> host rule, n -> SSH refresh.
	input := strings.Join([]string{
		"3",
		saTok,
		"Alice's Team",
		"NewVault",
		"n",
		"n",
		"",
	}, "\n")

	var stdout, stderr bytes.Buffer
	code := runWithDeps([]string{"init", "--policy", policyPath}, strings.NewReader(input), &stdout, &stderr, deps)
	if code != 0 {
		t.Fatalf("init both flow failed (code %d): stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	pol, err := policy.LoadPolicy(policyPath)
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	if pol.AuthMode != policy.AuthModeAuto {
		t.Fatalf("AuthMode = %q, want auto", pol.AuthMode)
	}
	if pol.DefaultAccount != "Alice\u2019s Team" {
		t.Fatalf("DefaultAccount = %q, want curly apostrophe resolved account", pol.DefaultAccount)
	}
	// Non-destructive: ExistingVault AND Existing host rule preserved alongside NewVault!
	if len(pol.AllowedVaults) != 2 || pol.AllowedVaults[0] != "ExistingVault" || pol.AllowedVaults[1] != "NewVault" {
		t.Fatalf("expected non-destructive merge of vaults, got %v", pol.AllowedVaults)
	}
	if got := pol.AllowedHosts["EXISTING_KEY"]; len(got) != 1 || got[0] != "api.existing.com" {
		t.Fatalf("existing host rule lost: %v", pol.AllowedHosts)
	}

	// Non-destructive re-run with choice 4 (Keep current / Skip) preserves everything cleanly.
	stdout.Reset()
	stderr.Reset()
	code = runWithDeps([]string{"init", "--policy", policyPath}, strings.NewReader("\n\nn\nn\n"), &stdout, &stderr, deps)
	if code != 0 {
		t.Fatalf("init rerun skip failed (code %d): stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	pol2, err := policy.LoadPolicy(policyPath)
	if err != nil {
		t.Fatalf("LoadPolicy rerun: %v", err)
	}
	if pol2.AuthMode != policy.AuthModeAuto || pol2.DefaultAccount != "Alice\u2019s Team" || len(pol2.AllowedVaults) != 2 {
		t.Fatalf("rerun skip mutated policy unexpectedly: %+v", pol2)
	}
}
