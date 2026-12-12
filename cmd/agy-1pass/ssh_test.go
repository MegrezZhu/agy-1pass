package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"agy-1pass/internal/opclient"
	"agy-1pass/internal/policy"
	"agy-1pass/internal/sshagent"
	"agy-1pass/internal/tokenstore"
)

type cliMockOpClient struct {
	mu              sync.Mutex
	vaults          []opclient.VaultMetadata
	discovered      map[string][]opclient.SSHKeyItem
	resolvedSecrets map[string]string

	listVaultsCalls int
	discoverCalls   int
	resolveCalls    int
}

func (m *cliMockOpClient) ListVaults(_ context.Context) ([]opclient.VaultMetadata, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.listVaultsCalls++
	return append([]opclient.VaultMetadata(nil), m.vaults...), nil
}

func (m *cliMockOpClient) ListItems(_ context.Context, _ string) ([]opclient.ItemMetadata, error) {
	return nil, errors.New("not implemented")
}

func (m *cliMockOpClient) GetItemMetadata(_ context.Context, _, _ string) (*opclient.ItemDetailMetadata, error) {
	return nil, errors.New("not implemented")
}

func (m *cliMockOpClient) ListEnvironments(_ context.Context) ([]opclient.EnvironmentMetadata, error) {
	return nil, errors.New("not implemented")
}

func (m *cliMockOpClient) ListEnvironmentSecretNames(_ context.Context, _ string) ([]opclient.EnvironmentSecretMetadata, error) {
	return nil, errors.New("not implemented")
}

func (m *cliMockOpClient) DiscoverSSHKeys(_ context.Context, vaultIDs []string) ([]opclient.SSHKeyItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.discoverCalls++
	var out []opclient.SSHKeyItem
	for _, id := range vaultIDs {
		out = append(out, m.discovered[id]...)
	}
	return out, nil
}

func (m *cliMockOpClient) ResolveSecret(_ context.Context, opRef string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resolveCalls++
	v, ok := m.resolvedSecrets[opRef]
	if !ok {
		return "", errors.New("secret not found")
	}
	return v, nil
}

func (m *cliMockOpClient) ResolveEnvironment(_ context.Context, _ string) (map[string]string, error) {
	return nil, errors.New("not implemented")
}

func makeCLITestEd25519(t *testing.T) (pubLine, fp, privPEM string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("MarshalPrivateKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))),
		ssh.FingerprintSHA256(sshPub),
		string(pem.EncodeToMemory(block))
}

func envHasKey(env []string, key string) (string, bool) {
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return "", false
}

func TestCLI_SSHRefreshAndList_WorkspaceScopingAndZeroPrivateKeys(t *testing.T) {
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "policy.json")
	wsA := filepath.Join(tmpDir, "repo-a")
	wsB := filepath.Join(tmpDir, "repo-b")
	if err := os.MkdirAll(wsA, 0o700); err != nil {
		t.Fatalf("mkdir wsA: %v", err)
	}
	if err := os.MkdirAll(wsB, 0o700); err != nil {
		t.Fatalf("mkdir wsB: %v", err)
	}

	pubA, fpA, privA := makeCLITestEd25519(t)
	pubB, fpB, privB := makeCLITestEd25519(t)

	normA, err := policy.NormalizeWorkspacePath(wsA)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath(wsA): %v", err)
	}
	normB, err := policy.NormalizeWorkspacePath(wsB)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath(wsB): %v", err)
	}

	if err := policy.SavePolicy(policyPath, &policy.Policy{
		AuthMode:      "service-account",
		AllowedVaults: []string{},
		Workspaces: map[string]policy.WorkspacePolicy{
			normA: {AllowedVaults: []string{"VaultA"}},
			normB: {AllowedVaults: []string{"VaultB"}},
		},
	}); err != nil {
		t.Fatalf("SavePolicy: %v", err)
	}

	mockClient := &cliMockOpClient{
		vaults: []opclient.VaultMetadata{
			{ID: "va", Title: "VaultA"},
			{ID: "vb", Title: "VaultB"},
		},
		discovered: map[string][]opclient.SSHKeyItem{
			"va": {{
				VaultID:    "va",
				VaultTitle: "VaultA",
				ItemID:     "ia",
				ItemTitle:  "Key A",
				PublicKey:  pubA,
				OpRef:      "op://va/ia/private key?ssh-format=openssh",
			}},
			"vb": {{
				VaultID:    "vb",
				VaultTitle: "VaultB",
				ItemID:     "ib",
				ItemTitle:  "Key B",
				PublicKey:  pubB,
				OpRef:      "op://vb/ib/private key?ssh-format=openssh",
			}},
		},
		resolvedSecrets: map[string]string{
			"op://va/ia/private key?ssh-format=openssh": privA,
			"op://vb/ib/private key?ssh-format=openssh": privB,
		},
	}

	deps := cliDeps{
		keyring: newMemKeyring(),
		newOpClient: func(_ string, _ tokenstore.Keyring) opclient.Client {
			return mockClient
		},
	}

	// Refresh workspace A.
	var stdout, stderr bytes.Buffer
	code := runWithDeps([]string{"ssh", "--policy", policyPath, "--workspace", wsA, "refresh"}, strings.NewReader(""), &stdout, &stderr, deps)
	if code != 0 {
		t.Fatalf("ssh refresh wsA failed (code %d): stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Key A") || !strings.Contains(stdout.String(), fpA) || strings.Contains(stdout.String(), "Key B") {
		t.Fatalf("unexpected ssh refresh wsA stdout:\n%s", stdout.String())
	}
	if strings.Contains(stdout.String(), "PRIVATE KEY") {
		t.Fatalf("ssh refresh leaked private key!")
	}

	// Refresh workspace B (merges without losing A on disk, returns only B).
	stdout.Reset()
	stderr.Reset()
	code = runWithDeps([]string{"ssh", "--policy", policyPath, "--workspace", wsB, "refresh"}, strings.NewReader(""), &stdout, &stderr, deps)
	if code != 0 {
		t.Fatalf("ssh refresh wsB failed (code %d): stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Key B") || !strings.Contains(stdout.String(), fpB) || strings.Contains(stdout.String(), "Key A") {
		t.Fatalf("unexpected ssh refresh wsB stdout:\n%s", stdout.String())
	}

	// List workspace A reads warm cache with ZERO additional API calls and hides Key B!
	discBefore := mockClient.discoverCalls
	stdout.Reset()
	stderr.Reset()
	code = runWithDeps([]string{"ssh", "--policy", policyPath, "--workspace", wsA, "list"}, strings.NewReader(""), &stdout, &stderr, deps)
	if code != 0 {
		t.Fatalf("ssh list wsA failed (code %d): stderr=%q", code, stderr.String())
	}
	if mockClient.discoverCalls != discBefore || mockClient.resolveCalls != 0 {
		t.Fatalf("expected 0 API calls on warm ssh list, got discover=%d (was %d) resolve=%d", mockClient.discoverCalls, discBefore, mockClient.resolveCalls)
	}
	if !strings.Contains(stdout.String(), pubA) || !strings.Contains(stdout.String(), fpA) || strings.Contains(stdout.String(), pubB) {
		t.Fatalf("unexpected ssh list wsA output:\n%s", stdout.String())
	}
	if strings.Contains(stdout.String(), "PRIVATE KEY") {
		t.Fatalf("ssh list leaked private key!")
	}
}

func TestCLI_GitSSH_DesktopVsServiceAccountAndEnvSanitization(t *testing.T) {
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "policy.json")
	kr := newMemKeyring()
	store := tokenstore.New(policyPath, kr)
	if err := store.Set("ops_valid_service_account_token_1234567890"); err != nil {
		t.Fatalf("store.Set: %v", err)
	}

	pubLine, _, privPEM := makeCLITestEd25519(t)
	if err := sshagent.SaveCache(sshagent.CachePath(policyPath), &sshagent.Cache{
		Version:   sshagent.CacheVersion,
		UpdatedAt: time.Now().UTC(),
		Entries: []sshagent.CacheEntry{{
			PublicKey:  pubLine,
			VaultID:    "v-dev",
			VaultTitle: "Dev",
			ItemID:     "i-1",
			ItemTitle:  "Git Key",
			OpRef:      "op://v-dev/i-1/private key?ssh-format=openssh",
		}},
	}); err != nil {
		t.Fatalf("SaveCache: %v", err)
	}

	mockClient := &cliMockOpClient{
		resolvedSecrets: map[string]string{
			"op://v-dev/i-1/private key?ssh-format=openssh": privPEM,
		},
	}

	// 1. Desktop mode: forwards verbatim ssh args WITHOUT overriding IdentityAgent, strips SA token.
	if err := policy.SavePolicy(policyPath, &policy.Policy{
		AuthMode:       "desktop",
		DefaultAccount: "Alice",
		AllowedVaults:  []string{"Dev"},
	}); err != nil {
		t.Fatalf("SavePolicy desktop: %v", err)
	}

	var gotBin string
	var gotArgs []string
	var gotEnv []string
	deps := cliDeps{
		keyring: kr,
		newOpClient: func(_ string, _ tokenstore.Keyring) opclient.Client {
			return mockClient
		},
		getenv: func(string) string { return "" },
		environ: func() []string {
			return []string{
				"PATH=/usr/bin",
				"OP_SERVICE_ACCOUNT_TOKEN=ops_leak_me_not",
				"OP_SESSION_my=secret_session",
				"SSH_AUTH_SOCK=/existing/desktop/agent",
			}
		},
		findSSHBin: func() (string, error) { return "/fake/ssh", nil },
		execSubprocess: func(_ context.Context, bin string, args []string, env []string, _ io.Reader, _, _ io.Writer) int {
			gotBin = bin
			gotArgs = append([]string(nil), args...)
			gotEnv = append([]string(nil), env...)
			return 7 // verify exit code propagation
		},
	}

	var stdout, stderr bytes.Buffer
	code := runWithDeps(
		[]string{"git-ssh", "--policy", policyPath, "-p", "2222", "-o", "SendEnv=GIT_PROTOCOL", "git@github.com", "git-upload-pack", "'org/repo.git'"},
		strings.NewReader(""), &stdout, &stderr, deps,
	)
	if code != 7 {
		t.Fatalf("expected propagated exit code 7, got %d (stderr=%q)", code, stderr.String())
	}
	if gotBin != "/fake/ssh" {
		t.Fatalf("expected /fake/ssh, got %q", gotBin)
	}
	wantDesktopArgs := []string{"-p", "2222", "-o", "SendEnv=GIT_PROTOCOL", "git@github.com", "git-upload-pack", "'org/repo.git'"}
	if strings.Join(gotArgs, "\x00") != strings.Join(wantDesktopArgs, "\x00") {
		t.Fatalf("desktop git-ssh mangled args: got %v want %v", gotArgs, wantDesktopArgs)
	}
	if _, leaked := envHasKey(gotEnv, "OP_SERVICE_ACCOUNT_TOKEN"); leaked {
		t.Fatalf("OP_SERVICE_ACCOUNT_TOKEN leaked to child ssh env")
	}
	if _, leaked := envHasKey(gotEnv, "OP_SESSION_my"); leaked {
		t.Fatalf("OP_SESSION_my leaked to child ssh env")
	}
	if sock, ok := envHasKey(gotEnv, "SSH_AUTH_SOCK"); !ok || sock != "/existing/desktop/agent" {
		t.Fatalf("desktop git-ssh should preserve existing SSH_AUTH_SOCK, got (%q, %v)", sock, ok)
	}

	// 2. Service-account mode: starts ephemeral agent, prepends -o IdentityAgent=..., sets SSH_AUTH_SOCK, strips SA token!
	if err := policy.SavePolicy(policyPath, &policy.Policy{
		AuthMode:      "service-account",
		AllowedVaults: []string{"Dev"},
	}); err != nil {
		t.Fatalf("SavePolicy sa: %v", err)
	}

	gotBin = ""
	gotArgs = nil
	gotEnv = nil
	deps.execSubprocess = func(_ context.Context, bin string, args []string, env []string, _ io.Reader, _, _ io.Writer) int {
		gotBin = bin
		gotArgs = append([]string(nil), args...)
		gotEnv = append([]string(nil), env...)
		return 0
	}

	stdout.Reset()
	stderr.Reset()
	code = runWithDeps(
		[]string{"git-ssh", "--policy", policyPath, "-p", "22", "git@github.com"},
		strings.NewReader(""), &stdout, &stderr, deps,
	)
	if code != 0 {
		t.Fatalf("sa git-ssh failed (code %d): stderr=%q", code, stderr.String())
	}
	if len(gotArgs) != 5 || gotArgs[0] != "-o" || !strings.HasPrefix(gotArgs[1], "IdentityAgent=") {
		t.Fatalf("expected prepended -o IdentityAgent=..., got %v", gotArgs)
	}
	if runtime.GOOS == "windows" && !strings.HasPrefix(gotArgs[1], "IdentityAgent=//./pipe/agy-1pass-ssh-") {
		t.Fatalf("expected Windows //./pipe/ IdentityAgent arg, got %q", gotArgs[1])
	}
	if gotArgs[2] != "-p" || gotArgs[3] != "22" || gotArgs[4] != "git@github.com" {
		t.Fatalf("sa git-ssh did not preserve trailing ssh args: %v", gotArgs)
	}
	sock, ok := envHasKey(gotEnv, "SSH_AUTH_SOCK")
	if !ok || sock == "/existing/desktop/agent" || !strings.Contains(sock, "agy-1pass-ssh-") {
		t.Fatalf("expected ephemeral SSH_AUTH_SOCK override, got (%q, %v)", sock, ok)
	}
	if _, leaked := envHasKey(gotEnv, "OP_SERVICE_ACCOUNT_TOKEN"); leaked {
		t.Fatalf("OP_SERVICE_ACCOUNT_TOKEN leaked to child ssh env in SA mode")
	}
}

func TestCLI_GitSign_DesktopVerifyZeroCallsAndServiceAccountSign(t *testing.T) {
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "policy.json")
	kr := newMemKeyring()
	store := tokenstore.New(policyPath, kr)
	if err := store.Set("ops_valid_service_account_token_1234567890"); err != nil {
		t.Fatalf("store.Set: %v", err)
	}

	pubLine, _, privPEM := makeCLITestEd25519(t)
	if err := sshagent.SaveCache(sshagent.CachePath(policyPath), &sshagent.Cache{
		Version:   sshagent.CacheVersion,
		UpdatedAt: time.Now().UTC(),
		Entries: []sshagent.CacheEntry{{
			PublicKey:  pubLine,
			VaultID:    "v-dev",
			VaultTitle: "Dev",
			ItemID:     "i-1",
			ItemTitle:  "Signing Key",
			OpRef:      "op://v-dev/i-1/private key?ssh-format=openssh",
		}},
	}); err != nil {
		t.Fatalf("SaveCache: %v", err)
	}

	mockClient := &cliMockOpClient{
		resolvedSecrets: map[string]string{
			"op://v-dev/i-1/private key?ssh-format=openssh": privPEM,
		},
	}

	var gotBin string
	var gotArgs []string
	var gotEnv []string
	deps := cliDeps{
		keyring: kr,
		newOpClient: func(_ string, _ tokenstore.Keyring) opclient.Client {
			return mockClient
		},
		getenv: func(string) string { return "" },
		environ: func() []string {
			return []string{"OP_SERVICE_ACCOUNT_TOKEN=ops_secret", "SSH_AUTH_SOCK=/old/sock"}
		},
		findOPSSHSign: func() (string, error) { return "/fake/op-ssh-sign", nil },
		findKeygenBin: func() (string, error) { return "/fake/ssh-keygen", nil },
		execSubprocess: func(_ context.Context, bin string, args []string, env []string, _ io.Reader, _, _ io.Writer) int {
			gotBin = bin
			gotArgs = append([]string(nil), args...)
			gotEnv = append([]string(nil), env...)
			return 0
		},
	}

	// 1. Desktop mode delegates straight to op-ssh-sign!
	if err := policy.SavePolicy(policyPath, &policy.Policy{
		AuthMode:       "desktop",
		DefaultAccount: "Alice",
		AllowedVaults:  []string{"Dev"},
	}); err != nil {
		t.Fatalf("SavePolicy desktop: %v", err)
	}

	t.Setenv(policy.EnvPluginData, tmpDir)
	var stdout, stderr bytes.Buffer
	code := runWithDeps([]string{"-Y", "sign", "-n", "git", "-f", "key.pub", "msg.txt"}, strings.NewReader(""), &stdout, &stderr, deps)
	if code != 0 {
		t.Fatalf("desktop -Y sign failed (code %d): stderr=%q", code, stderr.String())
	}
	if gotBin != "/fake/op-ssh-sign" {
		t.Fatalf("expected desktop mode to delegate to op-ssh-sign, got %q", gotBin)
	}
	if strings.Join(gotArgs, " ") != "-Y sign -n git -f key.pub msg.txt" {
		t.Fatalf("unexpected desktop -Y sign args: %v", gotArgs)
	}
	if _, leaked := envHasKey(gotEnv, "OP_SERVICE_ACCOUNT_TOKEN"); leaked {
		t.Fatalf("OP_SERVICE_ACCOUNT_TOKEN leaked to op-ssh-sign")
	}

	// 2. Service-account mode: non-signing operations (-Y verify, -Y find-principals, -Y check-novalidate)
	// bypass the agent with ZERO 1Password calls!
	if err := policy.SavePolicy(policyPath, &policy.Policy{
		AuthMode:      "service-account",
		AllowedVaults: []string{"Dev"},
	}); err != nil {
		t.Fatalf("SavePolicy sa: %v", err)
	}

	for _, nonSignOp := range [][]string{
		{"-Y", "verify", "-f", "allowed_signers", "-I", "a@b.com", "-n", "git", "-s", "msg.sig"},
		{"-Y", "find-principals", "-f", "allowed_signers", "-s", "msg.sig"},
		{"-Y", "check-novalidate", "-n", "git", "-s", "msg.sig"},
	} {
		gotBin = ""
		gotArgs = nil
		gotEnv = nil
		stdout.Reset()
		stderr.Reset()
		code = runWithDeps(nonSignOp, strings.NewReader(""), &stdout, &stderr, deps)
		if code != 0 {
			t.Fatalf("sa %v failed (code %d): stderr=%q", nonSignOp, code, stderr.String())
		}
		if gotBin != "/fake/ssh-keygen" {
			t.Fatalf("expected /fake/ssh-keygen for %v, got %q", nonSignOp, gotBin)
		}
		if sock, _ := envHasKey(gotEnv, "SSH_AUTH_SOCK"); strings.Contains(sock, "agy-1pass-ssh-") {
			t.Fatalf("non-signing op %v MUST NOT start ephemeral agent, got SSH_AUTH_SOCK=%q", nonSignOp, sock)
		}
		if mockClient.listVaultsCalls != 0 || mockClient.discoverCalls != 0 || mockClient.resolveCalls != 0 {
			t.Fatalf("non-signing op %v must make 0 1Password API calls", nonSignOp)
		}
	}

	// 3. Service-account mode: `git-sign --policy <path> -Y sign ...` starts ephemeral agent + strips SA token!
	gotBin = ""
	gotArgs = nil
	gotEnv = nil
	stdout.Reset()
	stderr.Reset()
	code = runWithDeps([]string{"git-sign", "--policy", policyPath, "-Y", "sign", "-n", "git", "-f", "key.pub", "msg.txt"}, strings.NewReader(""), &stdout, &stderr, deps)
	if code != 0 {
		t.Fatalf("sa git-sign -Y sign failed (code %d): stderr=%q", code, stderr.String())
	}
	if gotBin != "/fake/ssh-keygen" {
		t.Fatalf("expected /fake/ssh-keygen, got %q", gotBin)
	}
	if strings.Join(gotArgs, " ") != "-Y sign -n git -f key.pub msg.txt" {
		t.Fatalf("unexpected sa git-sign args: %v", gotArgs)
	}
	sock, ok := envHasKey(gotEnv, "SSH_AUTH_SOCK")
	if !ok || !strings.Contains(sock, "agy-1pass-ssh-") {
		t.Fatalf("expected ephemeral SSH_AUTH_SOCK for -Y sign, got (%q, %v)", sock, ok)
	}
	if _, leaked := envHasKey(gotEnv, "OP_SERVICE_ACCOUNT_TOKEN"); leaked {
		t.Fatalf("OP_SERVICE_ACCOUNT_TOKEN leaked to ssh-keygen")
	}
}

func TestCLI_LiveWindowsTopLevelDashYSignAndVerify(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows OpenSSH live CLI test")
	}
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "policy.json")
	kr := newMemKeyring()
	if err := tokenstore.New(policyPath, kr).Set("ops_valid_service_account_token_1234567890"); err != nil {
		t.Fatalf("store.Set: %v", err)
	}
	if err := policy.SavePolicy(policyPath, &policy.Policy{
		AuthMode:      "service-account",
		AllowedVaults: []string{"Dev"},
	}); err != nil {
		t.Fatalf("SavePolicy: %v", err)
	}

	pubLine, _, privPEM := makeCLITestEd25519(t)
	const opRef = "op://v-dev/i-cli/private key?ssh-format=openssh"
	if err := sshagent.SaveCache(sshagent.CachePath(policyPath), &sshagent.Cache{
		Version:   sshagent.CacheVersion,
		UpdatedAt: time.Now().UTC(),
		Entries: []sshagent.CacheEntry{{
			PublicKey:  pubLine,
			VaultID:    "v-dev",
			VaultTitle: "Dev",
			ItemID:     "i-cli",
			ItemTitle:  "CLI Live Key",
			OpRef:      opRef,
		}},
	}); err != nil {
		t.Fatalf("SaveCache: %v", err)
	}

	mockClient := &cliMockOpClient{
		resolvedSecrets: map[string]string{opRef: privPEM},
	}

	t.Setenv(policy.EnvPluginData, tmpDir)
	deps := cliDeps{
		keyring: kr,
		newOpClient: func(_ string, _ tokenstore.Keyring) opclient.Client {
			return mockClient
		},
		getenv: func(string) string { return "" },
	}

	pubFile := filepath.Join(tmpDir, "key.pub")
	if err := os.WriteFile(pubFile, []byte(pubLine+"\n"), 0o600); err != nil {
		t.Fatalf("write pubFile: %v", err)
	}
	msgFile := filepath.Join(tmpDir, "commit.txt")
	msgBody := []byte("signed via top-level agy-1pass -Y sign\n")
	if err := os.WriteFile(msgFile, msgBody, 0o600); err != nil {
		t.Fatalf("write msgFile: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := runWithDeps([]string{"-Y", "sign", "-f", pubFile, "-n", "git", msgFile}, strings.NewReader(""), &stdout, &stderr, deps)
	if code != 0 {
		t.Fatalf("top-level agy-1pass -Y sign failed (code %d): stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if mockClient.resolveCalls != 1 {
		t.Fatalf("expected exactly 1 ResolveSecret call, got %d", mockClient.resolveCalls)
	}

	allowedSigners := filepath.Join(tmpDir, "allowed_signers")
	if err := os.WriteFile(allowedSigners, []byte("cli@example.com "+pubLine+"\n"), 0o600); err != nil {
		t.Fatalf("write allowed_signers: %v", err)
	}

	stdout.Reset()
	stderr.Reset()
	code = runWithDeps(
		[]string{"-Y", "verify", "-f", allowedSigners, "-I", "cli@example.com", "-n", "git", "-s", msgFile + ".sig"},
		bytes.NewReader(msgBody), &stdout, &stderr, deps,
	)
	if code != 0 {
		t.Fatalf("top-level agy-1pass -Y verify failed (code %d): stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if mockClient.resolveCalls != 1 {
		t.Fatalf("expected -Y verify to make 0 additional ResolveSecret calls, got total %d", mockClient.resolveCalls)
	}
}
