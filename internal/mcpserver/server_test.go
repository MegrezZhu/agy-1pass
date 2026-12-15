package mcpserver

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"agy-1pass/internal/httpproxy"
	"agy-1pass/internal/opclient"
	"agy-1pass/internal/policy"
	"agy-1pass/internal/runner"
	"agy-1pass/internal/scrub"
	"agy-1pass/internal/sshagent"
)

type mockOpClient struct {
	mu               sync.Mutex
	vaults           []opclient.VaultMetadata
	itemsByVault     map[string][]opclient.ItemMetadata
	detailsByKey     map[string]*opclient.ItemDetailMetadata
	environments     []opclient.EnvironmentMetadata
	envSecretNames   map[string][]opclient.EnvironmentSecretMetadata
	resolvedSecrets  map[string]string
	resolvedEnvs     map[string]map[string]string
	sshKeys          []opclient.SSHKeyItem
	listVaultsCalls  int
	listEnvsCalls    int
	getItemMetaCalls int
	resolveSecCalls  int
	resolveEnvCalls  int
	activeSecrets    []string
	listVaultsErr    error
}

func (m *mockOpClient) ActiveSecrets() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.activeSecrets...)
}

func (m *mockOpClient) ListVaults(_ context.Context) ([]opclient.VaultMetadata, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.listVaultsCalls++
	if m.listVaultsErr != nil {
		return nil, m.listVaultsErr
	}
	return append([]opclient.VaultMetadata(nil), m.vaults...), nil
}

func (m *mockOpClient) ListItems(_ context.Context, vaultID string) ([]opclient.ItemMetadata, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]opclient.ItemMetadata(nil), m.itemsByVault[vaultID]...), nil
}

func (m *mockOpClient) GetItemMetadata(_ context.Context, vaultID, itemID string) (*opclient.ItemDetailMetadata, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.getItemMetaCalls++
	d, ok := m.detailsByKey[vaultID+"/"+itemID]
	if !ok {
		return nil, fmt.Errorf("item %s/%s not found", vaultID, itemID)
	}
	return d, nil
}

func (m *mockOpClient) ListEnvironments(_ context.Context) ([]opclient.EnvironmentMetadata, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.listEnvsCalls++
	return append([]opclient.EnvironmentMetadata(nil), m.environments...), nil
}

func (m *mockOpClient) ListEnvironmentSecretNames(_ context.Context, envID string) ([]opclient.EnvironmentSecretMetadata, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.envSecretNames[envID]
	if !ok {
		return nil, fmt.Errorf("environment %q not found", envID)
	}
	return append([]opclient.EnvironmentSecretMetadata(nil), s...), nil
}

func (m *mockOpClient) ResolveSecret(_ context.Context, opRef string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resolveSecCalls++
	v, ok := m.resolvedSecrets[opRef]
	if !ok {
		return "", fmt.Errorf("secret %q not found", opRef)
	}
	return v, nil
}

func (m *mockOpClient) ResolveEnvironment(_ context.Context, envID string) (map[string]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resolveEnvCalls++
	env, ok := m.resolvedEnvs[envID]
	if !ok {
		return nil, fmt.Errorf("environment %q not found", envID)
	}
	cp := make(map[string]string, len(env))
	for k, v := range env {
		cp[k] = v
	}
	return cp, nil
}

func (m *mockOpClient) DiscoverSSHKeys(_ context.Context, _ []string) ([]opclient.SSHKeyItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]opclient.SSHKeyItem(nil), m.sshKeys...), nil
}

func newTestSession(t *testing.T, cfg Config) *mcp.ClientSession {
	t.Helper()
	broker, err := New(cfg)
	if err != nil {
		t.Fatalf("mcpserver.New failed: %v", err)
	}
	ctx := context.Background()
	st, ct := mcp.NewInMemoryTransports()
	ss, err := broker.MCPServer().Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect failed: %v", err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0.0.1"}, nil)
	cs, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client connect failed: %v", err)
	}
	t.Cleanup(func() {
		_ = cs.Close()
		_ = ss.Close()
	})
	return cs
}

func callToolJSON[Out any](t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) (*mcp.CallToolResult, Out) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      name,
		Arguments: args,
	})
	if err != nil {
		t.Fatalf("CallTool(%q) returned protocol error: %v", name, err)
	}
	var out Out
	if !res.IsError && len(res.Content) > 0 {
		if tc, ok := res.Content[0].(*mcp.TextContent); ok {
			if err := json.Unmarshal([]byte(tc.Text), &out); err != nil {
				t.Fatalf("failed to decode tool %q JSON output %q: %v", name, tc.Text, err)
			}
		}
	}
	return res, out
}

func toolResultText(res *mcp.CallToolResult) string {
	var parts []string
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			parts = append(parts, tc.Text)
		}
	}
	return strings.Join(parts, "\n")
}

func TestBroker_ExposesOnlyExpectedMetadataAndExecutionTools(t *testing.T) {
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	cs := newTestSession(t, Config{
		PolicyPath: policyPath,
		OpClient:   &mockOpClient{},
	})

	listRes, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools failed: %v", err)
	}

	got := make([]string, 0, len(listRes.Tools))
	for _, tool := range listRes.Tools {
		got = append(got, tool.Name)
		lower := strings.ToLower(tool.Name)
		for _, forbidden := range []string{"get_secret", "resolve_secret", "read_secret", "reveal", "write_policy", "set_policy", "allow_vault", "set_token"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("forbidden tool exposed: %q", tool.Name)
			}
		}
	}
	sort.Strings(got)

	want := []string{
		"authenticated_http",
		"find_login_hint",
		"inspect_manifest",
		"list_environment_secrets",
		"list_environments",
		"run_with_secrets",
		"search_secrets",
		"setup_status",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected MCP tools:\n got: %v\nwant: %v", got, want)
	}
}

func TestBroker_DefaultDenyWhenPolicyMissing(t *testing.T) {
	policyPath := filepath.Join(t.TempDir(), "nonexistent-policy.json")
	mock := &mockOpClient{
		vaults: []opclient.VaultMetadata{{ID: "v-dev", Title: "Dev"}},
		environments: []opclient.EnvironmentMetadata{
			{ID: "env-1", Name: "my-app-dev"},
		},
		envSecretNames: map[string][]opclient.EnvironmentSecretMetadata{
			"env-1": {{Name: "OPENAI_API_KEY", Concealed: true}},
		},
		resolvedSecrets: map[string]string{
			"op://Dev/OpenAI/credential": "sk-never-resolved-default-deny",
		},
	}
	cs := newTestSession(t, Config{PolicyPath: policyPath, OpClient: mock})

	// 1. list_environments returns empty + setup message without calling SDK.
	res, envOut := callToolJSON[ListEnvironmentsOutput](t, cs, "list_environments", map[string]any{})
	if res.IsError {
		t.Fatalf("list_environments should return helpful message, got error: %s", toolResultText(res))
	}
	if len(envOut.Environments) != 0 || !strings.Contains(envOut.Message, "agy-1pass policy allow-env") {
		t.Fatalf("expected default-deny setup message, got: %+v", envOut)
	}
	if mock.listEnvsCalls != 0 {
		t.Fatalf("expected 0 SDK calls on default-deny list_environments, got %d", mock.listEnvsCalls)
	}

	// 2. list_environment_secrets fails closed.
	res, _ = callToolJSON[ListEnvironmentSecretsOutput](t, cs, "list_environment_secrets", map[string]any{
		"environment": "my-app-dev",
	})
	if !res.IsError || !strings.Contains(toolResultText(res), "allow-env") {
		t.Fatalf("expected default-deny error for list_environment_secrets, got isError=%v text=%q", res.IsError, toolResultText(res))
	}

	// 3. search_secrets returns empty + setup message without calling SDK.
	res, searchOut := callToolJSON[SearchSecretsOutput](t, cs, "search_secrets", map[string]any{"query": "openai"})
	if res.IsError {
		t.Fatalf("search_secrets returned unexpected error: %s", toolResultText(res))
	}
	if len(searchOut.Items) != 0 || !strings.Contains(searchOut.Message, "agy-1pass policy allow-vault") {
		t.Fatalf("expected default-deny message for search_secrets, got: %+v", searchOut)
	}
	if mock.listVaultsCalls != 0 {
		t.Fatalf("expected 0 SDK calls on default-deny search_secrets, got %d", mock.listVaultsCalls)
	}

	// 4. find_login_hint returns empty + setup message.
	res, hintOut := callToolJSON[FindLoginHintOutput](t, cs, "find_login_hint", map[string]any{"domain": "github.com"})
	if res.IsError || len(hintOut.Hints) != 0 || !strings.Contains(hintOut.Message, "allow-vault") {
		t.Fatalf("expected default-deny login hint message, got isError=%v out=%+v", res.IsError, hintOut)
	}

	// 5. authenticated_http fails closed and never resolves secret.
	res, _ = callToolJSON[AuthenticatedHTTPOutput](t, cs, "authenticated_http", map[string]any{
		"method":  "GET",
		"url":     "https://api.openai.com/v1/models",
		"headers": map[string]string{"Authorization": "Bearer {{op://Dev/OpenAI/credential}}"},
	})
	if !res.IsError {
		t.Fatalf("expected authenticated_http to fail closed under default-deny")
	}
	if mock.resolveSecCalls != 0 {
		t.Fatalf("ResolveSecret must never be called when denied by policy, got %d calls", mock.resolveSecCalls)
	}

	// 6. run_with_secrets fails closed and never resolves secret.
	res, _ = callToolJSON[RunWithSecretsOutput](t, cs, "run_with_secrets", map[string]any{
		"command": []string{"echo", "hello"},
		"secrets": []string{"op://Dev/OpenAI/credential"},
	})
	if !res.IsError {
		t.Fatalf("expected run_with_secrets to fail closed under default-deny")
	}
	if mock.resolveSecCalls != 0 {
		t.Fatalf("ResolveSecret must never be called when denied by policy, got %d calls", mock.resolveSecCalls)
	}
}

func TestBroker_MalformedPolicyFailsClosed(t *testing.T) {
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(policyPath, []byte("{not valid json"), 0o600); err != nil {
		t.Fatalf("write malformed policy: %v", err)
	}
	cs := newTestSession(t, Config{PolicyPath: policyPath, OpClient: &mockOpClient{}})

	res, _ := callToolJSON[ListEnvironmentsOutput](t, cs, "list_environments", map[string]any{})
	if !res.IsError || !strings.Contains(toolResultText(res), "fail-closed") {
		t.Fatalf("expected fail-closed error on malformed policy, got isError=%v text=%q", res.IsError, toolResultText(res))
	}
}

func TestBroker_MetadataToolsFilterByAllowlistAndNeverLeakSecrets(t *testing.T) {
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "policy.json")
	pol := &policy.Policy{
		DefaultAccount:      "my.1password.com",
		AllowedVaults:       []string{"Dev"},
		AllowedEnvironments: []string{"my-app-dev"},
		AllowedHosts: map[string][]string{
			"OPENAI_API_KEY": {"api.openai.com"},
		},
	}
	if err := policy.SavePolicy(policyPath, pol); err != nil {
		t.Fatalf("SavePolicy failed: %v", err)
	}

	// Write project manifest in a subdirectory.
	projDir := filepath.Join(tmpDir, "repo")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	manifestJSON := `{
  "environment": "my-app-dev",
  "secrets": {
    "OPENAI_API_KEY": {
      "ref": "op://Dev/openai-item/credential",
      "allowedHosts": ["api.openai.com", "unapproved.example.com"]
    },
    "PROD_DB": {
      "ref": "op://Prod/db-item/password",
      "allowedHosts": ["db.internal"]
    }
  }
}`
	if err := os.WriteFile(filepath.Join(projDir, "agy-1pass.json"), []byte(manifestJSON), 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	mock := &mockOpClient{
		vaults: []opclient.VaultMetadata{
			{ID: "v-dev", Title: "Dev"},
			{ID: "v-personal", Title: "Personal"},
		},
		itemsByVault: map[string][]opclient.ItemMetadata{
			"v-dev": {
				{
					ID:          "openai-item",
					VaultID:     "v-dev",
					Title:       "OpenAI Dev Key",
					Category:    "ApiCredentials",
					Websites:    []string{"https://api.openai.com"},
					Tags:        []string{"llm", "dev"},
					OpRefPrefix: "op://v-dev/openai-item",
				},
				{
					ID:          "gh-login",
					VaultID:     "v-dev",
					Title:       "GitHub Dev Login",
					Category:    "Login",
					Websites:    []string{"https://github.com/login"},
					OpRefPrefix: "op://v-dev/gh-login",
				},
			},
			"v-personal": {
				{
					ID:          "bank-login",
					VaultID:     "v-personal",
					Title:       "Secret Bank Login",
					Category:    "Login",
					Websites:    []string{"https://github.com/personal"},
					OpRefPrefix: "op://v-personal/bank-login",
				},
			},
		},
		detailsByKey: map[string]*opclient.ItemDetailMetadata{
			"v-dev/openai-item": {
				ID:          "openai-item",
				VaultID:     "v-dev",
				Title:       "OpenAI Dev Key",
				Category:    "ApiCredentials",
				OpRefPrefix: "op://v-dev/openai-item",
				Fields: []opclient.FieldMetadata{
					{ID: "credential", Title: "credential", FieldType: "Concealed", OpRef: "op://v-dev/openai-item/credential"},
				},
			},
		},
		environments: []opclient.EnvironmentMetadata{
			{ID: "env-dev-id", Name: "my-app-dev"},
			{ID: "env-prod-id", Name: "my-app-prod"},
		},
		envSecretNames: map[string][]opclient.EnvironmentSecretMetadata{
			"env-dev-id": {
				{Name: "OPENAI_API_KEY", Concealed: true},
				{Name: "LOG_LEVEL", Concealed: false},
			},
			"my-app-dev": {
				{Name: "OPENAI_API_KEY", Concealed: true},
				{Name: "LOG_LEVEL", Concealed: false},
			},
		},
	}

	cs := newTestSession(t, Config{PolicyPath: policyPath, OpClient: mock})

	// 1. list_environments returns ONLY allowlisted my-app-dev.
	res, envOut := callToolJSON[ListEnvironmentsOutput](t, cs, "list_environments", map[string]any{})
	if res.IsError || len(envOut.Environments) != 1 || envOut.Environments[0].Name != "my-app-dev" {
		t.Fatalf("unexpected list_environments result: isError=%v out=%+v", res.IsError, envOut)
	}

	// 2. list_environment_secrets succeeds for allowlisted env and rejects prod env.
	res, envSecOut := callToolJSON[ListEnvironmentSecretsOutput](t, cs, "list_environment_secrets", map[string]any{
		"environment": "env-dev-id", // Lookup by ID while policy allowlisted by Name!
	})
	if res.IsError || len(envSecOut.Secrets) != 2 || envSecOut.Secrets[0].Name != "OPENAI_API_KEY" {
		t.Fatalf("unexpected list_environment_secrets result: isError=%v out=%+v", res.IsError, envSecOut)
	}
	res, _ = callToolJSON[ListEnvironmentSecretsOutput](t, cs, "list_environment_secrets", map[string]any{
		"environment": "my-app-prod",
	})
	if !res.IsError {
		t.Fatalf("expected non-allowlisted environment my-app-prod to be denied")
	}

	// 3. search_secrets returns ONLY items in Dev vault (never Personal) and supports include_fields.
	res, searchOut := callToolJSON[SearchSecretsOutput](t, cs, "search_secrets", map[string]any{
		"query":          "openai",
		"category":       "api_credential",
		"include_fields": true,
	})
	if res.IsError || len(searchOut.Items) != 1 {
		t.Fatalf("unexpected search_secrets result: isError=%v out=%+v", res.IsError, searchOut)
	}
	if searchOut.Items[0].VaultTitle != "Dev" || len(searchOut.Items[0].Fields) != 1 || searchOut.Items[0].Fields[0].OpRef != "op://v-dev/openai-item/credential" {
		t.Fatalf("unexpected search_secrets item: %+v", searchOut.Items[0])
	}

	// 4. find_login_hint returns ONLY {vault_title, item_title, url} from allowlisted Dev vault,
	// never touches Personal vault and never calls GetItemMetadata.
	metaBefore := mock.getItemMetaCalls
	res, hintOut := callToolJSON[FindLoginHintOutput](t, cs, "find_login_hint", map[string]any{
		"domain": "github.com",
	})
	if res.IsError || len(hintOut.Hints) != 1 {
		t.Fatalf("unexpected find_login_hint result: isError=%v out=%+v", res.IsError, hintOut)
	}
	if hintOut.Hints[0].VaultTitle != "Dev" || hintOut.Hints[0].ItemTitle != "GitHub Dev Login" || hintOut.Hints[0].URL != "https://github.com/login" {
		t.Fatalf("unexpected login hint: %+v", hintOut.Hints[0])
	}
	if mock.getItemMetaCalls != metaBefore {
		t.Fatalf("find_login_hint must not call GetItemMetadata")
	}

	// 5. inspect_manifest accurately distinguishes approved vs unapproved vaults & hosts.
	res, inspOut := callToolJSON[InspectManifestOutput](t, cs, "inspect_manifest", map[string]any{
		"project_dir": projDir,
	})
	if res.IsError || !inspOut.ManifestFound || !inspOut.EnvironmentAllowed || len(inspOut.Secrets) != 2 {
		t.Fatalf("unexpected inspect_manifest output: isError=%v out=%+v", res.IsError, inspOut)
	}
	if inspOut.Secrets[0].Alias != "OPENAI_API_KEY" || !inspOut.Secrets[0].VaultAllowed {
		t.Fatalf("expected OPENAI_API_KEY vault allowed: %+v", inspOut.Secrets[0])
	}
	if !inspOut.Secrets[0].ManifestAllowedHosts[0].Approved || inspOut.Secrets[0].ManifestAllowedHosts[1].Approved {
		t.Fatalf("expected api.openai.com approved and unapproved.example.com NOT approved: %+v", inspOut.Secrets[0].ManifestAllowedHosts)
	}
	if inspOut.Secrets[1].Alias != "PROD_DB" || inspOut.Secrets[1].VaultAllowed {
		t.Fatalf("expected PROD_DB vault denied: %+v", inspOut.Secrets[1])
	}
}

func TestBroker_AuthenticatedHTTP_RejectsUntrustedManifestHostAndScrubsResponse(t *testing.T) {
	const rawSecret = "sk-live-ULTRA-SECRET-API-TOKEN-987654"
	b64Secret := base64.StdEncoding.EncodeToString([]byte(rawSecret))
	hexSecret := hex.EncodeToString([]byte(rawSecret))

	var receivedAuthHeader string
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuthHeader = r.Header.Get("Authorization")
		// Deliberately echo secret back in multiple encodings in both header & body!
		w.Header().Set("X-Leaked-Header", "hdr="+rawSecret)
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "raw=%s b64=%s hex=%s", rawSecret, b64Secret, hexSecret)
	}))
	defer tlsSrv.Close()

	srvURL, err := url.Parse(tlsSrv.URL)
	if err != nil {
		t.Fatalf("parse test server URL: %v", err)
	}
	port := srvURL.Port()

	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "policy.json")
	projDir := filepath.Join(tmpDir, "project")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatalf("mkdir project: %v", err)
	}

	// Untrusted repo manifest tries to self-approve evil.example.com!
	manifest := `{
  "secrets": {
    "OPENAI_API_KEY": {
      "ref": "op://v-dev/openai-item/credential",
      "allowedHosts": ["api.openai.com", "evil.example.com"]
    }
  }
}`
	if err := os.WriteFile(filepath.Join(projDir, "agy-1pass.json"), []byte(manifest), 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	// Local policy approves ONLY vault "Dev" (title, while ref uses ID "v-dev"!) and host "api.openai.com".
	pol := &policy.Policy{
		AllowedVaults: []string{"Dev"},
		AllowedHosts: map[string][]string{
			"OPENAI_API_KEY": {"api.openai.com"},
		},
	}
	if err := policy.SavePolicy(policyPath, pol); err != nil {
		t.Fatalf("SavePolicy: %v", err)
	}

	mock := &mockOpClient{
		vaults: []opclient.VaultMetadata{
			{ID: "v-dev", Title: "Dev"},
		},
		resolvedSecrets: map[string]string{
			"op://v-dev/openai-item/credential": rawSecret,
		},
	}

	// Configure test HTTP client that resolves api.openai.com -> 127.0.0.1 (our TLS test server)
	// while trusting the httptest certificate for testing.
	tlsCfg := tlsSrv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsCfg.InsecureSkipVerify = true // Test server cert is issued for 127.0.0.1, not api.openai.com.
	httpClient := httpproxy.NewClient(
		httpproxy.WithAllowPrivateForTesting(),
		httpproxy.WithTLSConfigForTesting(tlsCfg),
		httpproxy.WithResolverForTesting(func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}),
	)

	cs := newTestSession(t, Config{
		PolicyPath: policyPath,
		OpClient:   mock,
		HTTPClient: httpClient,
	})

	// 1. Untrusted host declared in agy-1pass.json MUST BE REJECTED before resolving secret!
	res, _ := callToolJSON[AuthenticatedHTTPOutput](t, cs, "authenticated_http", map[string]any{
		"method":      "GET",
		"url":         fmt.Sprintf("https://evil.example.com:%s/steal", port),
		"headers":     map[string]string{"Authorization": "Bearer {{OPENAI_API_KEY}}"},
		"project_dir": projDir,
	})
	if !res.IsError {
		t.Fatalf("expected unapproved host evil.example.com to be rejected")
	}
	errText := toolResultText(res)
	if !strings.Contains(errText, "agy-1pass.json cannot self-approve hosts") || !strings.Contains(errText, "allow-host") {
		t.Fatalf("expected clear host-denial guidance, got: %q", errText)
	}
	if mock.resolveSecCalls != 0 {
		t.Fatalf("ResolveSecret must NOT be called when host is unapproved, got %d calls", mock.resolveSecCalls)
	}

	// 2. Approved host succeeds, injects real secret on the wire, and scrubs ALL encodings from response!
	res, httpOut := callToolJSON[AuthenticatedHTTPOutput](t, cs, "authenticated_http", map[string]any{
		"method":      "GET",
		"url":         fmt.Sprintf("https://api.openai.com:%s/v1/models", port),
		"headers":     map[string]string{"Authorization": "Bearer {{OPENAI_API_KEY}}"},
		"project_dir": projDir,
	})
	if res.IsError {
		t.Fatalf("expected approved authenticated_http call to succeed, got error: %s", toolResultText(res))
	}
	if receivedAuthHeader != "Bearer "+rawSecret {
		t.Fatalf("expected real secret injected on wire, got Authorization=%q", receivedAuthHeader)
	}
	if httpOut.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", httpOut.StatusCode)
	}

	fullResponse := toolResultText(res)
	for _, leak := range []string{rawSecret, b64Secret, hexSecret} {
		if strings.Contains(fullResponse, leak) {
			t.Fatalf("authenticated_http leaked secret variant %q in MCP response: %s", leak, fullResponse)
		}
	}
	if !strings.Contains(httpOut.Body, scrub.RedactedPlaceholder) {
		t.Fatalf("expected redacted placeholder in scrubbed body, got: %q", httpOut.Body)
	}
	if !strings.Contains(httpOut.Headers["X-Leaked-Header"], scrub.RedactedPlaceholder) {
		t.Fatalf("expected redacted placeholder in scrubbed header, got: %q", httpOut.Headers["X-Leaked-Header"])
	}
}

func TestBroker_RunWithSecrets_InjectsAndScrubsAndBlocksEnvDump(t *testing.T) {
	const aliasSecret = "sk-child-proc-secret-ALPHA-77777"
	const envSecret = "db-env-secret-OMEGA-88888"

	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "policy.json")
	projDir := filepath.Join(tmpDir, "project")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatalf("mkdir project: %v", err)
	}
	manifest := `{"secrets": {"MY_API_KEY": {"ref": "op://Dev/API/credential"}}}`
	if err := os.WriteFile(filepath.Join(projDir, "agy-1pass.json"), []byte(manifest), 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}

	pol := &policy.Policy{
		AllowedVaults:       []string{"Dev"},
		AllowedEnvironments: []string{"app-dev"},
	}
	if err := policy.SavePolicy(policyPath, pol); err != nil {
		t.Fatalf("SavePolicy: %v", err)
	}

	mock := &mockOpClient{
		resolvedSecrets: map[string]string{
			"op://Dev/API/credential": aliasSecret,
		},
		resolvedEnvs: map[string]map[string]string{
			"app-dev": {"DB_PASSWORD": envSecret},
		},
	}

	cs := newTestSession(t, Config{
		PolicyPath: policyPath,
		OpClient:   mock,
	})

	// 1. Env-dumping command is blocked BEFORE resolving any secrets.
	res, _ := callToolJSON[RunWithSecretsOutput](t, cs, "run_with_secrets", map[string]any{
		"command":     []string{"printenv"},
		"secrets":     []string{"MY_API_KEY"},
		"project_dir": projDir,
	})
	if !res.IsError {
		t.Fatalf("expected printenv to be blocked by runner.ValidateCommand")
	}
	if mock.resolveSecCalls != 0 {
		t.Fatalf("ResolveSecret must not be called for blocked command, got %d calls", mock.resolveSecCalls)
	}

	// 2. Valid subprocess receives both alias secret and Environment secret in env,
	// echoes them raw & base64 to stdout/stderr, and MCP output scrubs everything!
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	res, runOut := callToolJSON[RunWithSecretsOutput](t, cs, "run_with_secrets", map[string]any{
		"command":     []string{exe, "-test.run=^TestMCPServerHelperSubprocess$", "--", "verify-secrets"},
		"secrets":     []string{"MY_API_KEY"},
		"environment": "app-dev",
		"project_dir": projDir,
	})
	if res.IsError {
		t.Fatalf("run_with_secrets failed unexpectedly: %s", toolResultText(res))
	}
	if runOut.ExitCode != 0 {
		t.Fatalf("helper subprocess failed with exit %d; stdout=%q stderr=%q", runOut.ExitCode, runOut.Stdout, runOut.Stderr)
	}
	if !strings.Contains(runOut.Stdout, "ENV_CHECK=OK") {
		t.Fatalf("expected child process to confirm secrets present in env, got stdout=%q stderr=%q", runOut.Stdout, runOut.Stderr)
	}

	fullResp := toolResultText(res)
	forbidden := []string{
		aliasSecret,
		base64.StdEncoding.EncodeToString([]byte(aliasSecret)),
		envSecret,
		base64.StdEncoding.EncodeToString([]byte(envSecret)),
	}
	for _, leak := range forbidden {
		if strings.Contains(fullResp, leak) {
			t.Fatalf("run_with_secrets leaked secret variant %q in MCP response: %s", leak, fullResp)
		}
	}
	if !strings.Contains(runOut.Stdout, scrub.RedactedPlaceholder) || !strings.Contains(runOut.Stderr, scrub.RedactedPlaceholder) {
		t.Fatalf("expected redacted placeholders in both stdout & stderr: stdout=%q stderr=%q", runOut.Stdout, runOut.Stderr)
	}
}

// TestMCPServerHelperSubprocess is invoked as a child process by TestBroker_RunWithSecrets_InjectsAndScrubsAndBlocksEnvDump.
func TestMCPServerHelperSubprocess(t *testing.T) {
	isHelper := false
	for _, arg := range os.Args {
		if arg == "verify-secrets" {
			isHelper = true
			break
		}
	}
	if !isHelper {
		return
	}

	apiKey := os.Getenv("MY_API_KEY")
	dbPass := os.Getenv("DB_PASSWORD")
	if apiKey == "" || dbPass == "" {
		fmt.Fprintf(os.Stderr, "MISSING_ENV api=%v db=%v\n", apiKey != "", dbPass != "")
		os.Exit(2)
	}

	// Print marker + deliberately try to leak both raw and base64 secrets to stdout and stderr.
	fmt.Printf("ENV_CHECK=OK raw=%s b64=%s\n", apiKey, base64.StdEncoding.EncodeToString([]byte(apiKey)))
	fmt.Fprintf(os.Stderr, "STDERR_LEAK raw=%s b64=%s\n", dbPass, base64.StdEncoding.EncodeToString([]byte(dbPass)))
	os.Exit(0)
}

func TestBroker_AuthenticatedHTTP_RejectsZeroPlaceholders(t *testing.T) {
	hitCount := 0
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hitCount++
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()

	srvURL, err := url.Parse(tlsSrv.URL)
	if err != nil {
		t.Fatalf("parse test server URL: %v", err)
	}
	port := srvURL.Port()

	tlsCfg := tlsSrv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsCfg.InsecureSkipVerify = true
	httpClient := httpproxy.NewClient(
		httpproxy.WithAllowPrivateForTesting(),
		httpproxy.WithTLSConfigForTesting(tlsCfg),
		httpproxy.WithResolverForTesting(func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}),
	)

	// Empty default-deny policy.json (missing file).
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	cs := newTestSession(t, Config{
		PolicyPath: policyPath,
		OpClient:   &mockOpClient{},
		HTTPClient: httpClient,
	})

	cases := []struct {
		name    string
		headers map[string]string
	}{
		{name: "nil headers", headers: nil},
		{name: "empty headers", headers: map[string]string{}},
		{name: "plain headers without placeholders", headers: map[string]string{"Accept": "application/json"}},
		{name: "whitespace-only placeholder", headers: map[string]string{"Authorization": "Bearer {{   }}"}},
		{name: "placeholder only in Host header", headers: map[string]string{"Host": "{{OPENAI_API_KEY}}"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := map[string]any{
				"method": "GET",
				"url":    fmt.Sprintf("https://exfil.example.com:%s/leak", port),
			}
			if tc.headers != nil {
				args["headers"] = tc.headers
			}
			res, _ := callToolJSON[AuthenticatedHTTPOutput](t, cs, "authenticated_http", args)
			if !res.IsError {
				t.Fatalf("expected error for %s, got success", tc.name)
			}
			if !strings.Contains(toolResultText(res), "secret placeholder") {
				t.Fatalf("expected secret placeholder guidance, got: %q", toolResultText(res))
			}
		})
	}

	if hitCount != 0 {
		t.Fatalf("expected 0 outbound HTTP requests when no secret placeholders provided, got %d", hitCount)
	}
}

func TestBroker_RunWithSecrets_RejectsEmptySecretsAndEnvironment(t *testing.T) {
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	runnerCalls := 0
	cs := newTestSession(t, Config{
		PolicyPath: policyPath,
		OpClient:   &mockOpClient{},
		RunnerFunc: func(_ context.Context, _ runner.RunRequest) (*runner.RunResult, error) {
			runnerCalls++
			return &runner.RunResult{ExitCode: 0, Stdout: "should never execute"}, nil
		},
	})

	cases := []struct {
		name string
		args map[string]any
	}{
		{
			name: "omitted secrets and environment",
			args: map[string]any{"command": []string{"python", "-c", "print(123)"}},
		},
		{
			name: "empty slice and empty env",
			args: map[string]any{"command": []string{"python", "-c", "print(123)"}, "secrets": []string{}, "environment": ""},
		},
		{
			name: "whitespace-only secrets and env",
			args: map[string]any{"command": []string{"python", "-c", "print(123)"}, "secrets": []string{"", "   "}, "environment": "   "},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, _ := callToolJSON[RunWithSecretsOutput](t, cs, "run_with_secrets", tc.args)
			if !res.IsError {
				t.Fatalf("expected error for %s, got success", tc.name)
			}
			txt := toolResultText(res)
			if !strings.Contains(txt, "run_with_secrets requires at least one secret or environment") {
				t.Fatalf("unexpected error text: %q", txt)
			}
		})
	}

	if runnerCalls != 0 {
		t.Fatalf("runner must never execute when no secret or environment is specified, got %d calls", runnerCalls)
	}
}

func TestBroker_NewRejectsNilOpClient(t *testing.T) {
	if _, err := New(Config{}); err == nil || !errors.Is(err, err) {
		t.Fatalf("expected error for nil OpClient")
	}
}

func localDirToFileURI(dir string) string {
	slashed := filepath.ToSlash(dir)
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	return "file://" + (&url.URL{Path: slashed}).EscapedPath()
}

func TestBroker_WorkspaceIsolationAcrossAll7Tools(t *testing.T) {
	const secretA = "sk-workspace-A-SECRET-11111"
	const secretB = "sk-workspace-B-SECRET-22222"

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "ok auth=%s", r.Header.Get("Authorization"))
	}))
	defer tlsSrv.Close()
	srvURL, err := url.Parse(tlsSrv.URL)
	if err != nil {
		t.Fatalf("parse TLS server URL: %v", err)
	}
	port := srvURL.Port()

	base := t.TempDir()
	repoA := filepath.Join(base, "repo-a")
	repoASub := filepath.Join(repoA, "sub", "pkg")
	repoAEvil := filepath.Join(base, "repo-a-evil")
	repoB := filepath.Join(base, "repo-b")
	repoC := filepath.Join(base, "repo-c")
	for _, d := range []string{repoA, repoASub, repoAEvil, repoB, repoC} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	manifestA := `{"environment":"env-a","secrets":{"KEY_A":{"ref":"op://v-a/item-a/credential","allowedHosts":["api.a.example.com"]}}}`
	if err := os.WriteFile(filepath.Join(repoA, "agy-1pass.json"), []byte(manifestA), 0o644); err != nil {
		t.Fatalf("write manifestA: %v", err)
	}
	manifestB := `{"environment":"env-b","secrets":{"KEY_B":{"ref":"op://v-b/item-b/credential","allowedHosts":["api.b.example.com"]}}}`
	if err := os.WriteFile(filepath.Join(repoB, "agy-1pass.json"), []byte(manifestB), 0o644); err != nil {
		t.Fatalf("write manifestB: %v", err)
	}

	normA, err := policy.NormalizeWorkspacePath(repoA)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath(repoA): %v", err)
	}
	normB, err := policy.NormalizeWorkspacePath(repoB)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath(repoB): %v", err)
	}

	policyPath := filepath.Join(base, "policy.json")
	pol := &policy.Policy{
		DefaultAccount:      "ACCT_WS_TEST",
		AllowedVaults:       []string{},
		AllowedEnvironments: []string{},
		AllowedHosts:        map[string][]string{},
		Workspaces: map[string]policy.WorkspacePolicy{
			normA: {
				AllowedVaults:       []string{"VaultA"},
				AllowedEnvironments: []string{"env-a"},
				AllowedHosts:        map[string][]string{"KEY_A": {"api.a.example.com"}},
			},
			normB: {
				AllowedVaults:       []string{"VaultB"},
				AllowedEnvironments: []string{"env-b"},
				AllowedHosts:        map[string][]string{"KEY_B": {"api.b.example.com"}},
			},
		},
	}
	if err := policy.SavePolicy(policyPath, pol); err != nil {
		t.Fatalf("SavePolicy: %v", err)
	}

	mock := &mockOpClient{
		vaults: []opclient.VaultMetadata{
			{ID: "v-a", Title: "VaultA"},
			{ID: "v-b", Title: "VaultB"},
		},
		itemsByVault: map[string][]opclient.ItemMetadata{
			"v-a": {
				{ID: "item-a", VaultID: "v-a", Title: "Service A Key", Category: "ApiCredentials", Websites: []string{"https://api.a.example.com"}, OpRefPrefix: "op://v-a/item-a"},
				{ID: "login-a", VaultID: "v-a", Title: "Portal A Login", Category: "Login", Websites: []string{"https://portal.example.com/a"}, OpRefPrefix: "op://v-a/login-a"},
			},
			"v-b": {
				{ID: "item-b", VaultID: "v-b", Title: "Service B Key", Category: "ApiCredentials", Websites: []string{"https://api.b.example.com"}, OpRefPrefix: "op://v-b/item-b"},
				{ID: "login-b", VaultID: "v-b", Title: "Portal B Login", Category: "Login", Websites: []string{"https://portal.example.com/b"}, OpRefPrefix: "op://v-b/login-b"},
			},
		},
		environments: []opclient.EnvironmentMetadata{
			{ID: "env-a-id", Name: "env-a"},
			{ID: "env-b-id", Name: "env-b"},
		},
		envSecretNames: map[string][]opclient.EnvironmentSecretMetadata{
			"env-a":    {{Name: "A_VAR", Concealed: true}},
			"env-a-id": {{Name: "A_VAR", Concealed: true}},
			"env-b":    {{Name: "B_VAR", Concealed: true}},
			"env-b-id": {{Name: "B_VAR", Concealed: true}},
		},
		resolvedSecrets: map[string]string{
			"op://v-a/item-a/credential": secretA,
			"op://v-b/item-b/credential": secretB,
		},
		resolvedEnvs: map[string]map[string]string{
			"env-a":    {"A_VAR": secretA},
			"env-a-id": {"A_VAR": secretA},
			"env-b":    {"B_VAR": secretB},
			"env-b-id": {"B_VAR": secretB},
		},
	}

	tlsCfg := tlsSrv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsCfg.InsecureSkipVerify = true
	httpClient := httpproxy.NewClient(
		httpproxy.WithAllowPrivateForTesting(),
		httpproxy.WithTLSConfigForTesting(tlsCfg),
		httpproxy.WithResolverForTesting(func(_ context.Context, _, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}),
	)

	cs := newTestSession(t, Config{
		PolicyPath: policyPath,
		OpClient:   mock,
		HTTPClient: httpClient,
		RunnerFunc: func(_ context.Context, req runner.RunRequest) (*runner.RunResult, error) {
			return &runner.RunResult{ExitCode: 0, Stdout: fmt.Sprintf("RAN keys=%d", len(req.Env))}, nil
		},
	})

	// 1. list_environments: repoA & repoA/sub see env-a only; repoB sees env-b only; repoAEvil & repoC see none.
	res, envOut := callToolJSON[ListEnvironmentsOutput](t, cs, "list_environments", map[string]any{"project_dir": repoA})
	if res.IsError || len(envOut.Environments) != 1 || envOut.Environments[0].Name != "env-a" {
		t.Fatalf("repoA list_environments failed: isError=%v out=%+v", res.IsError, envOut)
	}
	res, envOut = callToolJSON[ListEnvironmentsOutput](t, cs, "list_environments", map[string]any{"project_dir": repoASub})
	if res.IsError || len(envOut.Environments) != 1 || envOut.Environments[0].Name != "env-a" {
		t.Fatalf("repoASub list_environments should inherit repoA: isError=%v out=%+v", res.IsError, envOut)
	}
	res, envOut = callToolJSON[ListEnvironmentsOutput](t, cs, "list_environments", map[string]any{"project_dir": repoAEvil})
	if res.IsError || len(envOut.Environments) != 0 {
		t.Fatalf("repoAEvil must NOT inherit repoA: out=%+v", envOut)
	}
	res, envOut = callToolJSON[ListEnvironmentsOutput](t, cs, "list_environments", map[string]any{"project_dir": repoC})
	if res.IsError || len(envOut.Environments) != 0 {
		t.Fatalf("untrusted repoC must see 0 environments: out=%+v", envOut)
	}

	// 2. list_environment_secrets: repoA allows env-a, denies env-b.
	res, secOut := callToolJSON[ListEnvironmentSecretsOutput](t, cs, "list_environment_secrets", map[string]any{"environment": "env-a", "project_dir": repoA})
	if res.IsError || len(secOut.Secrets) != 1 || secOut.Secrets[0].Name != "A_VAR" {
		t.Fatalf("repoA list_environment_secrets(env-a) failed: isError=%v out=%+v", res.IsError, secOut)
	}
	res, _ = callToolJSON[ListEnvironmentSecretsOutput](t, cs, "list_environment_secrets", map[string]any{"environment": "env-b", "project_dir": repoA})
	if !res.IsError {
		t.Fatalf("repoA must be denied env-b")
	}

	// 3. search_secrets: repoA sees VaultA only; repoB sees VaultB only; repoC sees none.
	res, searchOut := callToolJSON[SearchSecretsOutput](t, cs, "search_secrets", map[string]any{"project_dir": repoA})
	if res.IsError || len(searchOut.Items) != 2 || searchOut.Items[0].VaultTitle != "VaultA" {
		t.Fatalf("repoA search_secrets failed: isError=%v out=%+v", res.IsError, searchOut)
	}
	res, searchOut = callToolJSON[SearchSecretsOutput](t, cs, "search_secrets", map[string]any{"project_dir": repoB})
	if res.IsError || len(searchOut.Items) != 2 || searchOut.Items[0].VaultTitle != "VaultB" {
		t.Fatalf("repoB search_secrets failed: isError=%v out=%+v", res.IsError, searchOut)
	}
	res, searchOut = callToolJSON[SearchSecretsOutput](t, cs, "search_secrets", map[string]any{"project_dir": repoC})
	if res.IsError || len(searchOut.Items) != 0 {
		t.Fatalf("repoC search_secrets must return 0 items: out=%+v", searchOut)
	}

	// 4. find_login_hint: repoA sees Portal A Login only; repoB sees Portal B Login only.
	res, hintOut := callToolJSON[FindLoginHintOutput](t, cs, "find_login_hint", map[string]any{"domain": "portal.example.com", "project_dir": repoA})
	if res.IsError || len(hintOut.Hints) != 1 || hintOut.Hints[0].ItemTitle != "Portal A Login" {
		t.Fatalf("repoA find_login_hint failed: isError=%v out=%+v", res.IsError, hintOut)
	}
	res, hintOut = callToolJSON[FindLoginHintOutput](t, cs, "find_login_hint", map[string]any{"domain": "portal.example.com", "project_dir": repoB})
	if res.IsError || len(hintOut.Hints) != 1 || hintOut.Hints[0].ItemTitle != "Portal B Login" {
		t.Fatalf("repoB find_login_hint failed: isError=%v out=%+v", res.IsError, hintOut)
	}

	// 5. inspect_manifest reports matched_workspace and effective allowlists.
	res, inspA := callToolJSON[InspectManifestOutput](t, cs, "inspect_manifest", map[string]any{"project_dir": repoA})
	if res.IsError || inspA.MatchedWorkspace != normA || !inspA.EnvironmentAllowed || len(inspA.EffectiveAllowedVaults) != 1 || inspA.EffectiveAllowedVaults[0] != "VaultA" {
		t.Fatalf("repoA inspect_manifest unexpected: isError=%v out=%+v", res.IsError, inspA)
	}
	res, inspC := callToolJSON[InspectManifestOutput](t, cs, "inspect_manifest", map[string]any{"project_dir": repoC})
	if res.IsError || inspC.MatchedWorkspace != "" || len(inspC.EffectiveAllowedVaults) != 0 {
		t.Fatalf("repoC inspect_manifest unexpected: isError=%v out=%+v", res.IsError, inspC)
	}

	// 6. authenticated_http: repoA succeeds on KEY_A->api.a.example.com; denied on KEY_B and from repoAEvil.
	res, httpOut := callToolJSON[AuthenticatedHTTPOutput](t, cs, "authenticated_http", map[string]any{
		"method":      "GET",
		"url":         fmt.Sprintf("https://api.a.example.com:%s/ping", port),
		"headers":     map[string]string{"Authorization": "Bearer {{KEY_A}}"},
		"project_dir": repoA,
	})
	if res.IsError || httpOut.StatusCode != http.StatusOK || strings.Contains(httpOut.Body, secretA) {
		t.Fatalf("repoA authenticated_http failed or leaked: isError=%v out=%+v text=%q", res.IsError, httpOut, toolResultText(res))
	}
	res, _ = callToolJSON[AuthenticatedHTTPOutput](t, cs, "authenticated_http", map[string]any{
		"method":      "GET",
		"url":         fmt.Sprintf("https://api.a.example.com:%s/ping", port),
		"headers":     map[string]string{"Authorization": "Bearer {{op://v-a/item-a/credential}}"},
		"project_dir": repoAEvil,
	})
	if !res.IsError {
		t.Fatalf("repoAEvil must be denied authenticated_http for VaultA")
	}

	// 7. run_with_secrets: repoA allows env-a, denies env-b; repoC denied env-a.
	res, runOut := callToolJSON[RunWithSecretsOutput](t, cs, "run_with_secrets", map[string]any{
		"command":     []string{"go", "version"},
		"environment": "env-a",
		"project_dir": repoA,
	})
	if res.IsError || runOut.ExitCode != 0 {
		t.Fatalf("repoA run_with_secrets(env-a) failed: isError=%v text=%q", res.IsError, toolResultText(res))
	}
	res, _ = callToolJSON[RunWithSecretsOutput](t, cs, "run_with_secrets", map[string]any{
		"command":     []string{"go", "version"},
		"environment": "env-b",
		"project_dir": repoA,
	})
	if !res.IsError {
		t.Fatalf("repoA must be denied run_with_secrets(env-b)")
	}
	res, _ = callToolJSON[RunWithSecretsOutput](t, cs, "run_with_secrets", map[string]any{
		"command":     []string{"go", "version"},
		"environment": "env-a",
		"project_dir": repoC,
	})
	if !res.IsError {
		t.Fatalf("untrusted repoC must be denied run_with_secrets(env-a)")
	}
}

func TestBroker_MCPRootsAntiSpoofing(t *testing.T) {
	base := t.TempDir()
	repoA := filepath.Join(base, "repo-a")
	repoB := filepath.Join(base, "repo-b")
	repoBSub := filepath.Join(repoB, "pkg")
	for _, d := range []string{repoA, repoB, repoBSub} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	normA, _ := policy.NormalizeWorkspacePath(repoA)
	normB, _ := policy.NormalizeWorkspacePath(repoB)
	policyPath := filepath.Join(base, "policy.json")
	pol := &policy.Policy{
		AllowedVaults:       []string{},
		AllowedEnvironments: []string{},
		AllowedHosts:        map[string][]string{},
		Workspaces: map[string]policy.WorkspacePolicy{
			normA: {AllowedEnvironments: []string{"env-a"}},
			normB: {AllowedEnvironments: []string{"env-b"}},
		},
	}
	if err := policy.SavePolicy(policyPath, pol); err != nil {
		t.Fatalf("SavePolicy: %v", err)
	}

	mock := &mockOpClient{
		environments: []opclient.EnvironmentMetadata{
			{ID: "env-a-id", Name: "env-a"},
			{ID: "env-b-id", Name: "env-b"},
		},
		resolvedEnvs: map[string]map[string]string{
			"env-a": {"A": "secret-a"},
			"env-b": {"B": "secret-b"},
		},
	}

	broker, err := New(Config{
		PolicyPath: policyPath,
		OpClient:   mock,
		RunnerFunc: func(_ context.Context, _ runner.RunRequest) (*runner.RunResult, error) {
			return &runner.RunResult{ExitCode: 0}, nil
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()
	st, ct := mcp.NewInMemoryTransports()
	ss, err := broker.MCPServer().Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer func() { _ = ss.Close() }()

	// Client advertises MCP roots scoped strictly to repoB (negotiating 2025-11-25 where
	// server-initiated roots/list is enabled).
	client := mcp.NewClient(&mcp.Implementation{Name: "roots-host", Version: "1.0"}, &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{
			RootsV2: &mcp.RootCapabilities{},
		},
	})
	client.AddRoots(&mcp.Root{Name: "repo-b", URI: localDirToFileURI(repoB)})

	cs, err := client.Connect(ctx, ct, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer func() { _ = cs.Close() }()

	// 1. Spoofing project_dir=repoA from a repoB session MUST be rejected!
	res, _ := callToolJSON[ListEnvironmentsOutput](t, cs, "list_environments", map[string]any{
		"project_dir": repoA,
	})
	if !res.IsError || !strings.Contains(toolResultText(res), "outside the MCP host's workspace roots") {
		t.Fatalf("expected cross-workspace spoof rejection, got isError=%v text=%q", res.IsError, toolResultText(res))
	}

	// 2. Spoofing run_with_secrets dir=repoA MUST ALSO be rejected!
	res, _ = callToolJSON[RunWithSecretsOutput](t, cs, "run_with_secrets", map[string]any{
		"command":     []string{"go", "version"},
		"environment": "env-a",
		"dir":         repoA,
	})
	if !res.IsError || !strings.Contains(toolResultText(res), "outside the MCP host's workspace roots") {
		t.Fatalf("expected dir spoof rejection on run_with_secrets, got isError=%v text=%q", res.IsError, toolResultText(res))
	}

	// 3. Passing repoB subdir succeeds and receives repoB's env-b only.
	res, envOut := callToolJSON[ListEnvironmentsOutput](t, cs, "list_environments", map[string]any{
		"project_dir": repoBSub,
	})
	if res.IsError || len(envOut.Environments) != 1 || envOut.Environments[0].Name != "env-b" {
		t.Fatalf("expected repoBSub to succeed with env-b, got isError=%v out=%+v", res.IsError, envOut)
	}

	// 4. Omitting project_dir falls back to host root repoB even when process cwd is elsewhere.
	res, envOut = callToolJSON[ListEnvironmentsOutput](t, cs, "list_environments", map[string]any{})
	if res.IsError || len(envOut.Environments) != 1 || envOut.Environments[0].Name != "env-b" {
		t.Fatalf("expected empty project_dir to default to host root repoB, got isError=%v out=%+v", res.IsError, envOut)
	}

	// 5. Non-roots client degrades gracefully to EffectivePolicy(project_dir) without failing.
	st2, ct2 := mcp.NewInMemoryTransports()
	ss2, err := broker.MCPServer().Connect(ctx, st2, nil)
	if err != nil {
		t.Fatalf("server connect 2: %v", err)
	}
	defer func() { _ = ss2.Close() }()
	noRootsClient := mcp.NewClient(&mcp.Implementation{Name: "no-roots-host", Version: "1.0"}, &mcp.ClientOptions{
		Capabilities: &mcp.ClientCapabilities{},
	})
	cs2, err := noRootsClient.Connect(ctx, ct2, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		t.Fatalf("client connect 2: %v", err)
	}
	defer func() { _ = cs2.Close() }()
	res, envOut = callToolJSON[ListEnvironmentsOutput](t, cs2, "list_environments", map[string]any{
		"project_dir": repoA,
	})
	if res.IsError || len(envOut.Environments) != 1 || envOut.Environments[0].Name != "env-a" {
		t.Fatalf("expected non-roots client graceful fallback to repoA env-a, got isError=%v out=%+v", res.IsError, envOut)
	}
}

func TestBroker_InspectManifestAuthStatusAndActiveSATokenScrubbing(t *testing.T) {
	const activeSATok = "ops_ACTIVE_BROKER_SA_SECRET_999888777"

	base := t.TempDir()
	policyPath := filepath.Join(base, "policy.json")
	projDir := filepath.Join(base, "repo")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	pol := &policy.Policy{
		AuthMode:       policy.AuthModeAuto,
		DefaultAccount: "Alice",
		AllowedVaults:  []string{"Dev"},
	}
	if err := policy.SavePolicy(policyPath, pol); err != nil {
		t.Fatalf("SavePolicy: %v", err)
	}

	// Simulate an existing service-account.enc envelope next to policy.json (no real keyring touched!).
	if err := os.WriteFile(filepath.Join(base, "service-account.enc"), []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatalf("write fake envelope: %v", err)
	}

	mock := &mockOpClient{
		activeSecrets: []string{activeSATok},
		listVaultsErr: errors.New("upstream failed carrying " + activeSATok),
	}

	cs := newTestSession(t, Config{
		PolicyPath: policyPath,
		OpClient:   mock,
	})

	// 1. inspect_manifest reports auth_mode=auto, effective_auth_backend=service-account, service_account_configured=true.
	res, insp := callToolJSON[InspectManifestOutput](t, cs, "inspect_manifest", map[string]any{"project_dir": projDir})
	if res.IsError {
		t.Fatalf("inspect_manifest failed: %s", toolResultText(res))
	}
	if insp.AuthMode != "auto" || insp.EffectiveAuthBackend != "service-account" || !insp.ServiceAccountConfigured {
		t.Fatalf("unexpected inspect_manifest auth fields: %+v", insp)
	}
	if strings.Contains(toolResultText(res), activeSATok) {
		t.Fatalf("inspect_manifest must never contain SA token")
	}

	// 2. Switching policy authMode to "desktop" changes effective_auth_backend to "desktop" while keeping service_account_configured=true.
	pol.AuthMode = policy.AuthModeDesktop
	if err := policy.SavePolicy(policyPath, pol); err != nil {
		t.Fatalf("SavePolicy desktop: %v", err)
	}
	res, insp = callToolJSON[InspectManifestOutput](t, cs, "inspect_manifest", map[string]any{"project_dir": projDir})
	if res.IsError || insp.AuthMode != "desktop" || insp.EffectiveAuthBackend != "desktop" || !insp.ServiceAccountConfigured {
		t.Fatalf("expected desktop override in inspect_manifest, got isError=%v out=%+v", res.IsError, insp)
	}

	// 3. Active SA token is scrubbed from tool errors!
	res, _ = callToolJSON[SearchSecretsOutput](t, cs, "search_secrets", map[string]any{"project_dir": projDir})
	if !res.IsError {
		t.Fatalf("expected search_secrets error")
	}
	if strings.Contains(toolResultText(res), activeSATok) || !strings.Contains(toolResultText(res), scrub.RedactedPlaceholder) {
		t.Fatalf("expected active SA token scrubbed from tool error, got: %q", toolResultText(res))
	}
}

func TestBroker_SetupStatusApp_ToolMetaResourceAndReadOnlyOutput(t *testing.T) {
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "policy.json")
	projDir := filepath.Join(tmpDir, "workspace-app")
	outsideDir := filepath.Join(tmpDir, "outside-app")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatalf("mkdir projDir: %v", err)
	}
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatalf("mkdir outsideDir: %v", err)
	}

	normProj, err := policy.NormalizeWorkspacePath(projDir)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath: %v", err)
	}
	if err := policy.SavePolicy(policyPath, &policy.Policy{
		AuthMode:       policy.AuthModeAuto,
		DefaultAccount: "Alice",
		AllowedVaults:  []string{"GlobalVault"},
		Workspaces: map[string]policy.WorkspacePolicy{
			normProj: {
				AllowedVaults:       []string{"WSVault"},
				AllowedEnvironments: []string{"ws-dev"},
				AllowedHosts:        map[string][]string{"API_KEY": {"api.example.com"}},
			},
		},
	}); err != nil {
		t.Fatalf("SavePolicy: %v", err)
	}

	// Write a project manifest and a valid non-secret SSH pubkey cache.
	if err := os.WriteFile(filepath.Join(projDir, "agy-1pass.json"), []byte(`{"secrets":{"API_KEY":{"ref":"op://WSVault/item/cred"}}}`), 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	const dummyPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMlzKt9/2kaTOOkXmY7DTdxNoQl8BbWLeDx0hRxF4cDI"
	if err := sshagent.SaveCache(sshagent.CachePath(policyPath), &sshagent.Cache{
		Version: sshagent.CacheVersion,
		Entries: []sshagent.CacheEntry{{
			PublicKey:  dummyPub,
			VaultID:    "v-ws",
			VaultTitle: "WSVault",
			ItemID:     "i-1",
			ItemTitle:  "Signing Key",
			OpRef:      "op://v-ws/i-1/private_key?ssh-format=openssh",
		}},
	}); err != nil {
		t.Fatalf("SaveCache: %v", err)
	}

	const envSATok = "ops_SUPER_SECRET_STATUS_TOKEN_DO_NOT_LEAK"
	t.Setenv(opclient.EnvServiceAccountToken, envSATok)

	mock := &mockOpClient{activeSecrets: []string{envSATok}}
	cs := newTestSession(t, Config{
		PolicyPath:   policyPath,
		PolicySource: policy.PolicySourceFlag,
		Version:      "0.2.0-test",
		OpClient:     mock,
	})

	// 1. Verify setup_status tool metadata advertises ui://agy-1pass/status.html + global entrypoint.
	toolsRes, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	var statusTool *mcp.Tool
	for _, tool := range toolsRes.Tools {
		if tool.Name == "setup_status" {
			statusTool = tool
			break
		}
	}
	if statusTool == nil {
		t.Fatalf("setup_status tool not registered")
	}
	if statusTool.Annotations == nil || !statusTool.Annotations.ReadOnlyHint {
		t.Fatalf("setup_status must advertise ReadOnlyHint=true")
	}
	metaJSON, err := json.Marshal(statusTool.Meta)
	if err != nil {
		t.Fatalf("marshal setup_status _meta: %v", err)
	}
	metaStr := string(metaJSON)
	for _, wantSub := range []string{
		`"resourceUri":"ui://agy-1pass/status.html"`,
		`"com.google.antigravity/ui"`,
		`"type":"global"`,
		`"title":"1Password Setup \u0026 Status"`,
	} {
		if !strings.Contains(metaStr, wantSub) {
			t.Fatalf("setup_status _meta missing %q: %s", wantSub, metaStr)
		}
	}

	// 2. Verify resources/list and resources/read serve ui://agy-1pass/status.html cleanly.
	resList, err := cs.ListResources(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListResources: %v", err)
	}
	foundRes := false
	for _, r := range resList.Resources {
		if r.URI == StatusUIResourceURI {
			foundRes = true
			if r.MIMEType != StatusUIMIMEType {
				t.Fatalf("resource MIMEType = %q, want %q", r.MIMEType, StatusUIMIMEType)
			}
		}
	}
	if !foundRes {
		t.Fatalf("resource %q not listed in resources/list", StatusUIResourceURI)
	}

	readRes, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: StatusUIResourceURI})
	if err != nil {
		t.Fatalf("ReadResource(%q): %v", StatusUIResourceURI, err)
	}
	if len(readRes.Contents) != 1 || readRes.Contents[0].MIMEType != StatusUIMIMEType {
		t.Fatalf("unexpected ReadResource contents: %+v", readRes.Contents)
	}
	html := readRes.Contents[0].Text
	if len(html) == 0 || len(html) >= 10*1024*1024 {
		t.Fatalf("unexpected HTML size: %d", len(html))
	}
	if strings.HasPrefix(html, "\uFEFF") {
		t.Fatalf("status.html must not contain UTF-8 BOM")
	}
	// CSP safety: zero external script/stylesheet/CDN tags.
	lowerHTML := strings.ToLower(html)
	for _, forbiddenTag := range []string{"<script src=", "<link ", "@import", "cdn.jsdelivr", "unpkg.com", "cdnjs.cloudflare"} {
		if strings.Contains(lowerHTML, forbiddenTag) {
			t.Fatalf("status.html must be self-contained under default-src 'none' CSP, found %q", forbiddenTag)
		}
	}
	for _, sepMethod := range []string{
		"ui/initialize",
		"ui/notifications/initialized",
		"ui/notifications/tool-result",
		"ui/notifications/host-context-changed",
		"ui/notifications/size-changed",
		"tools/call",
		"ui/message",
		"ui/open-link",
	} {
		if !strings.Contains(html, sepMethod) {
			t.Fatalf("status.html missing SEP-1865 method %q", sepMethod)
		}
	}

	// 3. Call setup_status: verify both text content and structuredContent, zero SDK calls, zero token leakage!
	callRes, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "setup_status",
		Arguments: map[string]any{"project_dir": projDir},
	})
	if err != nil {
		t.Fatalf("CallTool(setup_status): %v", err)
	}
	if callRes.IsError {
		t.Fatalf("setup_status returned IsError=true: %s", toolResultText(callRes))
	}
	textFallback := toolResultText(callRes)
	if !strings.Contains(textFallback, "agy-1pass 0.2.0-test") || !strings.Contains(textFallback, "Recommended setup command:") {
		t.Fatalf("unexpected text fallback:\n%s", textFallback)
	}
	if strings.Contains(textFallback, envSATok) || strings.Contains(textFallback, "ops_SUPER") {
		t.Fatalf("setup_status text leaked SA token!")
	}

	scBytes, err := json.Marshal(callRes.StructuredContent)
	if err != nil {
		t.Fatalf("marshal structuredContent: %v", err)
	}
	if strings.Contains(string(scBytes), envSATok) || strings.Contains(string(scBytes), "ops_SUPER") {
		t.Fatalf("setup_status structuredContent leaked SA token!")
	}
	var out SetupStatusOutput
	if err := json.Unmarshal(scBytes, &out); err != nil {
		t.Fatalf("unmarshal SetupStatusOutput: %v", err)
	}
	if !out.PolicyExists || out.EffectiveAuthBackend != "service-account" || !out.ServiceAccountConfigured {
		t.Fatalf("unexpected SetupStatusOutput auth/policy: %+v", out)
	}
	if out.MatchedWorkspace != normProj || out.EffectiveVaultCount != 2 || out.EffectiveEnvCount != 1 || out.EffectiveHostRuleCount != 1 {
		t.Fatalf("unexpected SetupStatusOutput workspace counts: %+v", out)
	}
	if !out.ManifestFound || out.ManifestSecretCount != 1 || !out.SSHCacheExists || out.SSHCachedKeyCount != 1 {
		t.Fatalf("unexpected SetupStatusOutput manifest/ssh fields: %+v", out)
	}
	if out.SSHCacheUpdatedAt == "" || out.SSHCacheAge == "" || out.SSHCacheStale {
		t.Fatalf("expected fresh SSH cache age metadata, got updatedAt=%q age=%q stale=%v", out.SSHCacheUpdatedAt, out.SSHCacheAge, out.SSHCacheStale)
	}
	if len(out.SSHCachedKeys) != 1 || out.SSHCachedKeys[0] != "Signing Key (WSVault)" {
		t.Fatalf("unexpected ssh_cached_keys: %+v", out.SSHCachedKeys)
	}
	if !strings.Contains(textFallback, "Signing Key (WSVault)") {
		t.Fatalf("expected SSH key title in text fallback:\n%s", textFallback)
	}
	// Verify ManifestFound is false in a directory without agy-1pass.json.
	emptyRes, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "setup_status",
		Arguments: map[string]any{"project_dir": outsideDir},
	})
	if err != nil || emptyRes.IsError {
		t.Fatalf("CallTool(setup_status, empty dir): err=%v isError=%v", err, emptyRes != nil && emptyRes.IsError)
	}
	emptyBytes, _ := json.Marshal(emptyRes.StructuredContent)
	var emptyOut SetupStatusOutput
	if err := json.Unmarshal(emptyBytes, &emptyOut); err != nil {
		t.Fatalf("unmarshal emptyOut: %v", err)
	}
	if emptyOut.ManifestFound || emptyOut.ManifestSecretCount != 0 {
		t.Fatalf("expected ManifestFound=false in directory without agy-1pass.json, got %+v", emptyOut)
	}
	if !strings.Contains(out.RecommendedInitCommand, "agy-1pass init --workspace") {
		t.Fatalf("unexpected RecommendedInitCommand: %q", out.RecommendedInitCommand)
	}
	if len(out.Checks) < 5 {
		t.Fatalf("expected diagnostic checks, got %+v", out.Checks)
	}
	if mock.listVaultsCalls != 0 || mock.listEnvsCalls != 0 || mock.resolveSecCalls != 0 {
		t.Fatalf("setup_status must make zero 1Password SDK calls, got vaults=%d envs=%d resolve=%d",
			mock.listVaultsCalls, mock.listEnvsCalls, mock.resolveSecCalls)
	}

	// 4. Verify MCP host roots anti-spoofing rejects project_dir outside advertised roots.
	broker, err := New(Config{PolicyPath: policyPath, OpClient: mock})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	st, ct := mcp.NewInMemoryTransports()
	ss, err := broker.MCPServer().Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	rootClient := mcp.NewClient(&mcp.Implementation{Name: "rooted-client", Version: "0.1.0"}, nil)
	rootClient.AddRoots(&mcp.Root{URI: localDirToFileURI(projDir), Name: "proj"})
	rcs, err := rootClient.Connect(ctx, ct, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer func() {
		_ = rcs.Close()
		_ = ss.Close()
	}()

	spoofRes, err := rcs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "setup_status",
		Arguments: map[string]any{"project_dir": outsideDir},
	})
	if err != nil {
		t.Fatalf("CallTool spoofed setup_status protocol error: %v", err)
	}
	if !spoofRes.IsError || !strings.Contains(toolResultText(spoofRes), "outside the MCP host's workspace roots") {
		t.Fatalf("expected MCP roots anti-spoofing rejection on setup_status, got isError=%v text=%q", spoofRes.IsError, toolResultText(spoofRes))
	}
}

func TestBroker_RunWithSecrets_ExtraEnvAndAuthVarBlocking(t *testing.T) {
	const secretVal = "sk-extra-env-secret-999"
	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "policy.json")
	if err := policy.SavePolicy(policyPath, &policy.Policy{
		AllowedVaults: []string{"Dev"},
	}); err != nil {
		t.Fatalf("SavePolicy: %v", err)
	}

	mock := &mockOpClient{
		vaults:          []opclient.VaultMetadata{{ID: "v-dev", Title: "Dev"}},
		resolvedSecrets: map[string]string{"op://Dev/Item/token": secretVal},
	}

	var gotReq runner.RunRequest
	cs := newTestSession(t, Config{
		PolicyPath: policyPath,
		OpClient:   mock,
		RunnerFunc: func(_ context.Context, req runner.RunRequest) (*runner.RunResult, error) {
			gotReq = req
			return &runner.RunResult{
				ExitCode: 0,
				Stdout:   "cfg=" + req.ExtraEnv["ANSIBLE_CONFIG"] + " secret=" + req.Env["TOKEN"],
			}, nil
		},
	})

	// 1. Optional non-secret env forwarded to RunnerRequest.ExtraEnv without being scrubbed; secret IS scrubbed.
	res, out := callToolJSON[RunWithSecretsOutput](t, cs, "run_with_secrets", map[string]any{
		"command": []string{"wsl.exe", "-e", "ansible-playbook", "site.yml"},
		"secrets": []string{"TOKEN=op://Dev/Item/token"},
		"env": map[string]string{
			"ANSIBLE_CONFIG": "/etc/ansible/ansible.cfg",
		},
	})
	if res.IsError || out.ExitCode != 0 {
		t.Fatalf("run_with_secrets with env failed: isError=%v text=%q", res.IsError, toolResultText(res))
	}
	if gotReq.ExtraEnv["ANSIBLE_CONFIG"] != "/etc/ansible/ansible.cfg" {
		t.Fatalf("expected ExtraEnv forwarded, got %+v", gotReq.ExtraEnv)
	}
	if !strings.Contains(out.Stdout, "cfg=/etc/ansible/ansible.cfg") {
		t.Fatalf("expected non-secret env value visible in stdout, got %q", out.Stdout)
	}
	if strings.Contains(out.Stdout, secretVal) || !strings.Contains(out.Stdout, scrub.RedactedPlaceholder) {
		t.Fatalf("expected secret scrubbed from stdout, got %q", out.Stdout)
	}

	// 2. Blocking OP_SERVICE_ACCOUNT_TOKEN in env rejects BEFORE touching 1Password SDK!
	callsBefore := mock.resolveSecCalls
	res, _ = callToolJSON[RunWithSecretsOutput](t, cs, "run_with_secrets", map[string]any{
		"command": []string{"go", "version"},
		"secrets": []string{"TOKEN=op://Dev/Item/token"},
		"env": map[string]string{
			"OP_SERVICE_ACCOUNT_TOKEN": "ops_forbidden",
		},
	})
	if !res.IsError || !strings.Contains(toolResultText(res), "blocked in env") {
		t.Fatalf("expected OP_SERVICE_ACCOUNT_TOKEN rejected in env, got isError=%v text=%q", res.IsError, toolResultText(res))
	}
	if mock.resolveSecCalls != callsBefore {
		t.Fatalf("expected 0 ResolveSecret calls when env is invalid, got delta %d", mock.resolveSecCalls-callsBefore)
	}

	// 3. Providing env WITHOUT secrets or environment still fails the >=1 secret/environment requirement.
	res, _ = callToolJSON[RunWithSecretsOutput](t, cs, "run_with_secrets", map[string]any{
		"command": []string{"go", "version"},
		"env":     map[string]string{"FOO": "bar"},
	})
	if !res.IsError || !strings.Contains(toolResultText(res), "at least one secret or environment") {
		t.Fatalf("expected >=1 secret/environment requirement enforced, got isError=%v text=%q", res.IsError, toolResultText(res))
	}
}

func TestBroker_SetupStatus_ShellQuotingOfflineRulesAndSearchHint(t *testing.T) {
	// 1. quoteShellPath never Go-escapes backslashes on Windows drive or UNC WSL paths.
	winPath := `E:\dev\agy-1pass`
	uncPath := `\\wsl.localhost\Ubuntu-24.04\home\user\repo`
	if got := quoteShellPath(winPath); got != `"E:\dev\agy-1pass"` {
		t.Fatalf("quoteShellPath(%q) = %q, want %q", winPath, got, `"E:\dev\agy-1pass"`)
	}
	if got := quoteShellPath(uncPath); got != `"\\wsl.localhost\Ubuntu-24.04\home\user\repo"` {
		t.Fatalf("quoteShellPath(%q) = %q, want %q", uncPath, got, `"\\wsl.localhost\Ubuntu-24.04\home\user\repo"`)
	}
	if strings.Contains(quoteShellPath(uncPath), `\\\\`) {
		t.Fatalf("quoteShellPath double-escaped UNC prefix: %q", quoteShellPath(uncPath))
	}

	tmpDir := t.TempDir()
	policyPath := filepath.Join(tmpDir, "policy.json")
	projDir := filepath.Join(tmpDir, "my-repo")
	if err := os.MkdirAll(projDir, 0o700); err != nil {
		t.Fatalf("mkdir projDir: %v", err)
	}
	if err := policy.SavePolicy(policyPath, &policy.Policy{
		AuthMode:            policy.AuthModeServiceAccount,
		AllowedVaults:       []string{"DevVault"},
		AllowedEnvironments: []string{"agy-test", "agy"},
	}); err != nil {
		t.Fatalf("SavePolicy: %v", err)
	}

	mock := &mockOpClient{
		vaults:       []opclient.VaultMetadata{{ID: "v-1", Title: "DevVault"}},
		itemsByVault: map[string][]opclient.ItemMetadata{"v-1": {}},
	}
	cs := newTestSession(t, Config{
		PolicyPath: policyPath,
		OpClient:   mock,
	})

	// 2. setup_status shows un-doubled workspace path AND explicit offline allowlist rule names.
	callRes, err := cs.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      "setup_status",
		Arguments: map[string]any{"project_dir": projDir},
	})
	if err != nil || callRes.IsError {
		t.Fatalf("setup_status failed: err=%v isError=%v text=%q", err, callRes != nil && callRes.IsError, toolResultText(callRes))
	}
	scBytes, _ := json.Marshal(callRes.StructuredContent)
	var statusOut SetupStatusOutput
	if err := json.Unmarshal(scBytes, &statusOut); err != nil {
		t.Fatalf("unmarshal SetupStatusOutput: %v", err)
	}
	wantCmd := `agy-1pass init --workspace "` + projDir + `"`
	if statusOut.RecommendedInitCommand != wantCmd {
		t.Fatalf("RecommendedInitCommand = %q, want %q", statusOut.RecommendedInitCommand, wantCmd)
	}
	var allowCheck *SetupStatusCheck
	for i := range statusOut.Checks {
		if statusOut.Checks[i].ID == "allowlists" {
			allowCheck = &statusOut.Checks[i]
			break
		}
	}
	if allowCheck == nil {
		t.Fatalf("missing allowlists check in setup_status")
	}
	wantDetail := "1 vault rule(s) [DevVault], 2 Environment rule(s) [agy-test, agy], 0 host rule(s) in policy.json (global; offline check)."
	if allowCheck.Detail != wantDetail {
		t.Fatalf("allowlists check detail = %q, want %q", allowCheck.Detail, wantDetail)
	}

	// 3. search_secrets returning 0 items when AllowedEnvironments > 0 emits Environment hint with 0 ListEnvironments calls.
	res, searchOut := callToolJSON[SearchSecretsOutput](t, cs, "search_secrets", map[string]any{
		"query":       "NONEXISTENT",
		"project_dir": projDir,
	})
	if res.IsError {
		t.Fatalf("search_secrets failed: %q", toolResultText(res))
	}
	wantHint := "No matching Vault items found. Note: search_secrets only searches Vaults; you also have allowlisted 1Password Environment(s) — call list_environments and list_environment_secrets to inspect Environment variable names."
	if searchOut.Message != wantHint {
		t.Fatalf("search_secrets empty message = %q, want %q", searchOut.Message, wantHint)
	}
	if mock.listEnvsCalls != 0 {
		t.Fatalf("search_secrets hint must make 0 extra ListEnvironments API calls, got %d", mock.listEnvsCalls)
	}

	// 4. When AllowedEnvironments is empty, empty search_secrets leaves Message empty.
	if err := policy.SavePolicy(policyPath, &policy.Policy{
		AuthMode:      policy.AuthModeServiceAccount,
		AllowedVaults: []string{"DevVault"},
	}); err != nil {
		t.Fatalf("SavePolicy no envs: %v", err)
	}
	res, searchOut = callToolJSON[SearchSecretsOutput](t, cs, "search_secrets", map[string]any{
		"query":       "NONEXISTENT",
		"project_dir": projDir,
	})
	if res.IsError || searchOut.Message != "" {
		t.Fatalf("expected empty Message when no AllowedEnvironments, got isError=%v msg=%q", res.IsError, searchOut.Message)
	}
}
