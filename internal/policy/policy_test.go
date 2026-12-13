package policy

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseOpRefValid(t *testing.T) {
	tests := []struct {
		raw  string
		want OpRef
	}{
		{
			raw: "op://Dev/OpenAI/credential",
			want: OpRef{
				Raw:   "op://Dev/OpenAI/credential",
				Vault: "Dev",
				Item:  "OpenAI",
				Field: "credential",
			},
		},
		{
			raw: "op://My Vault/Stripe API/API Keys/secret key",
			want: OpRef{
				Raw:     "op://My Vault/Stripe API/API Keys/secret key",
				Vault:   "My Vault",
				Item:    "Stripe API",
				Section: "API Keys",
				Field:   "secret key",
			},
		},
		{
			raw: "op://vault_123/item_456/one-time password?attribute=otp",
			want: OpRef{
				Raw:       "op://vault_123/item_456/one-time password?attribute=otp",
				Vault:     "vault_123",
				Item:      "item_456",
				Field:     "one-time password",
				Attribute: "otp",
			},
		},
		{
			raw: "op://v1/i1/sec1/fld1?attribute=otp",
			want: OpRef{
				Raw:       "op://v1/i1/sec1/fld1?attribute=otp",
				Vault:     "v1",
				Item:      "i1",
				Section:   "sec1",
				Field:     "fld1",
				Attribute: "otp",
			},
		},
	}

	for _, tc := range tests {
		got, err := ParseOpRef(tc.raw)
		if err != nil {
			t.Errorf("ParseOpRef(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseOpRef(%q) = %+v, want %+v", tc.raw, got, tc.want)
		}
	}
}

func TestParseOpRefInvalid(t *testing.T) {
	invalid := []string{
		"",
		"   ",
		"https://Dev/OpenAI/credential",
		"OP://Dev/OpenAI/credential",
		"op://",
		"op://Dev",
		"op://Dev/OpenAI",
		"op:///OpenAI/credential",
		"op://Dev//credential",
		"op://Dev/OpenAI/",
		"op://Dev/OpenAI/   ",
		"op://Dev/OpenAI/sec/field/extra",
		"op://Dev/../Other/credential",
		"op://../OpenAI/credential",
		"op://Dev/OpenAI/..",
		"op://Dev/./credential",
		`op://Dev/..\Other/credential`,
		"op://Dev/OpenAI/cred\nential",
		"op://Dev/OpenAI/cred\rential",
		"op://Dev/OpenAI/cred\x00ential",
		"op://Dev/OpenAI/cred\tential",
		" op://Dev/OpenAI/credential",
		"op://Dev/OpenAI/credential ",
		"op://Dev/OpenAI/cred?",
		"op://Dev/OpenAI/cred?attribute=",
		"op://Dev/OpenAI/cred?foo=bar",
		"op://Dev/OpenAI/cred?attribute=otp&foo=bar",
		"op://Dev/OpenAI/cred?attribute=otp?extra=1",
		"op://Dev/OpenAI/cred?attribute=../otp",
	}

	for _, raw := range invalid {
		if got, err := ParseOpRef(raw); err == nil {
			t.Errorf("ParseOpRef(%q) unexpectedly succeeded: %+v", raw, got)
		}
	}
}

func TestDefaultPolicyPath(t *testing.T) {
	customDir := t.TempDir()
	t.Setenv(EnvPluginData, customDir)
	got := DefaultPolicyPath()
	want := filepath.Join(customDir, "policy.json")
	if got != want {
		t.Errorf("DefaultPolicyPath with PLUGIN_DATA = %q, want %q", got, want)
	}

	t.Setenv(EnvPluginData, "")
	fallback := DefaultPolicyPath()
	if !strings.HasSuffix(fallback, filepath.Join("agy-1pass", "policy.json")) {
		t.Errorf("DefaultPolicyPath without PLUGIN_DATA = %q, expected suffix agy-1pass/policy.json", fallback)
	}
}

func TestResolvePolicyPathPrecedence(t *testing.T) {
	fakeHome := t.TempDir()
	fakeConfigDir := filepath.Join(t.TempDir(), "config")
	fakePluginData := filepath.Join(t.TempDir(), "plugin_data")
	explicitFile := filepath.Join(t.TempDir(), "custom-policy.json")

	// Create fake installed Antigravity global plugin directory.
	globalPluginDir := filepath.Join(fakeHome, ".gemini", "config", "plugins", "agy-1pass")
	if err := os.MkdirAll(globalPluginDir, 0o700); err != nil {
		t.Fatalf("mkdir global plugin dir: %v", err)
	}

	t.Run("1_explicit_flag_beats_everything", func(t *testing.T) {
		env := pathEnv{
			getenv:        func(k string) string { if k == EnvPluginData { return fakePluginData }; return "" },
			userHomeDir:   func() (string, error) { return fakeHome, nil },
			userConfigDir: func() (string, error) { return fakeConfigDir, nil },
			stat:          os.Stat,
		}
		got, src := resolvePolicyPathWith(explicitFile, env)
		if got != explicitFile || src != PolicySourceFlag {
			t.Fatalf("got (%q, %q), want (%q, %q)", got, src, explicitFile, PolicySourceFlag)
		}
	})

	t.Run("2_PLUGIN_DATA_beats_autodetect", func(t *testing.T) {
		env := pathEnv{
			getenv:        func(k string) string { if k == EnvPluginData { return fakePluginData }; return "" },
			userHomeDir:   func() (string, error) { return fakeHome, nil },
			userConfigDir: func() (string, error) { return fakeConfigDir, nil },
			stat:          os.Stat,
		}
		got, src := resolvePolicyPathWith("", env)
		want := filepath.Join(fakePluginData, "policy.json")
		if got != want || src != PolicySourcePluginData {
			t.Fatalf("got (%q, %q), want (%q, %q)", got, src, want, PolicySourcePluginData)
		}
	})

	t.Run("3_autodetect_antigravity_global_plugin", func(t *testing.T) {
		env := pathEnv{
			getenv:        func(string) string { return "" },
			userHomeDir:   func() (string, error) { return fakeHome, nil },
			userConfigDir: func() (string, error) { return fakeConfigDir, nil },
			stat:          os.Stat,
		}
		got, src := resolvePolicyPathWith("", env)
		want := filepath.Join(fakeHome, ".gemini", "antigravity", "plugin_data", "agy-1pass", "policy.json")
		if got != want || src != PolicySourceAutoDetected {
			t.Fatalf("got (%q, %q), want (%q, %q)", got, src, want, PolicySourceAutoDetected)
		}
	})

	t.Run("4_fallback_to_user_config_dir_when_global_plugin_missing", func(t *testing.T) {
		emptyHome := t.TempDir()
		env := pathEnv{
			getenv:        func(string) string { return "" },
			userHomeDir:   func() (string, error) { return emptyHome, nil },
			userConfigDir: func() (string, error) { return fakeConfigDir, nil },
			stat:          os.Stat,
		}
		got, src := resolvePolicyPathWith("", env)
		want := filepath.Join(fakeConfigDir, "agy-1pass", "policy.json")
		if got != want || src != PolicySourceUserConfig {
			t.Fatalf("got (%q, %q), want (%q, %q)", got, src, want, PolicySourceUserConfig)
		}
	})

	t.Run("4b_non_directory_plugin_entry_does_not_autodetect", func(t *testing.T) {
		fileHome := t.TempDir()
		parent := filepath.Join(fileHome, ".gemini", "config", "plugins")
		if err := os.MkdirAll(parent, 0o700); err != nil {
			t.Fatalf("mkdir parent: %v", err)
		}
		if err := os.WriteFile(filepath.Join(parent, "agy-1pass"), []byte("not a dir"), 0o600); err != nil {
			t.Fatalf("write file: %v", err)
		}
		env := pathEnv{
			getenv:        func(string) string { return "" },
			userHomeDir:   func() (string, error) { return fileHome, nil },
			userConfigDir: func() (string, error) { return fakeConfigDir, nil },
			stat:          os.Stat,
		}
		got, src := resolvePolicyPathWith("", env)
		want := filepath.Join(fakeConfigDir, "agy-1pass", "policy.json")
		if got != want || src != PolicySourceUserConfig {
			t.Fatalf("got (%q, %q), want (%q, %q)", got, src, want, PolicySourceUserConfig)
		}
	})
}

func TestLoadPolicyDefaultDenyAndFailClosed(t *testing.T) {
	dir := t.TempDir()

	// Missing file -> empty default-deny policy, nil error.
	missingPath := filepath.Join(dir, "does-not-exist.json")
	p, err := LoadPolicy(missingPath)
	if err != nil {
		t.Fatalf("LoadPolicy missing file returned error: %v", err)
	}
	if p == nil || p.AllowedHosts == nil {
		t.Fatalf("LoadPolicy missing file returned nil policy or nil AllowedHosts")
	}
	if p.IsVaultAllowed("v1", "Dev") || p.IsEnvironmentAllowed("e1", "dev") || p.IsHostAllowed("OPENAI_API_KEY", "api.openai.com") {
		t.Errorf("missing policy must be default-deny")
	}

	// Malformed JSON -> fail closed with error.
	badCases := map[string]string{
		"syntax_error.json":  `{"allowedVaults": ["Dev",}`,
		"empty.json":         ``,
		"null.json":          `null`,
		"array.json":         `[]`,
		"trailing.json":      `{"allowedVaults": []} trailing`,
		"bom.json":           "\xef\xbb\xbf{\"allowedVaults\": []}",
	}
	for name, content := range badCases {
		badPath := filepath.Join(dir, name)
		if err := os.WriteFile(badPath, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		if _, err := LoadPolicy(badPath); err == nil {
			t.Errorf("LoadPolicy(%s) should fail closed on malformed JSON", name)
		}
	}

	if _, err := LoadPolicy(""); err == nil {
		t.Errorf("LoadPolicy empty path should fail closed")
	}
}

func TestSaveAndLoadPolicyAtomicNoBOM(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "policy.json")

	orig := &Policy{
		DefaultAccount:      "my.1password.com",
		AllowedVaults:       []string{"Dev", "v_abc123"},
		AllowedEnvironments: []string{"my-app-dev"},
		AllowedHosts: map[string][]string{
			"OPENAI_API_KEY": {"api.openai.com"},
		},
	}

	if err := SavePolicy(path, orig); err != nil {
		t.Fatalf("SavePolicy initial: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read saved policy: %v", err)
	}
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		t.Errorf("SavePolicy wrote UTF-8 BOM")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat policy: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("policy permissions = %o, want 0600", info.Mode().Perm())
		}
	}

	// Overwrite existing file atomically.
	orig.AllowedVaults = append(orig.AllowedVaults, "Staging")
	if err := SavePolicy(path, orig); err != nil {
		t.Fatalf("SavePolicy overwrite: %v", err)
	}

	loaded, err := LoadPolicy(path)
	if err != nil {
		t.Fatalf("LoadPolicy after save: %v", err)
	}
	if loaded.DefaultAccount != "my.1password.com" || len(loaded.AllowedVaults) != 3 {
		t.Errorf("unexpected loaded policy: %+v", loaded)
	}
	if !loaded.IsHostAllowed("OPENAI_API_KEY", "api.openai.com") {
		t.Errorf("expected OPENAI_API_KEY -> api.openai.com allowed")
	}
}

func TestVaultAndEnvironmentAllowlists(t *testing.T) {
	var nilPolicy *Policy
	if nilPolicy.IsVaultAllowed("id1", "Dev") {
		t.Errorf("nil policy must deny vaults")
	}
	if nilPolicy.IsEnvironmentAllowed("env1", "dev") {
		t.Errorf("nil policy must deny environments")
	}

	p := &Policy{
		AllowedVaults:       []string{"v_ID123", "Engineering Dev", "*"},
		AllowedEnvironments: []string{"env_XYZ", "my-app-dev", "*"},
	}

	// Vault ID: exact case-sensitive match.
	if !p.IsVaultAllowed("v_ID123", "OtherTitle") {
		t.Errorf("exact vault ID should match")
	}
	if p.IsVaultAllowed("v_id123", "OtherTitle") {
		t.Errorf("vault ID must be matched case-sensitively")
	}
	// Vault title: case-insensitive match.
	if !p.IsVaultAllowed("unknown_id", "engineering dev") {
		t.Errorf("vault title should match case-insensitively")
	}
	// Wildcard "*" must NEVER authorize arbitrary vaults.
	if p.IsVaultAllowed("prod_id", "Production") {
		t.Errorf("wildcard * in AllowedVaults must not authorize arbitrary vault")
	}
	if p.IsVaultAllowed("", "") {
		t.Errorf("empty vault ID and title must be denied")
	}

	// Environment ID exact, name case-insensitive, wildcard rejected.
	if !p.IsEnvironmentAllowed("env_XYZ", "Other") {
		t.Errorf("exact env ID should match")
	}
	if p.IsEnvironmentAllowed("env_xyz", "Other") {
		t.Errorf("env ID must match case-sensitively")
	}
	if !p.IsEnvironmentAllowed("other_id", "MY-APP-DEV") {
		t.Errorf("env name should match case-insensitively")
	}
	if p.IsEnvironmentAllowed("prod_env", "Production") {
		t.Errorf("wildcard * in AllowedEnvironments must not authorize arbitrary environment")
	}
}

func TestIsHostAllowedAndSubdomainEdgeCases(t *testing.T) {
	p := &Policy{
		AllowedHosts: map[string][]string{
			"OPENAI_API_KEY": {"api.openai.com"},
			"WILDCARD_SUB":   {"*.example.com"},
			"BAD_WILDCARDS":  {"*", "*.", "*.com", "*.*.example.com", "api.*.example.com"},
		},
	}

	tests := []struct {
		key  string
		host string
		want bool
	}{
		// Exact match & normalization.
		{"OPENAI_API_KEY", "api.openai.com", true},
		{"OPENAI_API_KEY", "API.OPENAI.COM", true},
		{"OPENAI_API_KEY", "api.openai.com:443", true},
		{"OPENAI_API_KEY", "api.openai.com.", true},
		{"OPENAI_API_KEY", "API.OPENAI.COM.:443", true},
		{"OPENAI_API_KEY", "sub.api.openai.com", false},
		{"OPENAI_API_KEY", "evil-api.openai.com", false},
		{"OPENAI_API_KEY", "api.openai.com..", false},
		{"OPENAI_API_KEY", "", false},
		{"UNKNOWN_KEY", "api.openai.com", false},

		// Strict subdomain pattern "*.example.com".
		{"WILDCARD_SUB", "sub.example.com", true},
		{"WILDCARD_SUB", "API.EXAMPLE.COM:443", true},
		{"WILDCARD_SUB", "sub.example.com.", true},
		{"WILDCARD_SUB", "example.com", false},
		{"WILDCARD_SUB", "evil-example.com", false},
		{"WILDCARD_SUB", "a.b.example.com", false},
		{"WILDCARD_SUB", ".example.com", false},
		{"WILDCARD_SUB", "..example.com", false},

		// Blanket & malformed wildcards must NEVER match.
		{"BAD_WILDCARDS", "api.openai.com", false},
		{"BAD_WILDCARDS", "example.com", false},
		{"BAD_WILDCARDS", "sub.example.com", false},
		{"BAD_WILDCARDS", "api.foo.example.com", false},
	}

	for _, tc := range tests {
		if got := p.IsHostAllowed(tc.key, tc.host); got != tc.want {
			t.Errorf("IsHostAllowed(%q, %q) = %v, want %v", tc.key, tc.host, got, tc.want)
		}
	}
}

func TestLoadManifestMergeAndFailClosed(t *testing.T) {
	// Missing files -> empty initialized manifest.
	emptyDir := t.TempDir()
	m, err := LoadManifest(emptyDir)
	if err != nil {
		t.Fatalf("LoadManifest empty dir: %v", err)
	}
	if m == nil || m.Secrets == nil || len(m.Secrets) != 0 {
		t.Fatalf("unexpected empty manifest: %+v", m)
	}

	// Base + local override merge.
	dir := t.TempDir()
	baseJSON := `{
  "environment": "base-env",
  "secrets": {
    "OPENAI_API_KEY": {
      "ref": "op://Dev/OpenAI/credential",
      "allowedHosts": ["api.openai.com"]
    },
    "STRIPE_KEY": {
      "ref": "op://Dev/Stripe/key",
      "allowedHosts": ["api.stripe.com"]
    }
  }
}`
	localJSON := `{
  "environment": "local-env",
  "secrets": {
    "OPENAI_API_KEY": {
      "ref": "op://Personal/OpenAI/credential",
      "allowedHosts": ["api.openai.com"]
    },
    "LOCAL_ONLY": {
      "ref": "op://Personal/Local/token"
    }
  }
}`
	if err := os.WriteFile(filepath.Join(dir, "agy-1pass.json"), []byte(baseJSON), 0o600); err != nil {
		t.Fatalf("write base manifest: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "agy-1pass.local.json"), []byte(localJSON), 0o600); err != nil {
		t.Fatalf("write local manifest: %v", err)
	}

	merged, err := LoadManifest(dir)
	if err != nil {
		t.Fatalf("LoadManifest merged: %v", err)
	}
	if merged.Environment != "local-env" {
		t.Errorf("Environment = %q, want local-env", merged.Environment)
	}
	if merged.Secrets["OPENAI_API_KEY"].Ref != "op://Personal/OpenAI/credential" {
		t.Errorf("OPENAI_API_KEY ref not overridden: %+v", merged.Secrets["OPENAI_API_KEY"])
	}
	if merged.Secrets["STRIPE_KEY"].Ref != "op://Dev/Stripe/key" {
		t.Errorf("STRIPE_KEY ref lost during merge: %+v", merged.Secrets["STRIPE_KEY"])
	}
	if merged.Secrets["LOCAL_ONLY"].Ref != "op://Personal/Local/token" {
		t.Errorf("LOCAL_ONLY missing: %+v", merged.Secrets["LOCAL_ONLY"])
	}

	// Malformed local override fails closed.
	if err := os.WriteFile(filepath.Join(dir, "agy-1pass.local.json"), []byte(`{bad`), 0o600); err != nil {
		t.Fatalf("write malformed local: %v", err)
	}
	if _, err := LoadManifest(dir); err == nil {
		t.Errorf("expected error on malformed agy-1pass.local.json")
	}
}

func TestResolveBindingAndUntrustedManifestCannotApproveHosts(t *testing.T) {
	manifest := &ProjectManifest{
		Secrets: map[string]SecretBinding{
			"OPENAI_API_KEY": {
				Ref:          "op://Dev/OpenAI/credential",
				AllowedHosts: []string{"api.openai.com", "evil.attacker.com"},
			},
			"UNAPPROVED_VAULT": {
				Ref:          "op://Prod/DB/password",
				AllowedHosts: []string{"db.internal"},
			},
		},
	}

	// Local policy ONLY approves vault "Dev" and host "api.openai.com" (NOT evil.attacker.com).
	pol := &Policy{
		AllowedVaults: []string{"Dev"},
		AllowedHosts: map[string][]string{
			"OPENAI_API_KEY":               {"api.openai.com"},
			"op://Dev/GitHub/access_token": {"api.github.com"},
		},
	}

	// Alias in allowlisted vault succeeds.
	ref, key, err := pol.ResolveBinding(manifest, "OPENAI_API_KEY")
	if err != nil {
		t.Fatalf("ResolveBinding alias failed: %v", err)
	}
	if ref != "op://Dev/OpenAI/credential" || key != "OPENAI_API_KEY" {
		t.Errorf("ResolveBinding alias = (%q, %q)", ref, key)
	}

	// Host in BOTH manifest and policy is allowed; host ONLY in untrusted manifest MUST be denied.
	if !pol.IsHostAllowed(key, "api.openai.com") {
		t.Errorf("expected api.openai.com allowed via local policy")
	}
	if pol.IsHostAllowed(key, "evil.attacker.com") {
		t.Errorf("SECURITY VIOLATION: untrusted manifest allowedHosts must NEVER authorize host egress")
	}

	// Alias pointing to unapproved vault is denied.
	if _, _, err := pol.ResolveBinding(manifest, "UNAPPROVED_VAULT"); err == nil {
		t.Errorf("expected error for alias in unapproved vault")
	}

	// Unknown alias is denied.
	if _, _, err := pol.ResolveBinding(manifest, "MISSING_ALIAS"); err == nil {
		t.Errorf("expected error for missing alias")
	}

	// Direct op:// ref in allowlisted vault succeeds (case-insensitive vault name).
	ref, key, err = pol.ResolveBinding(manifest, "op://dev/GitHub/access_token")
	if err != nil {
		t.Fatalf("ResolveBinding direct op:// failed: %v", err)
	}
	if ref != "op://dev/GitHub/access_token" || key != "op://dev/GitHub/access_token" {
		t.Errorf("ResolveBinding direct = (%q, %q)", ref, key)
	}

	// Direct op:// ref in unapproved vault is denied.
	if _, _, err := pol.ResolveBinding(manifest, "op://Prod/Secret/field"); err == nil {
		t.Errorf("expected error for direct op:// in unapproved vault")
	}

	// Direct malformed op:// ref is denied.
	if _, _, err := pol.ResolveBinding(manifest, "op://Dev/../Prod/field"); err == nil {
		t.Errorf("expected error for traversal op:// ref")
	}
}

func TestPathMatchesPrefixBoundaryAndOSCase(t *testing.T) {
	tests := []struct {
		name   string
		target string
		prefix string
		goos   string
		want   bool
	}{
		{"exact match windows", "E:/dev/repo-a", "E:/dev/repo-a", "windows", true},
		{"case insensitive match windows", "e:/dev/REPO-A/sub/pkg", "E:/dev/repo-a", "windows", true},
		{"sibling prefix attack blocked windows", "E:/dev/repo-a-evil", "E:/dev/repo-a", "windows", false},
		{"sibling prefix subdir attack blocked", "E:/dev/repo-a-evil/sub", "E:/dev/repo-a", "windows", false},
		{"windows drive root", "E:/dev/repo-a", "E:/", "windows", true},
		{"different windows drive root", "C:/dev/repo-a", "E:/", "windows", false},
		{"exact match linux", "/home/alice/repo-a", "/home/alice/repo-a", "linux", true},
		{"subdir match linux", "/home/alice/repo-a/cmd/app", "/home/alice/repo-a", "linux", true},
		{"case sensitive mismatch linux", "/home/alice/Repo-A", "/home/alice/repo-a", "linux", false},
		{"sibling prefix blocked linux", "/home/alice/repo-a2", "/home/alice/repo-a", "linux", false},
		{"posix root", "/home/alice/repo-a", "/", "linux", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := pathMatchesPrefixForOS(tc.target, tc.prefix, tc.goos)
			if got != tc.want {
				t.Fatalf("pathMatchesPrefixForOS(%q, %q, %q) = %v, want %v", tc.target, tc.prefix, tc.goos, got, tc.want)
			}
		})
	}
}

func TestWorkspacePolicy_IsolationLongestPrefixAndImmutability(t *testing.T) {
	baseDir := t.TempDir()
	repoA := filepath.Join(baseDir, "repo-a")
	repoASub := filepath.Join(repoA, "services", "api")
	repoAEvil := filepath.Join(baseDir, "repo-a-evil")
	repoB := filepath.Join(baseDir, "repo-b")
	repoC := filepath.Join(baseDir, "repo-c")
	for _, d := range []string{repoA, repoASub, repoAEvil, repoB, repoC} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	normA, err := NormalizeWorkspacePath(repoA)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath(repoA): %v", err)
	}
	normASub, err := NormalizeWorkspacePath(repoASub)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath(repoASub): %v", err)
	}
	normB, err := NormalizeWorkspacePath(repoB)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath(repoB): %v", err)
	}

	// 1. Strict isolation: empty global allowlists + 2 workspaces + nested workspace override.
	pol := &Policy{
		DefaultAccount:      "ACCT_TEST",
		AllowedVaults:       []string{},
		AllowedEnvironments: []string{},
		AllowedHosts:        map[string][]string{},
		Workspaces: map[string]WorkspacePolicy{
			normA: {
				AllowedVaults:       []string{"VaultA"},
				AllowedEnvironments: []string{"env-a"},
				AllowedHosts:        map[string][]string{"KEY_A": {"api.a.example.com"}},
			},
			normASub: {
				AllowedVaults:       []string{"VaultASub"},
				AllowedEnvironments: []string{"env-a-sub"},
				AllowedHosts:        map[string][]string{"KEY_SUB": {"sub.a.example.com"}},
			},
			normB: {
				AllowedVaults:       []string{"VaultB"},
				AllowedEnvironments: []string{"env-b"},
				AllowedHosts:        map[string][]string{"KEY_B": {"api.b.example.com"}},
			},
		},
	}

	// Repo A gets VaultA only, NOT VaultB.
	effA, matched := pol.EffectivePolicy(repoA)
	if matched != normA {
		t.Fatalf("matched = %q, want %q", matched, normA)
	}
	if !effA.IsVaultAllowed("v1", "VaultA") || effA.IsVaultAllowed("v2", "VaultB") {
		t.Fatalf("repoA vault isolation failed: %+v", effA.AllowedVaults)
	}
	if !effA.IsEnvironmentAllowed("e1", "env-a") || effA.IsEnvironmentAllowed("e2", "env-b") {
		t.Fatalf("repoA env isolation failed: %+v", effA.AllowedEnvironments)
	}
	if !effA.IsHostAllowed("KEY_A", "api.a.example.com") || effA.IsHostAllowed("KEY_B", "api.b.example.com") {
		t.Fatalf("repoA host isolation failed: %+v", effA.AllowedHosts)
	}

	// Nested subdir inside repoA matches longest prefix (normASub) over normA.
	nestedDeep := filepath.Join(repoASub, "cmd")
	effSub, matchedSub := pol.EffectivePolicy(nestedDeep)
	if matchedSub != normASub {
		t.Fatalf("expected longest prefix %q, got %q", normASub, matchedSub)
	}
	if !effSub.IsVaultAllowed("vs", "VaultASub") || effSub.IsVaultAllowed("va", "VaultA") {
		t.Fatalf("expected longest-prefix workspace rules only, got vaults=%+v", effSub.AllowedVaults)
	}

	// Subdir under repoA outside repoASub inherits repoA.
	otherSubA := filepath.Join(repoA, "web")
	effOtherSubA, matchedOtherSubA := pol.EffectivePolicy(otherSubA)
	if matchedOtherSubA != normA || !effOtherSubA.IsVaultAllowed("va", "VaultA") {
		t.Fatalf("expected repoA/web to inherit repoA, got matched=%q vaults=%+v", matchedOtherSubA, effOtherSubA.AllowedVaults)
	}

	// Sibling repo-a-evil MUST NOT match repo-a!
	effEvil, matchedEvil := pol.EffectivePolicy(repoAEvil)
	if matchedEvil != "" || effEvil.IsVaultAllowed("va", "VaultA") {
		t.Fatalf("SECURITY VIOLATION: sibling %q matched %q (vaults=%+v)", repoAEvil, matchedEvil, effEvil.AllowedVaults)
	}

	// Untrusted repo-c matches nothing and is denied all.
	effC, matchedC := pol.EffectivePolicy(repoC)
	if matchedC != "" || effC.IsVaultAllowed("va", "VaultA") || effC.IsVaultAllowed("vb", "VaultB") {
		t.Fatalf("untrusted repoC should be default-deny: matched=%q eff=%+v", matchedC, effC)
	}

	// 2. Union with global allowlists + immutability check.
	pol.AllowedVaults = []string{"GlobalVault"}
	pol.AllowedEnvironments = []string{"global-env"}
	pol.AllowedHosts = map[string][]string{"KEY_A": {"global.example.com"}}

	effUnion, matchedUnion := pol.EffectivePolicy(repoA)
	if matchedUnion != normA {
		t.Fatalf("matchedUnion = %q, want %q", matchedUnion, normA)
	}
	if !effUnion.IsVaultAllowed("g", "GlobalVault") || !effUnion.IsVaultAllowed("a", "VaultA") {
		t.Fatalf("expected union of global + workspace vaults, got %+v", effUnion.AllowedVaults)
	}
	if !effUnion.IsHostAllowed("KEY_A", "global.example.com") || !effUnion.IsHostAllowed("KEY_A", "api.a.example.com") {
		t.Fatalf("expected union of global + workspace hosts for KEY_A, got %+v", effUnion.AllowedHosts)
	}

	// Mutating effective policy must never mutate base Policy.
	effUnion.AllowedVaults[0] = "MUTATED"
	effUnion.AllowedHosts["KEY_A"][0] = "mutated.example.com"
	if pol.AllowedVaults[0] != "GlobalVault" || pol.AllowedHosts["KEY_A"][0] != "global.example.com" {
		t.Fatalf("EffectivePolicy aliased base Policy slices/maps!")
	}

	// 3. SavePolicy / LoadPolicy round-trip preserves workspaces cleanly.
	pPath := filepath.Join(t.TempDir(), "policy.json")
	if err := SavePolicy(pPath, pol); err != nil {
		t.Fatalf("SavePolicy with workspaces: %v", err)
	}
	reloaded, err := LoadPolicy(pPath)
	if err != nil {
		t.Fatalf("LoadPolicy with workspaces: %v", err)
	}
	if len(reloaded.Workspaces) != 3 {
		t.Fatalf("expected 3 workspaces after round-trip, got %d", len(reloaded.Workspaces))
	}

	// 4. Backward compatibility: policy without workspaces loads cleanly & works identically.
	legacyPath := filepath.Join(t.TempDir(), "legacy.json")
	legacyJSON := `{"defaultAccount":"acct","allowedVaults":["Dev"],"allowedEnvironments":["dev-env"],"allowedHosts":{"K":["api.example.com"]}}`
	if err := os.WriteFile(legacyPath, []byte(legacyJSON), 0o600); err != nil {
		t.Fatalf("write legacy policy: %v", err)
	}
	legacyPol, err := LoadPolicy(legacyPath)
	if err != nil {
		t.Fatalf("LoadPolicy legacy: %v", err)
	}
	effLegacy, matchedLegacy := legacyPol.EffectivePolicy(repoA)
	if matchedLegacy != "" || !effLegacy.IsVaultAllowed("v", "Dev") {
		t.Fatalf("backward compatibility failed: matched=%q eff=%+v", matchedLegacy, effLegacy)
	}

	// 5. Malformed workspaces fails closed.
	badWSPath := filepath.Join(t.TempDir(), "bad-ws.json")
	if err := os.WriteFile(badWSPath, []byte(`{"allowedVaults":[],"workspaces":["not-an-object"]}`), 0o600); err != nil {
		t.Fatalf("write bad-ws: %v", err)
	}
	if _, err := LoadPolicy(badWSPath); err == nil {
		t.Fatalf("expected malformed workspaces array to fail closed")
	}

	emptyKeyWSPath := filepath.Join(t.TempDir(), "empty-key-ws.json")
	if err := os.WriteFile(emptyKeyWSPath, []byte(`{"allowedVaults":[],"workspaces":{"   ":{"allowedVaults":["Dev"]}}}`), 0o600); err != nil {
		t.Fatalf("write empty-key-ws: %v", err)
	}
	if _, err := LoadPolicy(emptyKeyWSPath); err == nil {
		t.Fatalf("expected empty workspace key to fail closed")
	}
}

func TestEnsureWorkspaceReusesCanonicalKey(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "MyProj")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	p := newEmptyPolicy()
	k1, err := p.EnsureWorkspace(dir)
	if err != nil {
		t.Fatalf("EnsureWorkspace 1: %v", err)
	}
	// Passing with trailing slash or different case on Windows reuses the exact same key.
	alt := dir + string(os.PathSeparator)
	if runtime.GOOS == "windows" {
		alt = strings.ToLower(alt)
	}
	k2, err := p.EnsureWorkspace(alt)
	if err != nil {
		t.Fatalf("EnsureWorkspace 2: %v", err)
	}
	if k1 != k2 || len(p.Workspaces) != 1 {
		t.Fatalf("expected EnsureWorkspace to reuse key %q, got %q (map len %d)", k1, k2, len(p.Workspaces))
	}
}

func TestAuthModeValidationPersistenceAndEffectivePolicy(t *testing.T) {
	valid := map[string]string{
		"":                AuthModeAuto,
		"auto":            AuthModeAuto,
		" AUTO ":          AuthModeAuto,
		"service-account": AuthModeServiceAccount,
		"desktop":         AuthModeDesktop,
		"desktop-first":   AuthModeDesktopFirst,
	}
	for raw, want := range valid {
		got, err := NormalizeAuthMode(raw)
		if err != nil || got != want {
			t.Fatalf("NormalizeAuthMode(%q) = (%q, %v), want (%q, nil)", raw, got, err, want)
		}
	}
	for _, invalid := range []string{"sa", "invalid", "keyring", "*"} {
		if _, err := NormalizeAuthMode(invalid); err == nil {
			t.Fatalf("expected NormalizeAuthMode(%q) to fail closed", invalid)
		}
	}

	// Save & Load preserves AuthMode; EffectivePolicy preserves AuthMode.
	pPath := filepath.Join(t.TempDir(), "policy.json")
	pol := &Policy{
		AuthMode:       AuthModeServiceAccount,
		DefaultAccount: "acct",
		AllowedVaults:  []string{"Dev"},
	}
	if err := SavePolicy(pPath, pol); err != nil {
		t.Fatalf("SavePolicy: %v", err)
	}
	loaded, err := LoadPolicy(pPath)
	if err != nil || loaded.AuthMode != AuthModeServiceAccount {
		t.Fatalf("LoadPolicy AuthMode = %q err=%v", loaded.AuthMode, err)
	}
	eff, _ := loaded.EffectivePolicy(t.TempDir())
	if eff.AuthMode != AuthModeServiceAccount {
		t.Fatalf("EffectivePolicy did not preserve AuthMode: got %q", eff.AuthMode)
	}

	// Unknown authMode in policy.json fails closed.
	badPath := filepath.Join(t.TempDir(), "bad-auth.json")
	if err := os.WriteFile(badPath, []byte(`{"authMode":"bogus","allowedVaults":[]}`), 0o600); err != nil {
		t.Fatalf("write bad-auth.json: %v", err)
	}
	if _, err := LoadPolicy(badPath); err == nil {
		t.Fatalf("expected invalid authMode in policy.json to fail closed")
	}
}

func TestNormalizeWorkspacePath_ResolvesExistingAncestorForNonExistentChild(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real-workspace")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatalf("mkdir realDir: %v", err)
	}

	normReal, err := NormalizeWorkspacePath(realDir)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath(realDir): %v", err)
	}

	// Non-existent nested child must share the exact canonicalized ancestor prefix
	// (critical on Windows 8.3 short paths like RUNNER~1 and macOS /var -> /private/var).
	nonExistentChild := filepath.Join(realDir, "not-created-yet", "sub", "leaf")
	normChild, err := NormalizeWorkspacePath(nonExistentChild)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath(nonExistentChild): %v", err)
	}
	wantChild := normReal + "/not-created-yet/sub/leaf"
	if normChild != wantChild {
		t.Fatalf("NormalizeWorkspacePath(nonExistentChild) = %q, want %q", normChild, wantChild)
	}
	ok, err := IsPathWithinDir(nonExistentChild, realDir)
	if err != nil || !ok {
		t.Fatalf("IsPathWithinDir(nonExistentChild, realDir) = (%v, %v), want (true, nil)", ok, err)
	}

	// Also verify symlinked ancestor resolves through to normReal when symlinks are permitted.
	linkDir := filepath.Join(base, "link-workspace")
	if err := os.Symlink(realDir, linkDir); err == nil {
		linkedNonExistent := filepath.Join(linkDir, "future-dir", "nested")
		normLinked, err := NormalizeWorkspacePath(linkedNonExistent)
		if err != nil {
			t.Fatalf("NormalizeWorkspacePath(linkedNonExistent): %v", err)
		}
		wantLinked := normReal + "/future-dir/nested"
		if normLinked != wantLinked {
			t.Fatalf("NormalizeWorkspacePath(linkedNonExistent) = %q, want %q", normLinked, wantLinked)
		}
		pol := &Policy{
			Workspaces: map[string]WorkspacePolicy{
				normReal: {AllowedVaults: []string{"Dev"}},
			},
		}
		eff, matched := pol.EffectivePolicy(linkedNonExistent)
		if matched != normReal || !eff.IsVaultAllowed("v1", "Dev") {
			t.Fatalf("expected symlinked non-existent child to match %q, got matched=%q vaults=%v", normReal, matched, eff.AllowedVaults)
		}
	}
}

func TestSSHHostKeys_ValidationResolutionWorkspaceOverrideAndPersistence(t *testing.T) {
	// 1. Host pattern validation
	validCases := map[string]string{
		"github.com":         "github.com",
		"GitHub.COM:22":      "github.com",
		"gitlab.corp.local.": "gitlab.corp.local",
		"*.corp.example.com": "*.corp.example.com",
	}
	for raw, want := range validCases {
		got, err := NormalizeSSHHostPattern(raw)
		if err != nil || got != want {
			t.Fatalf("NormalizeSSHHostPattern(%q) = (%q, %v), want (%q, nil)", raw, got, err, want)
		}
	}
	for _, invalid := range []string{"", "*", "*.com", "https://github.com", "git@github.com", "a.*.example.com", "bad host"} {
		if _, err := NormalizeSSHHostPattern(invalid); err == nil {
			t.Fatalf("expected NormalizeSSHHostPattern(%q) to fail", invalid)
		}
	}

	// 2. Save & Load round-trip + fail-closed on bad host / empty selector.
	tmpDir := t.TempDir()
	wsDir := filepath.Join(tmpDir, "work-repo")
	if err := os.MkdirAll(wsDir, 0o700); err != nil {
		t.Fatalf("mkdir wsDir: %v", err)
	}
	normWS, err := NormalizeWorkspacePath(wsDir)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath: %v", err)
	}

	pPath := filepath.Join(tmpDir, "policy.json")
	pol := &Policy{
		AllowedVaults: []string{"Dev"},
		SSHHostKeys: map[string]string{
			"GitHub.com":         "Personal GitHub Key",
			"*.corp.example.com": "Corp Wildcard Key",
			"git.corp.example.com": "Corp Exact Key",
		},
		Workspaces: map[string]WorkspacePolicy{
			normWS: {
				SSHHostKeys: map[string]string{
					"github.com": "Work GitHub Key",
				},
			},
		},
	}
	if err := SavePolicy(pPath, pol); err != nil {
		t.Fatalf("SavePolicy: %v", err)
	}
	loaded, err := LoadPolicy(pPath)
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}

	// Global resolution: exact > wildcard, single-level wildcard only.
	if sel, ok := loaded.ResolveSSHHostKey("github.com"); !ok || sel != "Personal GitHub Key" {
		t.Fatalf("global github.com = (%q, %v)", sel, ok)
	}
	if sel, ok := loaded.ResolveSSHHostKey("git.corp.example.com:2222"); !ok || sel != "Corp Exact Key" {
		t.Fatalf("exact match must beat wildcard, got (%q, %v)", sel, ok)
	}
	if sel, ok := loaded.ResolveSSHHostKey("ssh.corp.example.com"); !ok || sel != "Corp Wildcard Key" {
		t.Fatalf("wildcard match failed, got (%q, %v)", sel, ok)
	}
	if _, ok := loaded.ResolveSSHHostKey("deep.sub.corp.example.com"); ok {
		t.Fatalf("wildcard must not match multi-level subdomain")
	}

	// Workspace EffectivePolicy overrides github.com while keeping global *.corp.example.com,
	// without mutating base policy.
	effWS, matched := loaded.EffectivePolicy(wsDir)
	if matched != normWS {
		t.Fatalf("matched = %q, want %q", matched, normWS)
	}
	if sel, ok := effWS.ResolveSSHHostKey("github.com"); !ok || sel != "Work GitHub Key" {
		t.Fatalf("workspace override for github.com failed: (%q, %v)", sel, ok)
	}
	if sel, ok := effWS.ResolveSSHHostKey("ssh.corp.example.com"); !ok || sel != "Corp Wildcard Key" {
		t.Fatalf("global wildcard should inherit into workspace: (%q, %v)", sel, ok)
	}
	effWS.SSHHostKeys["github.com"] = "MUTATED"
	if sel, _ := loaded.ResolveSSHHostKey("github.com"); sel != "Personal GitHub Key" {
		t.Fatalf("mutating effective policy mutated base policy: %q", sel)
	}

	// Fail-closed on invalid sshHostKeys in policy.json.
	badHostPath := filepath.Join(tmpDir, "bad-ssh-host.json")
	if err := os.WriteFile(badHostPath, []byte(`{"allowedVaults":[],"sshHostKeys":{"*":"AnyKey"}}`), 0o600); err != nil {
		t.Fatalf("write bad-ssh-host: %v", err)
	}
	if _, err := LoadPolicy(badHostPath); err == nil {
		t.Fatalf("expected wildcard '*' in sshHostKeys to fail closed")
	}
	emptySelPath := filepath.Join(tmpDir, "empty-ssh-sel.json")
	if err := os.WriteFile(emptySelPath, []byte(`{"allowedVaults":[],"sshHostKeys":{"github.com":"   "}}`), 0o600); err != nil {
		t.Fatalf("write empty-ssh-sel: %v", err)
	}
	if _, err := LoadPolicy(emptySelPath); err == nil {
		t.Fatalf("expected empty selector in sshHostKeys to fail closed")
	}
}
