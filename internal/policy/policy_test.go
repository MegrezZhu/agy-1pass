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
