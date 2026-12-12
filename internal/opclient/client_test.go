package opclient

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/1password/onepassword-sdk-go"
	"golang.org/x/crypto/ssh"
)

type fakeBackend struct {
	vaults *fakeVaultsAPI
	items  *fakeItemsAPI
	secs   *fakeSecretsAPI
	envs   *fakeEnvsAPI
}

func (f *fakeBackend) Vaults() onepassword.VaultsAPI             { return f.vaults }
func (f *fakeBackend) Items() onepassword.ItemsAPI               { return f.items }
func (f *fakeBackend) Secrets() onepassword.SecretsAPI           { return f.secs }
func (f *fakeBackend) Environments() onepassword.EnvironmentsAPI { return f.envs }

type fakeVaultsAPI struct {
	onepassword.VaultsAPI
	list []onepassword.VaultOverview
	err  error
}

func (f *fakeVaultsAPI) List(_ context.Context, _ ...onepassword.VaultListParams) ([]onepassword.VaultOverview, error) {
	return f.list, f.err
}

type fakeItemsAPI struct {
	onepassword.ItemsAPI
	listItems        []onepassword.ItemOverview
	listItemsByVault map[string][]onepassword.ItemOverview
	getItem          onepassword.Item
	getAllResp       map[string]onepassword.ItemsGetAllResponse
	getAllCalls      int
	getAllErr        error
	err              error
}

func (f *fakeItemsAPI) List(_ context.Context, vaultID string, _ ...onepassword.ItemListFilter) ([]onepassword.ItemOverview, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.listItemsByVault != nil {
		return f.listItemsByVault[vaultID], nil
	}
	return f.listItems, nil
}

func (f *fakeItemsAPI) Get(_ context.Context, _, _ string) (onepassword.Item, error) {
	return f.getItem, f.err
}

func (f *fakeItemsAPI) GetAll(_ context.Context, vaultID string, itemIDs []string) (onepassword.ItemsGetAllResponse, error) {
	f.getAllCalls++
	if f.getAllErr != nil {
		return onepassword.ItemsGetAllResponse{}, f.getAllErr
	}
	if f.err != nil {
		return onepassword.ItemsGetAllResponse{}, f.err
	}
	if f.getAllResp != nil {
		return f.getAllResp[vaultID], nil
	}
	return onepassword.ItemsGetAllResponse{}, nil
}

type fakeSecretsAPI struct {
	onepassword.SecretsAPI
	values map[string]string
	err    error
}

func (f *fakeSecretsAPI) Resolve(_ context.Context, ref string) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	v, ok := f.values[ref]
	if !ok {
		return "", errors.New("not found")
	}
	return v, nil
}

type fakeEnvsAPI struct {
	onepassword.EnvironmentsAPI
	envs         []onepassword.Environment
	secrets      []onepassword.EnvironmentSecret
	lastReveal   *bool
	revealCalled []bool
	err          error
}

func (f *fakeEnvsAPI) List(_ context.Context) ([]onepassword.Environment, error) {
	return f.envs, f.err
}

func (f *fakeEnvsAPI) ListSecrets(_ context.Context, _ string, reveal bool) ([]onepassword.EnvironmentSecret, error) {
	f.lastReveal = &reveal
	f.revealCalled = append(f.revealCalled, reveal)
	return f.secrets, f.err
}

func TestStripItemMetadata_StripsAllSecretData(t *testing.T) {
	secID := "sec-api"
	otpCode := "654321"
	otpErr := "internal-otp-err-secret"

	item := onepassword.Item{
		ID:       "item123",
		VaultID:  "vault456",
		Title:    "Production API",
		Category: onepassword.ItemCategoryAPICredentials,
		Notes:    "SUPER_SECRET_NOTE_DO_NOT_LEAK",
		Tags:     []string{"prod", "api"},
		Websites: []onepassword.Website{
			{URL: "https://api.example.com", Label: "API"},
		},
		Sections: []onepassword.ItemSection{
			{ID: secID, Title: "Tokens"},
		},
		Fields: []onepassword.ItemField{
			{
				ID:        "username",
				Title:     "username",
				FieldType: onepassword.ItemFieldTypeText,
				Value:     "secret-admin-user",
			},
			{
				ID:        "credential",
				Title:     "credential",
				FieldType: onepassword.ItemFieldTypeConcealed,
				Value:     "sk-live-SUPER-SECRET-TOKEN-99999",
			},
			{
				ID:        "totp1",
				Title:     "one-time password",
				SectionID: &secID,
				FieldType: onepassword.ItemFieldTypeTOTP,
				Value:     "otpauth://totp/prod?secret=JBSWY3DPEHPK3PXP",
				Details: func() *onepassword.ItemFieldDetails {
					d := onepassword.NewItemFieldDetailsTypeVariantOTP(&onepassword.OTPFieldDetails{
						Code:         &otpCode,
						ErrorMessage: &otpErr,
					})
					return &d
				}(),
			},
			{
				ID:        "ssh1",
				Title:     "private key",
				FieldType: onepassword.ItemFieldTypeSSHKey,
				Value:     "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET_KEY_MATERIAL\n-----END OPENSSH PRIVATE KEY-----",
				Details: func() *onepassword.ItemFieldDetails {
					d := onepassword.NewItemFieldDetailsTypeVariantSSHKey(&onepassword.SSHKeyAttributes{
						PublicKey:   "ssh-ed25519 AAAA_PUBLIC_KEY",
						Fingerprint: "SHA256:fp12345",
						KeyType:     "Ed25519",
					})
					return &d
				}(),
			},
			{
				ID:        "slashFieldID",
				Title:     "bad/title?with=query",
				FieldType: onepassword.ItemFieldTypeConcealed,
				Value:     "ANOTHER_SECRET_VALUE",
			},
		},
	}

	meta := StripItemMetadata(item)
	rawJSON, err := json.Marshal(meta)
	if err != nil {
		t.Fatalf("json.Marshal failed: %v", err)
	}
	serialized := string(rawJSON)

	forbidden := []string{
		"SUPER_SECRET_NOTE_DO_NOT_LEAK",
		"secret-admin-user",
		"sk-live-SUPER-SECRET-TOKEN-99999",
		"654321",
		"internal-otp-err-secret",
		"JBSWY3DPEHPK3PXP",
		"otpauth://",
		"SECRET_KEY_MATERIAL",
		"AAAA_PUBLIC_KEY",
		"ANOTHER_SECRET_VALUE",
	}
	for _, secret := range forbidden {
		if strings.Contains(serialized, secret) {
			t.Fatalf("stripped item metadata leaked forbidden value %q in JSON: %s", secret, serialized)
		}
	}

	if meta.OpRefPrefix != "op://vault456/item123" {
		t.Fatalf("unexpected OpRefPrefix: got %q", meta.OpRefPrefix)
	}
	if len(meta.Fields) != 5 {
		t.Fatalf("expected 5 fields, got %d", len(meta.Fields))
	}
	if meta.Fields[1].OpRef != "op://vault456/item123/credential" {
		t.Fatalf("unexpected credential op_ref: got %q", meta.Fields[1].OpRef)
	}
	if meta.Fields[2].Section != "Tokens" || meta.Fields[2].OpRef != "op://vault456/item123/Tokens/one-time password" {
		t.Fatalf("unexpected sectioned field metadata: %+v", meta.Fields[2])
	}
	if meta.Fields[4].OpRef != "op://vault456/item123/slashFieldID" {
		t.Fatalf("expected unsafe title to fall back to field ID in op_ref, got %q", meta.Fields[4].OpRef)
	}
}

func TestSDKClient_LazyInitAndAuthPrecedence(t *testing.T) {
	initCalls := 0
	var lastAuth resolvedAuth

	client := NewSDKClient(AuthConfig{
		AccountNameFunc: func() string { return "my.1password.com" },
	})
	client.getenv = func(string) string { return "" }
	client.factory = func(_ context.Context, auth resolvedAuth) (sdkBackend, error) {
		initCalls++
		lastAuth = auth
		return &fakeBackend{
			vaults: &fakeVaultsAPI{
				list: []onepassword.VaultOverview{{ID: "v1", Title: "Dev"}},
			},
		}, nil
	}

	if initCalls != 0 {
		t.Fatalf("expected lazy init (0 calls before first method), got %d", initCalls)
	}

	vaults, err := client.ListVaults(context.Background())
	if err != nil {
		t.Fatalf("ListVaults failed: %v", err)
	}
	if len(vaults) != 1 || vaults[0].Title != "Dev" {
		t.Fatalf("unexpected vaults: %+v", vaults)
	}
	if initCalls != 1 {
		t.Fatalf("expected 1 init call, got %d", initCalls)
	}
	if lastAuth.mode != AuthModeDesktop || lastAuth.accountName != "my.1password.com" {
		t.Fatalf("unexpected auth selection: %+v", lastAuth)
	}

	// Second call reuses initialized backend without re-authenticating.
	if _, err := client.ListVaults(context.Background()); err != nil {
		t.Fatalf("second ListVaults failed: %v", err)
	}
	if initCalls != 1 {
		t.Fatalf("expected cached backend (1 init call), got %d", initCalls)
	}
}

func TestSDKClient_FallbackToServiceAccountAndMissingConfigHint(t *testing.T) {
	t.Run("missing auth returns actionable hint", func(t *testing.T) {
		client := NewSDKClient(AuthConfig{})
		client.getenv = func(string) string { return "" }
		_, err := client.ListVaults(context.Background())
		if !errors.Is(err, ErrNotConfigured) {
			t.Fatalf("expected ErrNotConfigured, got %v", err)
		}
		if !strings.Contains(err.Error(), "agy-1pass policy set-account") {
			t.Fatalf("expected setup hint in error, got: %v", err)
		}
	})

	t.Run("OP_ACCOUNT_NAME env var selects desktop auth", func(t *testing.T) {
		var got resolvedAuth
		client := NewSDKClient(AuthConfig{})
		client.getenv = func(k string) string {
			if k == EnvAccountName {
				return "Family"
			}
			return ""
		}
		client.factory = func(_ context.Context, auth resolvedAuth) (sdkBackend, error) {
			got = auth
			return &fakeBackend{vaults: &fakeVaultsAPI{}}, nil
		}
		if _, err := client.ListVaults(context.Background()); err != nil {
			t.Fatalf("ListVaults failed: %v", err)
		}
		if got.mode != AuthModeDesktop || got.accountName != "Family" {
			t.Fatalf("expected desktop auth with Family, got %+v", got)
		}
	})

	t.Run("OP_SERVICE_ACCOUNT_TOKEN fallback selects service account auth", func(t *testing.T) {
		var got resolvedAuth
		client := NewSDKClient(AuthConfig{})
		client.getenv = func(k string) string {
			if k == EnvServiceAccountToken {
				return "ops_test_token_12345"
			}
			return ""
		}
		client.factory = func(_ context.Context, auth resolvedAuth) (sdkBackend, error) {
			got = auth
			return &fakeBackend{vaults: &fakeVaultsAPI{}}, nil
		}
		if _, err := client.ListVaults(context.Background()); err != nil {
			t.Fatalf("ListVaults failed: %v", err)
		}
		if got.mode != AuthModeServiceAccount || got.serviceToken != "ops_test_token_12345" {
			t.Fatalf("expected service account auth, got %+v", got)
		}
	})
}

func TestSDKClient_ListEnvironmentSecretNames_NeverRevealsOrReturnsValues(t *testing.T) {
	envsAPI := &fakeEnvsAPI{
		secrets: []onepassword.EnvironmentSecret{
			{Name: "OPENAI_API_KEY", Value: "sk-must-never-appear", Concealed: true},
			{Name: "PUBLIC_URL", Value: "https://must-also-be-stripped.internal", Concealed: false},
		},
	}

	client := NewSDKClient(AuthConfig{AccountName: "my.1password.com"})
	client.factory = func(_ context.Context, _ resolvedAuth) (sdkBackend, error) {
		return &fakeBackend{envs: envsAPI}, nil
	}

	names, err := client.ListEnvironmentSecretNames(context.Background(), "env-1")
	if err != nil {
		t.Fatalf("ListEnvironmentSecretNames failed: %v", err)
	}
	if envsAPI.lastReveal == nil || *envsAPI.lastReveal != false {
		t.Fatalf("expected SDK ListSecrets to be called with reveal=false, got %v", envsAPI.lastReveal)
	}

	raw, err := json.Marshal(names)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	s := string(raw)
	if strings.Contains(s, "sk-must-never-appear") || strings.Contains(s, "must-also-be-stripped") {
		t.Fatalf("secret value leaked in ListEnvironmentSecretNames output: %s", s)
	}
	if len(names) != 2 || names[0].Name != "OPENAI_API_KEY" || !names[0].Concealed || names[1].Name != "PUBLIC_URL" || names[1].Concealed {
		t.Fatalf("unexpected secret metadata: %+v", names)
	}

	// Verify broker-internal ResolveEnvironment calls reveal=true.
	resolved, err := client.ResolveEnvironment(context.Background(), "env-1")
	if err != nil {
		t.Fatalf("ResolveEnvironment failed: %v", err)
	}
	if envsAPI.lastReveal == nil || *envsAPI.lastReveal != true {
		t.Fatalf("expected ResolveEnvironment to call reveal=true")
	}
	if resolved["OPENAI_API_KEY"] != "sk-must-never-appear" {
		t.Fatalf("expected ResolveEnvironment to return secret values for broker-internal use")
	}
}

func TestSDKClient_GetItemMetadata_StripsViaBackend(t *testing.T) {
	otpCode := "987654"
	itemsAPI := &fakeItemsAPI{
		getItem: onepassword.Item{
			ID:       "it1",
			VaultID:  "v1",
			Title:    "GitHub Token",
			Category: onepassword.ItemCategoryAPICredentials,
			Notes:    "TOP_SECRET_NOTES",
			Fields: []onepassword.ItemField{
				{ID: "token", Title: "token", FieldType: onepassword.ItemFieldTypeConcealed, Value: "ghp_TOPSECRET123456"},
				{
					ID:        "otp",
					Title:     "otp",
					FieldType: onepassword.ItemFieldTypeTOTP,
					Value:     "otpauth://totp/gh?secret=SECRETOTP",
					Details: func() *onepassword.ItemFieldDetails {
						d := onepassword.NewItemFieldDetailsTypeVariantOTP(&onepassword.OTPFieldDetails{Code: &otpCode})
						return &d
					}(),
				},
			},
		},
	}

	client := NewSDKClient(AuthConfig{AccountName: "my.1password.com"})
	client.factory = func(_ context.Context, _ resolvedAuth) (sdkBackend, error) {
		return &fakeBackend{items: itemsAPI}, nil
	}

	meta, err := client.GetItemMetadata(context.Background(), "v1", "it1")
	if err != nil {
		t.Fatalf("GetItemMetadata failed: %v", err)
	}
	raw, _ := json.Marshal(meta)
	s := string(raw)
	for _, leak := range []string{"TOP_SECRET_NOTES", "ghp_TOPSECRET123456", "987654", "SECRETOTP"} {
		if strings.Contains(s, leak) {
			t.Fatalf("GetItemMetadata leaked %q in %s", leak, s)
		}
	}
}

func TestSDKClient_AccountNotFoundWrapsWithActionableHints(t *testing.T) {
	client := NewSDKClient(AuthConfig{AccountName: "Alice's Family"})
	client.factory = func(_ context.Context, _ resolvedAuth) (sdkBackend, error) {
		return nil, errors.New("1Password SDK initialization failed (desktop auth): error initializing client: Account not found")
	}

	_, err := client.ListVaults(context.Background())
	if err == nil {
		t.Fatalf("expected error")
	}
	msg := err.Error()
	for _, want := range []string{
		"agy-1pass policy set-account",
		"Integrate with other apps",
		"\u2019",
		"Account ID",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("expected hint %q in ensureBackend error:\n%s", want, msg)
		}
	}
}

func TestSDKClient_AllFourAuthModesAndPrecedence(t *testing.T) {
	const keyringTok = "ops_KEYRING_SECRET_TOKEN_111111"
	const envTok = "ops_ENV_SECRET_TOKEN_222222"

	runMode := func(t *testing.T, authMode string, acct string, krTok string, krErr error, envSATok string) (resolvedAuth, error) {
		t.Helper()
		var got resolvedAuth
		client := NewSDKClient(AuthConfig{
			AuthModeFunc:    func() string { return authMode },
			AccountNameFunc: func() string { return acct },
			ServiceAccountTokenFunc: func() (string, string, error) {
				if krErr != nil {
					return "", "", krErr
				}
				return krTok, "OS keyring", nil
			},
		})
		client.getenv = func(k string) string {
			if k == EnvServiceAccountToken {
				return envSATok
			}
			return ""
		}
		client.factory = func(_ context.Context, auth resolvedAuth) (sdkBackend, error) {
			got = auth
			return &fakeBackend{vaults: &fakeVaultsAPI{}}, nil
		}
		_, err := client.ListVaults(context.Background())
		return got, err
	}

	t.Run("auto prefers SA (keyring > env) over desktop", func(t *testing.T) {
		got, err := runMode(t, "auto", "Alice", keyringTok, nil, envTok)
		if err != nil || got.mode != AuthModeServiceAccount || got.serviceToken != keyringTok {
			t.Fatalf("expected auto to pick keyring SA token, got (%+v, %v)", got, err)
		}
		got, err = runMode(t, "", "Alice", "", errors.New("not found sentinel"), envTok)
		// non-ErrNotFound error from tokenstore MUST fail closed!
		if err == nil || !strings.Contains(err.Error(), "fail-closed") {
			t.Fatalf("expected corrupted/unreadable tokenstore to fail closed, got (%+v, %v)", got, err)
		}
		got, err = runMode(t, "", "Alice", "", os.ErrNotExist, envTok)
		if err != nil || got.mode != AuthModeServiceAccount || got.serviceToken != envTok {
			t.Fatalf("expected auto to fall back to env SA when keyring absent, got (%+v, %v)", got, err)
		}
		got, err = runMode(t, "auto", "Alice", "", os.ErrNotExist, "")
		if err != nil || got.mode != AuthModeDesktop || got.accountName != "Alice" {
			t.Fatalf("expected auto to fall back to desktop when no SA configured, got (%+v, %v)", got, err)
		}
	})

	t.Run("service-account ignores desktop and fails closed when absent", func(t *testing.T) {
		got, err := runMode(t, "service-account", "Alice", "", os.ErrNotExist, "")
		if !errors.Is(err, ErrNotConfigured) {
			t.Fatalf("expected ErrNotConfigured in service-account mode with no SA token, got (%+v, %v)", got, err)
		}
		got, err = runMode(t, "service-account", "Alice", keyringTok, nil, "")
		if err != nil || got.mode != AuthModeServiceAccount {
			t.Fatalf("expected service-account auth, got (%+v, %v)", got, err)
		}
	})

	t.Run("desktop strictly ignores stored and env SA tokens", func(t *testing.T) {
		got, err := runMode(t, "desktop", "Alice", keyringTok, nil, envTok)
		if err != nil || got.mode != AuthModeDesktop || got.accountName != "Alice" {
			t.Fatalf("expected desktop mode to ignore SA tokens, got (%+v, %v)", got, err)
		}
		// Even with corrupted tokenstore error, desktop mode must NOT touch SA store!
		got, err = runMode(t, "desktop", "Alice", "", errors.New("corrupted"), envTok)
		if err != nil || got.mode != AuthModeDesktop {
			t.Fatalf("expected desktop mode to ignore SA store entirely, got (%+v, %v)", got, err)
		}
	})

	t.Run("desktop-first prefers desktop then falls back to SA", func(t *testing.T) {
		got, err := runMode(t, "desktop-first", "Alice", keyringTok, nil, "")
		if err != nil || got.mode != AuthModeDesktop {
			t.Fatalf("expected desktop-first to choose desktop when configured, got (%+v, %v)", got, err)
		}
		got, err = runMode(t, "desktop-first", "", keyringTok, nil, "")
		if err != nil || got.mode != AuthModeServiceAccount || got.serviceToken != keyringTok {
			t.Fatalf("expected desktop-first to fall back to SA when desktop absent, got (%+v, %v)", got, err)
		}
	})
}

func TestSDKClient_NoSilentEscalationAndSATokenScrubbing(t *testing.T) {
	const saToken = "ops_SUPER_SECRET_SA_TOKEN_987654321"
	factoryModes := []AuthMode{}

	client := NewSDKClient(AuthConfig{
		AuthMode:            "auto",
		AccountName:         "Alice",
		ServiceAccountToken: saToken,
	})
	client.factory = func(_ context.Context, auth resolvedAuth) (sdkBackend, error) {
		factoryModes = append(factoryModes, auth.mode)
		return &fakeBackend{
			items: &fakeItemsAPI{
				err: errors.New("vault Personal not found using token " + saToken),
			},
		}, nil
	}

	_, err := client.ListItems(context.Background(), "Personal")
	if err == nil {
		t.Fatalf("expected error")
	}
	// Must NOT silently escalate to DesktopAuth!
	if len(factoryModes) != 1 || factoryModes[0] != AuthModeServiceAccount {
		t.Fatalf("expected strictly 1 SA backend call with zero DesktopAuth escalation, got %v", factoryModes)
	}
	// Must scrub SA token from error!
	if strings.Contains(err.Error(), saToken) {
		t.Fatalf("SA token leaked in error: %s", err.Error())
	}
	// Must include actionable hint to switch to desktop mode if intended.
	if !strings.Contains(err.Error(), "agy-1pass policy set-auth-mode desktop") {
		t.Fatalf("expected set-auth-mode desktop hint in SA permission error, got: %s", err.Error())
	}
	// ActiveSecrets exposes active SA token for mcpserver scrubbing.
	if active := client.ActiveSecrets(); len(active) != 1 || active[0] != saToken {
		t.Fatalf("expected ActiveSecrets to return active SA token")
	}

	// Verify live SDK phrasings ("couldn't be found", curly apostrophe, "could not be found")
	// also trigger the actionable desktop-mode hint while scrubbing the SA token.
	for _, phrasing := range []string{
		"environment couldn't be found (token=" + saToken + ")",
		"environment couldn\u2019t be found (token=" + saToken + ")",
		"vault could not be found (token=" + saToken + ")",
	} {
		c := NewSDKClient(AuthConfig{
			AuthMode:            "auto",
			AccountName:         "Alice",
			ServiceAccountToken: saToken,
		})
		c.factory = func(_ context.Context, _ resolvedAuth) (sdkBackend, error) {
			return &fakeBackend{
				envs: &fakeEnvsAPI{
					err: errors.New(phrasing),
				},
			}, nil
		}
		_, envErr := c.ListEnvironmentSecretNames(context.Background(), "ungranted-env")
		if envErr == nil {
			t.Fatalf("expected error for phrasing %q", phrasing)
		}
		if strings.Contains(envErr.Error(), saToken) {
			t.Fatalf("SA token leaked for phrasing %q: %s", phrasing, envErr.Error())
		}
		if !strings.Contains(envErr.Error(), "agy-1pass policy set-auth-mode desktop") {
			t.Fatalf("expected set-auth-mode desktop hint for phrasing %q, got: %s", phrasing, envErr.Error())
		}
	}
}

func makeTestEd25519PubKey(t *testing.T, comment string) (withComment string, canonical string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	canonical = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	if comment != "" {
		withComment = canonical + " " + comment + "\n"
	} else {
		withComment = canonical
	}
	return withComment, canonical
}

func TestSDKClient_DiscoverSSHKeys_BatchAndZeroPrivateKeyLeak(t *testing.T) {
	pub1Raw, pub1Canonical := makeTestEd25519PubKey(t, "alice@dev")
	pub2Raw, pub2Canonical := makeTestEd25519PubKey(t, "deploy@prod")

	const privLeak1 = "-----BEGIN OPENSSH PRIVATE KEY-----\nSUPER_SECRET_PRIVATE_KEY_ONE\n-----END OPENSSH PRIVATE KEY-----"
	const privLeak2 = "-----BEGIN OPENSSH PRIVATE KEY-----\nSUPER_SECRET_PRIVATE_KEY_TWO\n-----END OPENSSH PRIVATE KEY-----"
	const noteLeak = "TOP_SECRET_SSH_NOTE_DO_NOT_LEAK"

	item1 := onepassword.Item{
		ID:       "item-ssh-1",
		VaultID:  "vault-dev",
		Title:    "GitHub Signing",
		Category: onepassword.ItemCategorySSHKey,
		Notes:    noteLeak,
		Fields: []onepassword.ItemField{
			{
				ID:        "private_key",
				Title:     "私钥", // Non-English localized title (must use locale-independent ID "private_key")
				FieldType: onepassword.ItemFieldTypeSSHKey,
				Value:     privLeak1,
				Details: func() *onepassword.ItemFieldDetails {
					d := onepassword.NewItemFieldDetailsTypeVariantSSHKey(&onepassword.SSHKeyAttributes{
						PublicKey:   pub1Raw,
						Fingerprint: "SHA256:ignored-and-recomputed",
						KeyType:     "Ed25519",
					})
					return &d
				}(),
			},
		},
	}

	item2 := onepassword.Item{
		ID:       "item-ssh-2",
		VaultID:  "vault-dev",
		Title:    "Fallback Public Key Field",
		Category: onepassword.ItemCategorySSHKey,
		Fields: []onepassword.ItemField{
			{
				ID:        "private_key",
				Title:     "private key",
				FieldType: onepassword.ItemFieldTypeSSHKey,
				Value:     privLeak2,
			},
			{
				ID:        "public_key",
				Title:     "public key",
				FieldType: onepassword.ItemFieldTypeText,
				Value:     pub2Raw,
			},
		},
	}

	// Malicious/corrupt item that mistakenly puts PEM private key in public_key field MUST be rejected.
	itemCorrupt := onepassword.Item{
		ID:       "item-corrupt",
		VaultID:  "vault-dev",
		Title:    "Corrupt SSH Item",
		Category: onepassword.ItemCategorySSHKey,
		Fields: []onepassword.ItemField{
			{
				ID:        "public_key",
				Title:     "public key",
				FieldType: onepassword.ItemFieldTypeText,
				Value:     privLeak1,
			},
		},
	}

	fakeItems := &fakeItemsAPI{
		listItemsByVault: map[string][]onepassword.ItemOverview{
			"vault-dev": {
				{ID: "item-login", VaultID: "vault-dev", Title: "GitHub Login", Category: onepassword.ItemCategoryLogin, State: onepassword.ItemStateActive},
				{ID: "item-ssh-1", VaultID: "vault-dev", Title: "GitHub Signing", Category: onepassword.ItemCategorySSHKey, State: onepassword.ItemStateActive},
				{ID: "item-ssh-2", VaultID: "vault-dev", Title: "Fallback Public Key Field", Category: onepassword.ItemCategorySSHKey, State: onepassword.ItemStateActive},
				{ID: "item-corrupt", VaultID: "vault-dev", Title: "Corrupt SSH Item", Category: onepassword.ItemCategorySSHKey, State: onepassword.ItemStateActive},
				{ID: "item-archived", VaultID: "vault-dev", Title: "Old SSH Key", Category: onepassword.ItemCategorySSHKey, State: onepassword.ItemStateArchived},
			},
			"vault-empty": {
				{ID: "item-only-login", VaultID: "vault-empty", Title: "Only Login", Category: onepassword.ItemCategoryLogin, State: onepassword.ItemStateActive},
			},
		},
		getAllResp: map[string]onepassword.ItemsGetAllResponse{
			"vault-dev": {
				IndividualResponses: []onepassword.Response[onepassword.Item, onepassword.ItemsGetAllError]{
					{Content: &item1},
					{Content: &item2},
					{Content: &itemCorrupt},
				},
			},
		},
	}

	client := NewSDKClient(AuthConfig{
		AuthMode:            "service-account",
		ServiceAccountToken: "ops_test_token_1234567890",
	})
	client.factory = func(_ context.Context, _ resolvedAuth) (sdkBackend, error) {
		return &fakeBackend{
			vaults: &fakeVaultsAPI{
				list: []onepassword.VaultOverview{
					{ID: "vault-dev", Title: "Dev"},
					{ID: "vault-empty", Title: "Empty"},
				},
			},
			items: fakeItems,
		}, nil
	}

	// Empty vaultIDs makes zero SDK calls.
	emptyRes, err := client.DiscoverSSHKeys(context.Background(), nil)
	if err != nil || len(emptyRes) != 0 {
		t.Fatalf("expected empty result for empty vaultIDs, got (%+v, %v)", emptyRes, err)
	}

	keys, err := client.DiscoverSSHKeys(context.Background(), []string{"vault-dev", "vault-empty", "vault-dev"})
	if err != nil {
		t.Fatalf("DiscoverSSHKeys failed: %v", err)
	}
	if fakeItems.getAllCalls != 1 {
		t.Fatalf("expected exactly 1 batch GetAll call (skipping vault-empty and duplicate vault-dev), got %d", fakeItems.getAllCalls)
	}
	if len(keys) != 2 {
		t.Fatalf("expected 2 discovered SSH keys (corrupt and archived excluded), got %d: %+v", len(keys), keys)
	}

	rawJSON, err := json.Marshal(keys)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	serialized := string(rawJSON)
	for _, forbidden := range []string{privLeak1, privLeak2, "PRIVATE KEY", noteLeak, "alice@dev", "deploy@prod"} {
		if strings.Contains(serialized, forbidden) {
			t.Fatalf("DiscoverSSHKeys leaked forbidden content %q in JSON: %s", forbidden, serialized)
		}
	}

	// Sorted alphabetically by VaultTitle, ItemTitle: "Fallback Public Key Field" then "GitHub Signing".
	if keys[0].ItemID != "item-ssh-2" || keys[0].PublicKey != pub2Canonical || keys[0].OpRef != "op://vault-dev/item-ssh-2/private_key?ssh-format=openssh" || keys[0].VaultTitle != "Dev" {
		t.Fatalf("unexpected keys[0]: %+v", keys[0])
	}
	if keys[1].ItemID != "item-ssh-1" || keys[1].PublicKey != pub1Canonical || keys[1].OpRef != "op://vault-dev/item-ssh-1/private_key?ssh-format=openssh" || keys[1].VaultTitle != "Dev" {
		t.Fatalf("unexpected keys[1]: %+v", keys[1])
	}
}

func TestBuildSSHPrivateKeyOpRef_LocalizedAndSectioned(t *testing.T) {
	secID := "sec_ssh"
	item := onepassword.Item{
		ID:       "itm1",
		VaultID:  "v1",
		Sections: []onepassword.ItemSection{{ID: secID, Title: "Keys"}},
		Fields: []onepassword.ItemField{{
			ID:        "custom_priv_id",
			Title:     "秘密鍵",
			SectionID: &secID,
			FieldType: onepassword.ItemFieldTypeSSHKey,
		}},
	}
	got := buildSSHPrivateKeyOpRef("v1", item)
	want := "op://v1/itm1/sec_ssh/custom_priv_id?ssh-format=openssh"
	if got != want {
		t.Fatalf("buildSSHPrivateKeyOpRef = %q, want %q", got, want)
	}
}

func TestSDKClient_DiscoverSSHKeys_ScrubsSATokenOnError(t *testing.T) {
	const saToken = "ops_SUPER_SECRET_DISCOVER_TOKEN_999"
	client := NewSDKClient(AuthConfig{
		AuthMode:            "service-account",
		ServiceAccountToken: saToken,
	})
	client.factory = func(_ context.Context, _ resolvedAuth) (sdkBackend, error) {
		return &fakeBackend{
			vaults: &fakeVaultsAPI{
				list: []onepassword.VaultOverview{{ID: "v1", Title: "Dev"}},
			},
			items: &fakeItemsAPI{
				listItemsByVault: map[string][]onepassword.ItemOverview{
					"v1": {{ID: "k1", VaultID: "v1", Title: "Key", Category: onepassword.ItemCategorySSHKey}},
				},
				getAllErr: errors.New("forbidden vault access with token " + saToken),
			},
		}, nil
	}

	_, err := client.DiscoverSSHKeys(context.Background(), []string{"v1"})
	if err == nil {
		t.Fatalf("expected error")
	}
	if strings.Contains(err.Error(), saToken) {
		t.Fatalf("SA token leaked in DiscoverSSHKeys error: %s", err.Error())
	}
	if !strings.Contains(err.Error(), "agy-1pass policy set-auth-mode desktop") {
		t.Fatalf("expected desktop-mode hint on SA scope error, got: %s", err.Error())
	}
}
