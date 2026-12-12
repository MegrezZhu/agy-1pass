package opclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/1password/onepassword-sdk-go"
)

const (
	DefaultIntegrationName    = "agy-1pass"
	DefaultIntegrationVersion = "0.1.0"

	EnvAccountName         = "OP_ACCOUNT_NAME"
	EnvServiceAccountToken = "OP_SERVICE_ACCOUNT_TOKEN"
)

// ErrNotConfigured is returned when neither Desktop App account name nor a
// Service Account token is configured.
var ErrNotConfigured = errors.New("1Password authentication is not configured")

// VaultMetadata holds non-secret metadata describing a 1Password vault.
type VaultMetadata struct {
	ID              string `json:"id"`
	Title           string `json:"title"`
	Description     string `json:"description,omitempty"`
	ActiveItemCount uint32 `json:"active_item_count,omitempty"`
}

// ItemMetadata holds non-secret overview metadata describing a 1Password item.
type ItemMetadata struct {
	ID          string   `json:"id"`
	VaultID     string   `json:"vault_id"`
	Title       string   `json:"title"`
	Category    string   `json:"category"`
	Websites    []string `json:"websites,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	OpRefPrefix string   `json:"op_ref_prefix"`
}

// FieldMetadata holds non-secret structural metadata for a single field on an item.
// SECURITY INVARIANT: FieldMetadata intentionally has NO value, note, or TOTP code fields.
type FieldMetadata struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Section   string `json:"section,omitempty"`
	FieldType string `json:"field_type"`
	OpRef     string `json:"op_ref"`
}

// ItemDetailMetadata holds non-secret metadata for an item and its field structure.
// SECURITY INVARIANT: ItemDetailMetadata intentionally omits notes, field values,
// TOTP codes, SSH private key attributes, addresses, and file contents.
type ItemDetailMetadata struct {
	ID          string          `json:"id"`
	VaultID     string          `json:"vault_id"`
	Title       string          `json:"title"`
	Category    string          `json:"category"`
	Websites    []string        `json:"websites,omitempty"`
	Tags        []string        `json:"tags,omitempty"`
	OpRefPrefix string          `json:"op_ref_prefix"`
	Fields      []FieldMetadata `json:"fields,omitempty"`
}

// EnvironmentMetadata holds non-secret metadata for a 1Password Environment.
type EnvironmentMetadata struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// EnvironmentSecretMetadata holds non-secret metadata for a variable in a 1Password Environment.
// SECURITY INVARIANT: Value is intentionally omitted even for non-concealed variables.
type EnvironmentSecretMetadata struct {
	Name      string `json:"name"`
	Concealed bool   `json:"concealed"`
}

// Client defines the 1Password operations used by the agy-1pass broker.
//
// Listing and inspection methods return metadata ONLY (zero secret values).
// ResolveSecret and ResolveEnvironment are strictly broker-internal and MUST
// NEVER be exposed directly to MCP callers.
type Client interface {
	ListVaults(ctx context.Context) ([]VaultMetadata, error)
	ListItems(ctx context.Context, vaultID string) ([]ItemMetadata, error)
	GetItemMetadata(ctx context.Context, vaultID, itemID string) (*ItemDetailMetadata, error)
	ListEnvironments(ctx context.Context) ([]EnvironmentMetadata, error)
	ListEnvironmentSecretNames(ctx context.Context, envID string) ([]EnvironmentSecretMetadata, error)

	// Broker-internal resolution methods (ONLY for authenticated_http and run_with_secrets).
	ResolveSecret(ctx context.Context, opRef string) (string, error)
	ResolveEnvironment(ctx context.Context, envID string) (map[string]string, error)
}

// AuthConfig configures lazy authentication for SDKClient.
type AuthConfig struct {
	// AccountName is the static 1Password Desktop account name or UUID.
	AccountName string
	// AccountNameFunc dynamically supplies the 1Password Desktop account name
	// (for example, from ${PLUGIN_DATA}/policy.json).
	AccountNameFunc func() string
	// ServiceAccountToken is an optional static fallback for headless service account auth.
	ServiceAccountToken string
	// IntegrationName defaults to DefaultIntegrationName.
	IntegrationName string
	// IntegrationVersion defaults to DefaultIntegrationVersion.
	IntegrationVersion string
}

// AuthMode identifies which 1Password SDK authentication mode was selected.
type AuthMode string

const (
	AuthModeDesktop        AuthMode = "desktop"
	AuthModeServiceAccount AuthMode = "service_account"
)

type resolvedAuth struct {
	mode               AuthMode
	accountName        string
	serviceToken       string
	integrationName    string
	integrationVersion string
	cacheKey           string
}

// sdkBackend abstracts the underlying 1Password Go SDK client for testability.
type sdkBackend interface {
	Vaults() onepassword.VaultsAPI
	Items() onepassword.ItemsAPI
	Secrets() onepassword.SecretsAPI
	Environments() onepassword.EnvironmentsAPI
}

type backendFactory func(ctx context.Context, auth resolvedAuth) (sdkBackend, error)

// SDKClient wraps github.com/1password/onepassword-sdk-go with lazy initialization
// and strict in-process metadata stripping.
type SDKClient struct {
	cfg     AuthConfig
	factory backendFactory
	getenv  func(string) string

	mu       sync.Mutex
	backend  sdkBackend
	cacheKey string
}

// NewSDKClient creates a lazily initialized 1Password SDK client.
// No IPC connection or biometric prompt occurs until the first operation is invoked.
func NewSDKClient(cfg AuthConfig) *SDKClient {
	return &SDKClient{
		cfg:     cfg,
		factory: defaultBackendFactory,
		getenv:  os.Getenv,
	}
}

func defaultBackendFactory(ctx context.Context, auth resolvedAuth) (sdkBackend, error) {
	opts := []onepassword.ClientOption{
		onepassword.WithIntegrationInfo(auth.integrationName, auth.integrationVersion),
	}
	switch auth.mode {
	case AuthModeDesktop:
		opts = append(opts, onepassword.WithDesktopAppIntegration(auth.accountName))
	case AuthModeServiceAccount:
		opts = append(opts, onepassword.WithServiceAccountToken(auth.serviceToken))
	default:
		return nil, fmt.Errorf("unsupported 1Password auth mode: %q", auth.mode)
	}
	client, err := onepassword.NewClient(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("1Password SDK initialization failed (%s auth): %w", auth.mode, err)
	}
	return client, nil
}

func (c *SDKClient) resolveAuth() (resolvedAuth, error) {
	getenv := c.getenv
	if getenv == nil {
		getenv = os.Getenv
	}

	integrationName := strings.TrimSpace(c.cfg.IntegrationName)
	if integrationName == "" {
		integrationName = DefaultIntegrationName
	}
	integrationVersion := strings.TrimSpace(c.cfg.IntegrationVersion)
	if integrationVersion == "" {
		integrationVersion = DefaultIntegrationVersion
	}

	accountName := strings.TrimSpace(c.cfg.AccountName)
	if accountName == "" && c.cfg.AccountNameFunc != nil {
		accountName = strings.TrimSpace(c.cfg.AccountNameFunc())
	}
	if accountName == "" {
		accountName = strings.TrimSpace(getenv(EnvAccountName))
	}

	if accountName != "" {
		return resolvedAuth{
			mode:               AuthModeDesktop,
			accountName:        accountName,
			integrationName:    integrationName,
			integrationVersion: integrationVersion,
			cacheKey:           "desktop:" + accountName,
		}, nil
	}

	token := strings.TrimSpace(c.cfg.ServiceAccountToken)
	if token == "" {
		token = strings.TrimSpace(getenv(EnvServiceAccountToken))
	}
	if token != "" {
		sum := sha256.Sum256([]byte(token))
		return resolvedAuth{
			mode:               AuthModeServiceAccount,
			serviceToken:       token,
			integrationName:    integrationName,
			integrationVersion: integrationVersion,
			cacheKey:           "sa:" + hex.EncodeToString(sum[:8]),
		}, nil
	}

	return resolvedAuth{}, fmt.Errorf(
		"%w: run `agy-1pass policy set-account` (no arguments) to interactively auto-detect your 1Password Desktop Account ID, "+
			"or pass an explicit account name/ID (`agy-1pass policy set-account \"<account-name>\"`), or set %s, "+
			"and enable 1Password Desktop > Settings > Developer > Integrate with other apps "+
			"(or set %s for headless Service Account access)",
		ErrNotConfigured, EnvAccountName, EnvServiceAccountToken,
	)
}

func (c *SDKClient) ensureBackend(ctx context.Context) (sdkBackend, error) {
	auth, err := c.resolveAuth()
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.backend != nil && c.cacheKey == auth.cacheKey {
		return c.backend, nil
	}

	factory := c.factory
	if factory == nil {
		factory = defaultBackendFactory
	}
	b, err := factory(ctx, auth)
	if err != nil {
		if auth.mode == AuthModeDesktop && IsAccountNotFoundError(err) {
			return nil, FormatAccountNotFoundHint(auth.accountName, err)
		}
		return nil, err
	}
	c.backend = b
	c.cacheKey = auth.cacheKey
	return b, nil
}

// ListVaults returns metadata for all vaults accessible to the authenticated account.
func (c *SDKClient) ListVaults(ctx context.Context) ([]VaultMetadata, error) {
	b, err := c.ensureBackend(ctx)
	if err != nil {
		return nil, err
	}
	vaults, err := b.Vaults().List(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list 1Password vaults: %w", err)
	}
	out := make([]VaultMetadata, 0, len(vaults))
	for _, v := range vaults {
		out = append(out, VaultMetadata{
			ID:              v.ID,
			Title:           v.Title,
			Description:     v.Description,
			ActiveItemCount: v.ActiveItemCount,
		})
	}
	return out, nil
}

// ListItems returns non-secret overview metadata for active items in a vault.
func (c *SDKClient) ListItems(ctx context.Context, vaultID string) ([]ItemMetadata, error) {
	if strings.TrimSpace(vaultID) == "" {
		return nil, errors.New("vaultID is required")
	}
	b, err := c.ensureBackend(ctx)
	if err != nil {
		return nil, err
	}
	filter := onepassword.NewItemListFilterTypeVariantByState(&onepassword.ItemListFilterByStateInner{
		Active:   true,
		Archived: false,
	})
	items, err := b.Items().List(ctx, vaultID, filter)
	if err != nil {
		return nil, fmt.Errorf("failed to list items in vault %q: %w", vaultID, err)
	}
	out := make([]ItemMetadata, 0, len(items))
	for _, it := range items {
		if it.State != "" && it.State != onepassword.ItemStateActive {
			continue
		}
		out = append(out, itemOverviewToMetadata(it))
	}
	return out, nil
}

// GetItemMetadata fetches an item and strips ALL field values, notes, TOTP codes,
// address/SSH details, and file contents in-process before returning.
func (c *SDKClient) GetItemMetadata(ctx context.Context, vaultID, itemID string) (*ItemDetailMetadata, error) {
	if strings.TrimSpace(vaultID) == "" || strings.TrimSpace(itemID) == "" {
		return nil, errors.New("vaultID and itemID are required")
	}
	b, err := c.ensureBackend(ctx)
	if err != nil {
		return nil, err
	}
	item, err := b.Items().Get(ctx, vaultID, itemID)
	if err != nil {
		return nil, fmt.Errorf("failed to inspect item metadata %q in vault %q: %w", itemID, vaultID, err)
	}
	return StripItemMetadata(item), nil
}

// ListEnvironments returns metadata for all accessible 1Password Environments.
func (c *SDKClient) ListEnvironments(ctx context.Context) ([]EnvironmentMetadata, error) {
	b, err := c.ensureBackend(ctx)
	if err != nil {
		return nil, err
	}
	envs, err := b.Environments().List(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list 1Password Environments: %w", err)
	}
	out := make([]EnvironmentMetadata, 0, len(envs))
	for _, e := range envs {
		out = append(out, EnvironmentMetadata{
			ID:   e.ID,
			Name: e.Name,
		})
	}
	return out, nil
}

// ListEnvironmentSecretNames lists ONLY secret variable names for an Environment.
// SECURITY INVARIANT: Always calls SDK ListSecrets with reveal=false AND strips
// any Value field in-process before returning.
func (c *SDKClient) ListEnvironmentSecretNames(ctx context.Context, envID string) ([]EnvironmentSecretMetadata, error) {
	if strings.TrimSpace(envID) == "" {
		return nil, errors.New("environment ID or name is required")
	}
	b, err := c.ensureBackend(ctx)
	if err != nil {
		return nil, err
	}
	// CRITICAL: reveal MUST be false.
	secrets, err := b.Environments().ListSecrets(ctx, envID, false)
	if err != nil {
		return nil, fmt.Errorf("failed to list secret names for Environment %q: %w", envID, err)
	}
	return StripEnvironmentSecretMetadata(secrets), nil
}

// ResolveSecret resolves a single op:// secret reference.
// BROKER-INTERNAL ONLY: Never expose this return value directly to MCP clients.
func (c *SDKClient) ResolveSecret(ctx context.Context, opRef string) (string, error) {
	if !strings.HasPrefix(opRef, "op://") {
		return "", fmt.Errorf("invalid secret reference: must start with op://")
	}
	b, err := c.ensureBackend(ctx)
	if err != nil {
		return "", err
	}
	val, err := b.Secrets().Resolve(ctx, opRef)
	if err != nil {
		return "", fmt.Errorf("failed to resolve secret reference %q: %w", opRef, err)
	}
	return val, nil
}

// ResolveEnvironment resolves all environment variables for an allowlisted Environment.
// BROKER-INTERNAL ONLY: Used exclusively to build in-memory subprocess env for run_with_secrets.
func (c *SDKClient) ResolveEnvironment(ctx context.Context, envID string) (map[string]string, error) {
	if strings.TrimSpace(envID) == "" {
		return nil, errors.New("environment ID or name is required")
	}
	b, err := c.ensureBackend(ctx)
	if err != nil {
		return nil, err
	}
	secrets, err := b.Environments().ListSecrets(ctx, envID, true)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve Environment %q: %w", envID, err)
	}
	out := make(map[string]string, len(secrets))
	for _, s := range secrets {
		if s.Name == "" {
			continue
		}
		out[s.Name] = s.Value
	}
	return out, nil
}

func itemOverviewToMetadata(it onepassword.ItemOverview) ItemMetadata {
	websites := make([]string, 0, len(it.Websites))
	for _, w := range it.Websites {
		if u := strings.TrimSpace(w.URL); u != "" {
			websites = append(websites, u)
		}
	}
	var tags []string
	if len(it.Tags) > 0 {
		tags = append([]string(nil), it.Tags...)
	}
	return ItemMetadata{
		ID:          it.ID,
		VaultID:     it.VaultID,
		Title:       it.Title,
		Category:    string(it.Category),
		Websites:    websites,
		Tags:        tags,
		OpRefPrefix: fmt.Sprintf("op://%s/%s", it.VaultID, it.ID),
	}
}

// StripItemMetadata converts a full 1Password Item into strict metadata-only form.
// ALL field values, notes, TOTP codes, SSH keys, addresses, and file data are discarded.
func StripItemMetadata(item onepassword.Item) *ItemDetailMetadata {
	sectionTitles := make(map[string]string, len(item.Sections))
	for _, sec := range item.Sections {
		sectionTitles[sec.ID] = sec.Title
	}

	websites := make([]string, 0, len(item.Websites))
	for _, w := range item.Websites {
		if u := strings.TrimSpace(w.URL); u != "" {
			websites = append(websites, u)
		}
	}

	var tags []string
	if len(item.Tags) > 0 {
		tags = append([]string(nil), item.Tags...)
	}

	fields := make([]FieldMetadata, 0, len(item.Fields))
	for _, f := range item.Fields {
		var sectionLabel string
		var sectionSeg string
		if f.SectionID != nil && *f.SectionID != "" {
			secID := *f.SectionID
			secTitle := strings.TrimSpace(sectionTitles[secID])
			if secTitle != "" {
				sectionLabel = secTitle
			} else {
				sectionLabel = secID
			}
			sectionSeg = pickOpRefSegment(secTitle, secID)
		}

		fieldSeg := pickOpRefSegment(f.Title, f.ID)
		var opRef string
		if fieldSeg != "" && isSafeOpRefSegment(item.VaultID) && isSafeOpRefSegment(item.ID) {
			if sectionSeg != "" {
				opRef = fmt.Sprintf("op://%s/%s/%s/%s", item.VaultID, item.ID, sectionSeg, fieldSeg)
			} else {
				opRef = fmt.Sprintf("op://%s/%s/%s", item.VaultID, item.ID, fieldSeg)
			}
		}

		// SECURITY: Explicitly construct FieldMetadata from structural fields only.
		// f.Value and f.Details (including OTP Code, SSHKey, Address) are NEVER read.
		fields = append(fields, FieldMetadata{
			ID:        f.ID,
			Title:     f.Title,
			Section:   sectionLabel,
			FieldType: string(f.FieldType),
			OpRef:     opRef,
		})
	}

	// SECURITY: item.Notes, item.Files, and item.Document are NEVER copied.
	return &ItemDetailMetadata{
		ID:          item.ID,
		VaultID:     item.VaultID,
		Title:       item.Title,
		Category:    string(item.Category),
		Websites:    websites,
		Tags:        tags,
		OpRefPrefix: fmt.Sprintf("op://%s/%s", item.VaultID, item.ID),
		Fields:      fields,
	}
}

// StripEnvironmentSecretMetadata strips all values from EnvironmentSecret entries.
func StripEnvironmentSecretMetadata(secrets []onepassword.EnvironmentSecret) []EnvironmentSecretMetadata {
	out := make([]EnvironmentSecretMetadata, 0, len(secrets))
	for _, s := range secrets {
		// SECURITY: s.Value is intentionally discarded even if s.Concealed is false.
		out = append(out, EnvironmentSecretMetadata{
			Name:      s.Name,
			Concealed: s.Concealed,
		})
	}
	return out
}

func pickOpRefSegment(primary, fallback string) string {
	p := strings.TrimSpace(primary)
	if isSafeOpRefSegment(p) {
		return p
	}
	fb := strings.TrimSpace(fallback)
	if isSafeOpRefSegment(fb) {
		return fb
	}
	return ""
}

func isSafeOpRefSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." {
		return false
	}
	if strings.ContainsAny(seg, "/?#\r\n") {
		return false
	}
	for _, r := range seg {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// FindDesktopIPCLibrary checks the standard OS locations where 1Password Desktop
// installs its SDK IPC shared library (op_sdk_ipc_client.dll / .dylib / .so).
func FindDesktopIPCLibrary() (foundPath string, searched []string) {
	home, _ := os.UserHomeDir()
	switch runtime.GOOS {
	case "darwin":
		searched = []string{
			"/Applications/1Password.app/Contents/Frameworks/libop_sdk_ipc_client.dylib",
			filepath.Join(home, "Applications", "1Password.app", "Contents", "Frameworks", "libop_sdk_ipc_client.dylib"),
		}
	case "linux":
		searched = []string{
			"/usr/bin/1password/libop_sdk_ipc_client.so",
			"/opt/1Password/libop_sdk_ipc_client.so",
			"/snap/bin/1password/libop_sdk_ipc_client.so",
		}
	case "windows":
		if home != "" {
			searched = append(searched,
				filepath.Join(home, "AppData", "Local", "1Password", "op_sdk_ipc_client.dll"),
				filepath.Join(home, "AppData", "Local", "1Password", "app", "8", "op_sdk_ipc_client.dll"),
			)
		}
		if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
			p1 := filepath.Join(localAppData, "1Password", "op_sdk_ipc_client.dll")
			p2 := filepath.Join(localAppData, "1Password", "app", "8", "op_sdk_ipc_client.dll")
			searched = appendUniquePath(searched, p1)
			searched = appendUniquePath(searched, p2)
		}
		searched = append(searched,
			`C:\Program Files\1Password\app\8\op_sdk_ipc_client.dll`,
			`C:\Program Files (x86)\1Password\app\8\op_sdk_ipc_client.dll`,
		)
	}

	for _, candidate := range searched {
		if candidate == "" {
			continue
		}
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, searched
		}
	}
	return "", searched
}

func appendUniquePath(list []string, candidate string) []string {
	for _, existing := range list {
		if strings.EqualFold(existing, candidate) {
			return list
		}
	}
	return append(list, candidate)
}
