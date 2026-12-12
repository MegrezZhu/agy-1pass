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
	"sort"
	"strings"
	"sync"

	"github.com/1password/onepassword-sdk-go"
	"golang.org/x/crypto/ssh"

	"agy-1pass/internal/policy"
	"agy-1pass/internal/scrub"
	"agy-1pass/internal/tokenstore"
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

// SSHKeyItem holds strictly non-secret metadata for a 1Password SSH Key item.
// SECURITY INVARIANT: Private key material is NEVER stored or returned in SSHKeyItem.
type SSHKeyItem struct {
	VaultID    string `json:"vaultId"`
	VaultTitle string `json:"vaultTitle"`
	ItemID     string `json:"itemId"`
	ItemTitle  string `json:"itemTitle"`
	PublicKey  string `json:"publicKey"`
	OpRef      string `json:"opRef"`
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
	DiscoverSSHKeys(ctx context.Context, vaultIDs []string) ([]SSHKeyItem, error)

	// Broker-internal resolution methods (ONLY for authenticated_http, run_with_secrets, and ephemeral sshagent).
	ResolveSecret(ctx context.Context, opRef string) (string, error)
	ResolveEnvironment(ctx context.Context, envID string) (map[string]string, error)
}

// AuthConfig configures lazy authentication for SDKClient.
type AuthConfig struct {
	// AuthMode is an optional static authMode override ("auto", "service-account", "desktop", "desktop-first").
	AuthMode string
	// AuthModeFunc dynamically supplies policy.AuthMode (e.g. from policy.json).
	AuthModeFunc func() string
	// AccountName is the static 1Password Desktop account name or UUID.
	AccountName string
	// AccountNameFunc dynamically supplies the 1Password Desktop account name
	// (for example, from ${PLUGIN_DATA}/policy.json).
	AccountNameFunc func() string
	// ServiceAccountToken is an optional static service account token.
	ServiceAccountToken string
	// ServiceAccountTokenFunc dynamically resolves a stored service account token
	// (for example, from tokenstore OS keyring envelope). Return tokenstore.ErrNotFound
	// when no token is stored; any other error fails closed.
	ServiceAccountTokenFunc func() (token string, source string, err error)
	// IntegrationName defaults to DefaultIntegrationName.
	IntegrationName string
	// IntegrationVersion defaults to DefaultIntegrationVersion.
	IntegrationVersion string
}

// AuthStatus summarizes non-secret authentication configuration for diagnostics
// (`agy-1pass auth status`, `agy-1pass doctor`, and `inspect_manifest`).
type AuthStatus struct {
	AuthMode                 string
	EffectiveBackend         string // "service-account", "desktop", or "not configured"
	ServiceAccountConfigured bool
	ServiceAccountSource     string // "OS keyring", "OP_SERVICE_ACCOUNT_TOKEN env", or "not configured"
	DesktopConfigured        bool
}

// InspectAuthStatus computes read-only auth configuration status without touching
// the OS keyring or initializing the 1Password SDK. NEVER returns token values.
func InspectAuthStatus(pol *policy.Policy, envelopeExists bool, getenv func(string) string) AuthStatus {
	if getenv == nil {
		getenv = os.Getenv
	}
	rawMode := ""
	defaultAcct := ""
	if pol != nil {
		rawMode = pol.AuthMode
		defaultAcct = pol.DefaultAccount
	}
	mode, err := policy.NormalizeAuthMode(rawMode)
	if err != nil {
		mode = rawMode
	}

	saConfigured := false
	saSource := "not configured"
	if envelopeExists {
		saConfigured = true
		saSource = "OS keyring"
	} else if strings.TrimSpace(getenv(EnvServiceAccountToken)) != "" {
		saConfigured = true
		saSource = EnvServiceAccountToken + " env"
	}

	desktopConfigured := strings.TrimSpace(defaultAcct) != "" || strings.TrimSpace(getenv(EnvAccountName)) != ""

	effective := "not configured"
	switch mode {
	case policy.AuthModeAuto:
		if saConfigured {
			effective = "service-account"
		} else if desktopConfigured {
			effective = "desktop"
		}
	case policy.AuthModeServiceAccount:
		if saConfigured {
			effective = "service-account"
		}
	case policy.AuthModeDesktop:
		if desktopConfigured {
			effective = "desktop"
		}
	case policy.AuthModeDesktopFirst:
		if desktopConfigured {
			effective = "desktop"
		} else if saConfigured {
			effective = "service-account"
		}
	default:
		effective = "invalid authMode"
	}

	return AuthStatus{
		AuthMode:                 mode,
		EffectiveBackend:         effective,
		ServiceAccountConfigured: saConfigured,
		ServiceAccountSource:     saSource,
		DesktopConfigured:        desktopConfigured,
	}
}

// AuthMode identifies which 1Password SDK authentication mode was selected.
type AuthMode string

const (
	AuthModeDesktop        AuthMode = "desktop"
	AuthModeServiceAccount AuthMode = "service_account"
)

type resolvedAuth struct {
	mode               AuthMode
	policyAuthMode     string
	accountName        string
	serviceToken       string
	serviceTokenSource string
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

	mu            sync.Mutex
	backend       sdkBackend
	cacheKey      string
	activeSAToken string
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

// ActiveSecrets returns any active broker-internal credential (such as an active
// Service Account token) so callers like mcpserver can scrub it from tool outputs and errors.
func (c *SDKClient) ActiveSecrets() []string {
	c.mu.Lock()
	tok := c.activeSAToken
	c.mu.Unlock()
	if tok == "" {
		return nil
	}
	return []string{tok}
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

	rawMode := strings.TrimSpace(c.cfg.AuthMode)
	if rawMode == "" && c.cfg.AuthModeFunc != nil {
		rawMode = strings.TrimSpace(c.cfg.AuthModeFunc())
	}
	policyMode, err := policy.NormalizeAuthMode(rawMode)
	if err != nil {
		return resolvedAuth{}, err
	}

	resolveDesktop := func() (resolvedAuth, bool) {
		accountName := strings.TrimSpace(c.cfg.AccountName)
		if accountName == "" && c.cfg.AccountNameFunc != nil {
			accountName = strings.TrimSpace(c.cfg.AccountNameFunc())
		}
		if accountName == "" {
			accountName = strings.TrimSpace(getenv(EnvAccountName))
		}
		if accountName == "" {
			return resolvedAuth{}, false
		}
		return resolvedAuth{
			mode:               AuthModeDesktop,
			policyAuthMode:     policyMode,
			accountName:        accountName,
			integrationName:    integrationName,
			integrationVersion: integrationVersion,
			cacheKey:           "desktop:" + accountName,
		}, true
	}

	resolveSA := func() (resolvedAuth, bool, error) {
		token := strings.TrimSpace(c.cfg.ServiceAccountToken)
		source := "config"
		if token == "" && c.cfg.ServiceAccountTokenFunc != nil {
			t, src, err := c.cfg.ServiceAccountTokenFunc()
			if err != nil && !errors.Is(err, tokenstore.ErrNotFound) && !errors.Is(err, os.ErrNotExist) {
				// Fail closed if service-account.enc exists and cannot be decrypted!
				return resolvedAuth{}, false, fmt.Errorf("failed to load stored Service Account token (fail-closed): %w", err)
			}
			if err == nil && strings.TrimSpace(t) != "" {
				token = strings.TrimSpace(t)
				if strings.TrimSpace(src) != "" {
					source = strings.TrimSpace(src)
				} else {
					source = "OS keyring"
				}
			}
		}
		if token == "" {
			if envTok := strings.TrimSpace(getenv(EnvServiceAccountToken)); envTok != "" {
				token = envTok
				source = EnvServiceAccountToken + " env"
			}
		}
		if token == "" {
			return resolvedAuth{}, false, nil
		}
		sum := sha256.Sum256([]byte(token))
		return resolvedAuth{
			mode:               AuthModeServiceAccount,
			policyAuthMode:     policyMode,
			serviceToken:       token,
			serviceTokenSource: source,
			integrationName:    integrationName,
			integrationVersion: integrationVersion,
			cacheKey:           "sa:" + hex.EncodeToString(sum[:8]),
		}, true, nil
	}

	switch policyMode {
	case policy.AuthModeDesktop:
		if auth, ok := resolveDesktop(); ok {
			return auth, nil
		}
		return resolvedAuth{}, fmt.Errorf(
			"%w (authMode=%q): run `agy-1pass policy set-account` (no arguments) to auto-detect your 1Password Desktop Account ID, "+
				"or set %s, and enable 1Password Desktop > Settings > Developer > Integrate with other apps",
			ErrNotConfigured, policyMode, EnvAccountName,
		)

	case policy.AuthModeServiceAccount:
		auth, ok, saErr := resolveSA()
		if saErr != nil {
			return resolvedAuth{}, saErr
		}
		if ok {
			return auth, nil
		}
		return resolvedAuth{}, fmt.Errorf(
			"%w (authMode=%q): run `agy-1pass auth set-service-account` to store a Service Account token in the OS keyring, "+
				"or set %s, or switch authMode via `agy-1pass policy set-auth-mode auto`",
			ErrNotConfigured, policyMode, EnvServiceAccountToken,
		)

	case policy.AuthModeDesktopFirst:
		if auth, ok := resolveDesktop(); ok {
			return auth, nil
		}
		auth, ok, saErr := resolveSA()
		if saErr != nil {
			return resolvedAuth{}, saErr
		}
		if ok {
			return auth, nil
		}

	default: // policy.AuthModeAuto: Service Account > DesktopAuth
		auth, ok, saErr := resolveSA()
		if saErr != nil {
			return resolvedAuth{}, saErr
		}
		if ok {
			return auth, nil
		}
		if dAuth, ok := resolveDesktop(); ok {
			return dAuth, nil
		}
	}

	return resolvedAuth{}, fmt.Errorf(
		"%w: run `agy-1pass auth set-service-account` (for headless/remote Service Account auth) or "+
			"`agy-1pass policy set-account` (no arguments, to auto-detect your 1Password Desktop Account ID), "+
			"or set %s / %s",
		ErrNotConfigured, EnvAccountName, EnvServiceAccountToken,
	)
}

func (c *SDKClient) ensureBackend(ctx context.Context) (sdkBackend, resolvedAuth, error) {
	auth, err := c.resolveAuth()
	if err != nil {
		return nil, resolvedAuth{}, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if auth.mode == AuthModeServiceAccount {
		c.activeSAToken = auth.serviceToken
	} else {
		c.activeSAToken = ""
	}

	if c.backend != nil && c.cacheKey == auth.cacheKey {
		return c.backend, auth, nil
	}

	factory := c.factory
	if factory == nil {
		factory = defaultBackendFactory
	}
	b, err := factory(ctx, auth)
	if err != nil {
		if auth.mode == AuthModeDesktop && IsAccountNotFoundError(err) {
			return nil, auth, FormatAccountNotFoundHint(auth.accountName, err)
		}
		return nil, auth, sanitizeBackendError(auth, err)
	}
	c.backend = b
	c.cacheKey = auth.cacheKey
	return b, auth, nil
}

func sanitizeBackendError(auth resolvedAuth, err error) error {
	if err == nil {
		return nil
	}
	if auth.mode != AuthModeServiceAccount {
		return err
	}
	msg := err.Error()
	if auth.serviceToken != "" {
		msg = scrub.New([]string{auth.serviceToken}).Scrub(msg)
	}
	if isServiceAccountScopeError(msg) {
		return fmt.Errorf(
			"%s (active auth backend: service-account; Service Account vault/Environment permissions are fixed at creation and cannot access Personal/Private vaults — verify this vault/Environment is granted to the Service Account, or switch to DesktopAuth with `agy-1pass policy set-auth-mode desktop`)",
			msg,
		)
	}
	return errors.New(msg)
}

func isServiceAccountScopeError(msg string) bool {
	lower := strings.ToLower(msg)
	for _, needle := range []string{
		"not found",
		"couldn't be found",
		"couldn\u2019t be found",
		"could not be found",
		"permission",
		"unauthorized",
		"forbidden",
		"access denied",
		"does not have access",
		"doesn't have access",
		"cannot access",
		"no access",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// ListVaults returns metadata for all vaults accessible to the authenticated account.
func (c *SDKClient) ListVaults(ctx context.Context) ([]VaultMetadata, error) {
	b, auth, err := c.ensureBackend(ctx)
	if err != nil {
		return nil, err
	}
	vaults, err := b.Vaults().List(ctx)
	if err != nil {
		return nil, sanitizeBackendError(auth, fmt.Errorf("failed to list 1Password vaults: %w", err))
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
	b, auth, err := c.ensureBackend(ctx)
	if err != nil {
		return nil, err
	}
	filter := onepassword.NewItemListFilterTypeVariantByState(&onepassword.ItemListFilterByStateInner{
		Active:   true,
		Archived: false,
	})
	items, err := b.Items().List(ctx, vaultID, filter)
	if err != nil {
		return nil, sanitizeBackendError(auth, fmt.Errorf("failed to list items in vault %q: %w", vaultID, err))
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
	b, auth, err := c.ensureBackend(ctx)
	if err != nil {
		return nil, err
	}
	item, err := b.Items().Get(ctx, vaultID, itemID)
	if err != nil {
		return nil, sanitizeBackendError(auth, fmt.Errorf("failed to inspect item metadata %q in vault %q: %w", itemID, vaultID, err))
	}
	return StripItemMetadata(item), nil
}

// ListEnvironments returns metadata for all accessible 1Password Environments.
func (c *SDKClient) ListEnvironments(ctx context.Context) ([]EnvironmentMetadata, error) {
	b, auth, err := c.ensureBackend(ctx)
	if err != nil {
		return nil, err
	}
	envs, err := b.Environments().List(ctx)
	if err != nil {
		return nil, sanitizeBackendError(auth, fmt.Errorf("failed to list 1Password Environments: %w", err))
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
	b, auth, err := c.ensureBackend(ctx)
	if err != nil {
		return nil, err
	}
	// CRITICAL: reveal MUST be false.
	secrets, err := b.Environments().ListSecrets(ctx, envID, false)
	if err != nil {
		return nil, sanitizeBackendError(auth, fmt.Errorf("failed to list secret names for Environment %q: %w", envID, err))
	}
	return StripEnvironmentSecretMetadata(secrets), nil
}

// ResolveSecret resolves a single op:// secret reference.
// BROKER-INTERNAL ONLY: Never expose this return value directly to MCP clients.
func (c *SDKClient) ResolveSecret(ctx context.Context, opRef string) (string, error) {
	if !strings.HasPrefix(opRef, "op://") {
		return "", fmt.Errorf("invalid secret reference: must start with op://")
	}
	b, auth, err := c.ensureBackend(ctx)
	if err != nil {
		return "", err
	}
	val, err := b.Secrets().Resolve(ctx, opRef)
	if err != nil {
		return "", sanitizeBackendError(auth, fmt.Errorf("failed to resolve secret reference %q: %w", opRef, err))
	}
	return val, nil
}

// ResolveEnvironment resolves all environment variables for an allowlisted Environment.
// BROKER-INTERNAL ONLY: Used exclusively to build in-memory subprocess env for run_with_secrets.
func (c *SDKClient) ResolveEnvironment(ctx context.Context, envID string) (map[string]string, error) {
	if strings.TrimSpace(envID) == "" {
		return nil, errors.New("environment ID or name is required")
	}
	b, auth, err := c.ensureBackend(ctx)
	if err != nil {
		return nil, err
	}
	secrets, err := b.Environments().ListSecrets(ctx, envID, true)
	if err != nil {
		return nil, sanitizeBackendError(auth, fmt.Errorf("failed to resolve Environment %q: %w", envID, err))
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

// DiscoverSSHKeys batch-discovers active SSH Key items in the given vault IDs and
// returns strictly non-secret public-key metadata plus op:// private-key references.
//
// Uses one Items().List call and at most one batch Items().GetAll call per vault.
// SECURITY INVARIANT: Any private key fields returned by GetAll are ignored and
// discarded in-process; only canonicalized OpenSSH public keys are returned.
func (c *SDKClient) DiscoverSSHKeys(ctx context.Context, vaultIDs []string) ([]SSHKeyItem, error) {
	cleanIDs := make([]string, 0, len(vaultIDs))
	seenVault := make(map[string]struct{}, len(vaultIDs))
	for _, id := range vaultIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, dup := seenVault[id]; dup {
			continue
		}
		seenVault[id] = struct{}{}
		cleanIDs = append(cleanIDs, id)
	}
	if len(cleanIDs) == 0 {
		return nil, nil
	}

	b, auth, err := c.ensureBackend(ctx)
	if err != nil {
		return nil, err
	}

	vaultTitles := make(map[string]string, len(cleanIDs))
	vaults, err := b.Vaults().List(ctx)
	if err != nil {
		return nil, sanitizeBackendError(auth, fmt.Errorf("failed to list 1Password vaults for SSH discovery: %w", err))
	}
	for _, v := range vaults {
		vaultTitles[v.ID] = v.Title
	}

	activeFilter := onepassword.NewItemListFilterTypeVariantByState(&onepassword.ItemListFilterByStateInner{
		Active:   true,
		Archived: false,
	})

	discovered := make([]SSHKeyItem, 0)
	for _, vaultID := range cleanIDs {
		if !isSafeOpRefSegment(vaultID) {
			return nil, fmt.Errorf("unsafe vault ID %q for SSH key discovery", vaultID)
		}
		overviews, err := b.Items().List(ctx, vaultID, activeFilter)
		if err != nil {
			return nil, sanitizeBackendError(auth, fmt.Errorf("failed to list items in vault %q: %w", vaultID, err))
		}
		sshItemIDs := make([]string, 0)
		for _, ov := range overviews {
			if ov.State != "" && ov.State != onepassword.ItemStateActive {
				continue
			}
			if ov.Category != onepassword.ItemCategorySSHKey {
				continue
			}
			if strings.TrimSpace(ov.ID) == "" || !isSafeOpRefSegment(ov.ID) {
				continue
			}
			sshItemIDs = append(sshItemIDs, ov.ID)
		}
		if len(sshItemIDs) == 0 {
			continue
		}

		batchResp, err := b.Items().GetAll(ctx, vaultID, sshItemIDs)
		if err != nil {
			return nil, sanitizeBackendError(auth, fmt.Errorf("failed to batch-fetch SSH key items in vault %q: %w", vaultID, err))
		}

		vTitle := vaultTitles[vaultID]
		for _, resp := range batchResp.IndividualResponses {
			if resp.Content == nil {
				continue
			}
			item := *resp.Content
			if item.Category != "" && item.Category != onepassword.ItemCategorySSHKey {
				continue
			}
			if !isSafeOpRefSegment(item.ID) {
				continue
			}
			pubKey, ok := extractNormalizedSSHPublicKey(item)
			if !ok {
				continue
			}
			itemVaultID := strings.TrimSpace(item.VaultID)
			if itemVaultID == "" {
				itemVaultID = vaultID
			}
			if !isSafeOpRefSegment(itemVaultID) {
				continue
			}
			title := vaultTitles[itemVaultID]
			if title == "" {
				title = vTitle
			}
			discovered = append(discovered, SSHKeyItem{
				VaultID:    itemVaultID,
				VaultTitle: title,
				ItemID:     item.ID,
				ItemTitle:  item.Title,
				PublicKey:  pubKey,
				OpRef:      buildSSHPrivateKeyOpRef(itemVaultID, item),
			})
		}
	}

	sort.Slice(discovered, func(i, j int) bool {
		if discovered[i].VaultTitle != discovered[j].VaultTitle {
			return discovered[i].VaultTitle < discovered[j].VaultTitle
		}
		if discovered[i].ItemTitle != discovered[j].ItemTitle {
			return discovered[i].ItemTitle < discovered[j].ItemTitle
		}
		return discovered[i].ItemID < discovered[j].ItemID
	})

	return discovered, nil
}

// buildSSHPrivateKeyOpRef builds a locale-independent op:// secret reference for
// the item's SSH private key field (preferring the stable field ID such as
// "private_key" over localized titles like "私钥" or "private key").
func buildSSHPrivateKeyOpRef(vaultID string, item onepassword.Item) string {
	sectionTitles := make(map[string]string, len(item.Sections))
	for _, sec := range item.Sections {
		sectionTitles[sec.ID] = sec.Title
	}

	var privField *onepassword.ItemField
	for i := range item.Fields {
		if item.Fields[i].FieldType == onepassword.ItemFieldTypeSSHKey {
			privField = &item.Fields[i]
			break
		}
	}
	if privField == nil {
		for i := range item.Fields {
			f := &item.Fields[i]
			if strings.EqualFold(strings.TrimSpace(f.ID), "private_key") ||
				strings.EqualFold(strings.TrimSpace(f.Title), "private key") {
				privField = f
				break
			}
		}
	}

	fieldSeg := "private_key"
	sectionSeg := ""
	if privField != nil {
		if seg := pickOpRefSegment(privField.ID, privField.Title); seg != "" {
			fieldSeg = seg
		}
		if privField.SectionID != nil && *privField.SectionID != "" {
			secID := *privField.SectionID
			sectionSeg = pickOpRefSegment(secID, sectionTitles[secID])
		}
	}

	if sectionSeg != "" {
		return fmt.Sprintf("op://%s/%s/%s/%s?ssh-format=openssh", vaultID, item.ID, sectionSeg, fieldSeg)
	}
	return fmt.Sprintf("op://%s/%s/%s?ssh-format=openssh", vaultID, item.ID, fieldSeg)
}

// extractNormalizedSSHPublicKey extracts and canonicalizes ONLY the OpenSSH public key
// from a 1Password SSH Key item. Private key fields and notes are never read or retained.
func extractNormalizedSSHPublicKey(item onepassword.Item) (string, bool) {
	// Pass 1: Prefer structured SSHKeyAttributes.PublicKey on ItemFieldDetails.
	for _, f := range item.Fields {
		if f.Details != nil && f.Details.Type == onepassword.ItemFieldDetailsTypeVariantSSHKey {
			if attrs := safeSSHKeyDetails(f.Details); attrs != nil {
				if norm, ok := normalizeSSHPublicKey(attrs.PublicKey); ok {
					return norm, true
				}
			}
		}
	}

	// Pass 2: Fallback to explicit public_key / "public key" field value.
	// SECURITY: Only inspect fields explicitly named public_key / "public key" (never private_key).
	for _, f := range item.Fields {
		if f.FieldType == onepassword.ItemFieldTypeSSHKey {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(f.ID), "public_key") ||
			strings.EqualFold(strings.TrimSpace(f.Title), "public key") {
			if norm, ok := normalizeSSHPublicKey(f.Value); ok {
				return norm, true
			}
		}
	}

	return "", false
}

// safeSSHKeyDetails guards against onepassword-sdk-go v0.5.0 ItemFieldDetails.SSHKey()
// dereferencing a nil double-pointer if content was not initialized.
func safeSSHKeyDetails(d *onepassword.ItemFieldDetails) (attrs *onepassword.SSHKeyAttributes) {
	if d == nil || d.Type != onepassword.ItemFieldDetailsTypeVariantSSHKey {
		return nil
	}
	defer func() {
		if recover() != nil {
			attrs = nil
		}
	}()
	return d.SSHKey()
}

func normalizeSSHPublicKey(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false
	}
	// Reject PEM private key material defensively before parsing.
	if strings.Contains(trimmed, "PRIVATE KEY") {
		return "", false
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(trimmed))
	if err != nil || pub == nil {
		return "", false
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), true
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
