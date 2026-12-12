package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"agy-1pass/internal/httpproxy"
	"agy-1pass/internal/opclient"
	"agy-1pass/internal/policy"
	"agy-1pass/internal/runner"
	"agy-1pass/internal/scrub"
)

const (
	ServerName    = "agy-1pass-broker"
	ServerVersion = "0.1.0"

	defaultSearchLimit = 25
	maxSearchLimit     = 50
)

var headerPlaceholderRe = regexp.MustCompile(`\{\{([^{}]+)\}\}`)

// Config configures the agy-1pass secretless MCP broker server.
type Config struct {
	// PolicyPath overrides policy.DefaultPolicyPath() when non-empty.
	PolicyPath string
	// OpClient provides 1Password metadata queries and broker-internal resolution.
	OpClient opclient.Client
	// HTTPClient performs SSRF-hardened, header-injected, scrubbed HTTPS requests.
	// Defaults to httpproxy.NewClient() when nil.
	HTTPClient *httpproxy.Client
	// RunnerFunc executes validated subprocesses with scrubbed output.
	// Defaults to runner.Run when nil.
	RunnerFunc func(ctx context.Context, req runner.RunRequest) (*runner.RunResult, error)
}

// Broker implements the agy-1pass secretless MCP server.
// SECURITY INVARIANT: Exposes ZERO raw-secret retrieval tools.
type Broker struct {
	policyPath string
	op         opclient.Client
	httpClient *httpproxy.Client
	runnerFunc func(ctx context.Context, req runner.RunRequest) (*runner.RunResult, error)
	server     *mcp.Server
}

// New creates a new secretless MCP broker server with all 7 metadata/execution tools registered.
func New(cfg Config) (*Broker, error) {
	if cfg.OpClient == nil {
		return nil, errors.New("mcpserver: OpClient is required")
	}
	policyPath := strings.TrimSpace(cfg.PolicyPath)
	if policyPath == "" {
		policyPath = policy.DefaultPolicyPath()
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = httpproxy.NewClient()
	}
	runnerFn := cfg.RunnerFunc
	if runnerFn == nil {
		runnerFn = runner.Run
	}

	b := &Broker{
		policyPath: policyPath,
		op:         cfg.OpClient,
		httpClient: httpClient,
		runnerFunc: runnerFn,
	}

	srv := mcp.NewServer(&mcp.Implementation{
		Name:    ServerName,
		Title:   "1Password Secretless Broker for Antigravity",
		Version: ServerVersion,
	}, nil)

	b.registerTools(srv)
	b.server = srv
	return b, nil
}

// MCPServer returns the underlying *mcp.Server (useful for in-memory transport tests).
func (b *Broker) MCPServer() *mcp.Server {
	return b.server
}

// RunStdio serves the MCP protocol over stdin/stdout until ctx is cancelled or EOF.
func (b *Broker) RunStdio(ctx context.Context) error {
	return b.server.Run(ctx, &mcp.StdioTransport{})
}

func boolPtr(v bool) *bool { return &v }

func (b *Broker) registerTools(s *mcp.Server) {
	// 1. list_environments
	mcp.AddTool(s, &mcp.Tool{
		Name:        "list_environments",
		Description: "List ONLY 1Password Environments allowlisted in local policy.json (default-deny). Returns metadata (id, name) only, never secret values.",
		Annotations: &mcp.ToolAnnotations{
			Title:          "List Allowlisted 1Password Environments",
			ReadOnlyHint:   true,
			IdempotentHint: true,
			OpenWorldHint:  boolPtr(false),
		},
	}, b.handleListEnvironments)

	// 2. list_environment_secrets
	mcp.AddTool(s, &mcp.Tool{
		Name:        "list_environment_secrets",
		Description: "List secret variable NAMES only (reveal=false) for an allowlisted 1Password Environment. Never returns secret values.",
		Annotations: &mcp.ToolAnnotations{
			Title:          "List Environment Secret Names",
			ReadOnlyHint:   true,
			IdempotentHint: true,
			OpenWorldHint:  boolPtr(false),
		},
	}, b.handleListEnvironmentSecrets)

	// 3. search_secrets
	mcp.AddTool(s, &mcp.Tool{
		Name:        "search_secrets",
		Description: "Search ONLY allowlisted 1Password vaults for item metadata (vault_id, vault_title, item_id, title, category, websites, op_ref_prefix, and optional stripped field metadata). Never returns secret values, notes, or TOTP codes.",
		Annotations: &mcp.ToolAnnotations{
			Title:          "Search Allowlisted 1Password Metadata",
			ReadOnlyHint:   true,
			IdempotentHint: true,
			OpenWorldHint:  boolPtr(false),
		},
	}, b.handleSearchSecrets)

	// 4. find_login_hint
	mcp.AddTool(s, &mcp.Tool{
		Name:        "find_login_hint",
		Description: "Search allowlisted 1Password vaults for Login items matching a domain and return ONLY {vault_title, item_title, url} to assist human pause-and-resume browser sign-in. Never returns usernames, passwords, or TOTP codes.",
		Annotations: &mcp.ToolAnnotations{
			Title:          "Find Non-Secret Website Login Hint",
			ReadOnlyHint:   true,
			IdempotentHint: true,
			OpenWorldHint:  boolPtr(false),
		},
	}, b.handleFindLoginHint)

	// 5. inspect_manifest
	mcp.AddTool(s, &mcp.Tool{
		Name:        "inspect_manifest",
		Description: "Inspect agy-1pass.json (and optional agy-1pass.local.json) in project_dir and report declared secret aliases, op:// references, and whether each vault, Environment, and egress host is approved in local policy.json.",
		Annotations: &mcp.ToolAnnotations{
			Title:          "Inspect Project Secret Manifest",
			ReadOnlyHint:   true,
			IdempotentHint: true,
			OpenWorldHint:  boolPtr(false),
		},
	}, b.handleInspectManifest)

	// 6. authenticated_http
	mcp.AddTool(s, &mcp.Tool{
		Name:        "authenticated_http",
		Description: "Perform an SSRF-hardened HTTPS request injecting {{ALIAS}} or {{op://vault/item/field}} secret placeholders into request headers ONLY. Enforces local policy.json vault and host allowlists (project manifests cannot self-approve hosts), disables redirects, and scrubs all resolved secrets (across multiple encodings) from response headers, body, and errors.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Authenticated HTTPS Request (Secretless)",
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(false),
			OpenWorldHint:   boolPtr(true),
		},
	}, b.handleAuthenticatedHTTP)

	// 7. run_with_secrets
	mcp.AddTool(s, &mcp.Tool{
		Name:        "run_with_secrets",
		Description: "Execute a validated local command directly (no shell wrapper) with allowlisted 1Password secrets and/or Environment variables injected into its in-memory environment only. Blocks env-dumping commands and scrubs all injected secret values (across multiple encodings) from stdout and stderr.",
		Annotations: &mcp.ToolAnnotations{
			Title:           "Run Local Command With Injected Secrets",
			ReadOnlyHint:    false,
			DestructiveHint: boolPtr(true),
			OpenWorldHint:   boolPtr(true),
		},
	}, b.handleRunWithSecrets)
}

func (b *Broker) loadPolicy() (*policy.Policy, error) {
	pol, err := policy.LoadPolicy(b.policyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load local policy %q (fail-closed): %w", b.policyPath, err)
	}
	return pol, nil
}

// --- Tool 1: list_environments ---

type ListEnvironmentsInput struct{}

type ListEnvironmentsOutput struct {
	Environments []opclient.EnvironmentMetadata `json:"environments"`
	Message      string                         `json:"message,omitempty"`
}

func (b *Broker) handleListEnvironments(ctx context.Context, _ *mcp.CallToolRequest, _ ListEnvironmentsInput) (*mcp.CallToolResult, ListEnvironmentsOutput, error) {
	pol, err := b.loadPolicy()
	if err != nil {
		return nil, ListEnvironmentsOutput{}, err
	}
	if len(pol.AllowedEnvironments) == 0 {
		return nil, ListEnvironmentsOutput{
			Environments: []opclient.EnvironmentMetadata{},
			Message:      "No 1Password Environments are allowlisted in policy.json (default-deny). Run `agy-1pass policy allow-env <env-id-or-name>` to approve an Environment.",
		}, nil
	}

	allEnvs, err := b.op.ListEnvironments(ctx)
	if err != nil {
		return nil, ListEnvironmentsOutput{}, err
	}

	allowed := make([]opclient.EnvironmentMetadata, 0, len(allEnvs))
	for _, env := range allEnvs {
		if pol.IsEnvironmentAllowed(env.ID, env.Name) {
			allowed = append(allowed, env)
		}
	}

	out := ListEnvironmentsOutput{Environments: allowed}
	if len(allowed) == 0 {
		out.Message = "None of the accessible 1Password Environments matched allowedEnvironments in policy.json. Run `agy-1pass policy show` or `agy-1pass policy allow-env <env-id-or-name>`."
	}
	return nil, out, nil
}

// --- Tool 2: list_environment_secrets ---

type ListEnvironmentSecretsInput struct {
	Environment string `json:"environment" jsonschema:"Allowlisted 1Password Environment ID or name"`
}

type ListEnvironmentSecretsOutput struct {
	Environment string                               `json:"environment"`
	Secrets     []opclient.EnvironmentSecretMetadata `json:"secrets"`
	Message     string                               `json:"message,omitempty"`
}

func (b *Broker) handleListEnvironmentSecrets(ctx context.Context, _ *mcp.CallToolRequest, input ListEnvironmentSecretsInput) (*mcp.CallToolResult, ListEnvironmentSecretsOutput, error) {
	envRef := strings.TrimSpace(input.Environment)
	if envRef == "" {
		return nil, ListEnvironmentSecretsOutput{}, errors.New("environment is required")
	}

	pol, err := b.loadPolicy()
	if err != nil {
		return nil, ListEnvironmentSecretsOutput{}, err
	}
	resolvedEnvID, err := b.verifyAllowedEnvironment(ctx, pol, envRef)
	if err != nil {
		return nil, ListEnvironmentSecretsOutput{}, err
	}

	secrets, err := b.op.ListEnvironmentSecretNames(ctx, resolvedEnvID)
	if err != nil {
		return nil, ListEnvironmentSecretsOutput{}, err
	}
	if secrets == nil {
		secrets = []opclient.EnvironmentSecretMetadata{}
	}

	return nil, ListEnvironmentSecretsOutput{
		Environment: envRef,
		Secrets:     secrets,
	}, nil
}

func (b *Broker) verifyAllowedEnvironment(ctx context.Context, pol *policy.Policy, envRef string) (string, error) {
	if len(pol.AllowedEnvironments) == 0 {
		return "", fmt.Errorf(
			"Environment %q is denied: no Environments are allowlisted in policy.json (default-deny). Run `agy-1pass policy allow-env %s` to approve it",
			envRef, envRef,
		)
	}
	if pol.IsEnvironmentAllowed(envRef, envRef) {
		return envRef, nil
	}
	// Resolve Environment ID <-> Name via 1Password metadata so allowlisting by
	// name works even when a caller supplies an ID (and vice versa).
	envs, err := b.op.ListEnvironments(ctx)
	if err != nil {
		return "", fmt.Errorf("Environment %q is not directly allowlisted and could not be verified: %w", envRef, err)
	}
	for _, env := range envs {
		if env.ID == envRef || strings.EqualFold(env.Name, envRef) {
			if pol.IsEnvironmentAllowed(env.ID, env.Name) {
				return env.ID, nil
			}
			break
		}
	}
	return "", fmt.Errorf(
		"Environment %q is not allowlisted in policy.json (default-deny). Run `agy-1pass policy allow-env %s` to approve it",
		envRef, envRef,
	)
}

// --- Tool 3: search_secrets ---

type SearchSecretsInput struct {
	Query         string `json:"query,omitempty" jsonschema:"Optional case-insensitive substring matched against item title, tags, or website URLs"`
	Category      string `json:"category,omitempty" jsonschema:"Optional 1Password item category filter (e.g. Login, ApiCredentials, Password, Database)"`
	Domain        string `json:"domain,omitempty" jsonschema:"Optional website domain filter (e.g. github.com, api.openai.com)"`
	IncludeFields bool   `json:"include_fields,omitempty" jsonschema:"If true, include stripped field metadata (id, title, section, field_type, op_ref) with all values, notes, and TOTP codes removed"`
	Limit         int    `json:"limit,omitempty" jsonschema:"Maximum number of items to return (default 25, max 50)"`
}

type SearchSecretItem struct {
	VaultID     string                   `json:"vault_id"`
	VaultTitle  string                   `json:"vault_title"`
	ItemID      string                   `json:"item_id"`
	Title       string                   `json:"title"`
	Category    string                   `json:"category"`
	Websites    []string                 `json:"websites,omitempty"`
	Tags        []string                 `json:"tags,omitempty"`
	OpRefPrefix string                   `json:"op_ref_prefix"`
	Fields      []opclient.FieldMetadata `json:"fields,omitempty"`
}

type SearchSecretsOutput struct {
	Items   []SearchSecretItem `json:"items"`
	Message string             `json:"message,omitempty"`
}

func (b *Broker) handleSearchSecrets(ctx context.Context, _ *mcp.CallToolRequest, input SearchSecretsInput) (*mcp.CallToolResult, SearchSecretsOutput, error) {
	pol, err := b.loadPolicy()
	if err != nil {
		return nil, SearchSecretsOutput{}, err
	}
	if len(pol.AllowedVaults) == 0 {
		return nil, SearchSecretsOutput{
			Items:   []SearchSecretItem{},
			Message: "No 1Password vaults are allowlisted in policy.json (default-deny). Run `agy-1pass policy allow-vault <vault-id-or-name>` to approve a vault.",
		}, nil
	}

	limit := input.Limit
	if limit <= 0 {
		limit = defaultSearchLimit
	}
	if limit > maxSearchLimit {
		limit = maxSearchLimit
	}

	vaults, err := b.op.ListVaults(ctx)
	if err != nil {
		return nil, SearchSecretsOutput{}, err
	}

	var allowedVaults []opclient.VaultMetadata
	for _, v := range vaults {
		if pol.IsVaultAllowed(v.ID, v.Title) {
			allowedVaults = append(allowedVaults, v)
		}
	}
	if len(allowedVaults) == 0 {
		return nil, SearchSecretsOutput{
			Items:   []SearchSecretItem{},
			Message: "None of the accessible 1Password vaults matched allowedVaults in policy.json. Run `agy-1pass policy show` or `agy-1pass policy allow-vault <vault-id-or-name>`.",
		}, nil
	}

	query := strings.ToLower(strings.TrimSpace(input.Query))
	catFilter := normalizeCategory(input.Category)
	domainFilter := normalizeDomain(input.Domain)

	results := make([]SearchSecretItem, 0)
	for _, v := range allowedVaults {
		if len(results) >= limit {
			break
		}
		items, err := b.op.ListItems(ctx, v.ID)
		if err != nil {
			return nil, SearchSecretsOutput{}, err
		}
		for _, it := range items {
			if len(results) >= limit {
				break
			}
			if !matchesSearchFilters(it, query, catFilter, domainFilter) {
				continue
			}

			entry := SearchSecretItem{
				VaultID:     v.ID,
				VaultTitle:  v.Title,
				ItemID:      it.ID,
				Title:       it.Title,
				Category:    it.Category,
				Websites:    it.Websites,
				Tags:        it.Tags,
				OpRefPrefix: it.OpRefPrefix,
			}
			if input.IncludeFields {
				detail, err := b.op.GetItemMetadata(ctx, v.ID, it.ID)
				if err != nil {
					return nil, SearchSecretsOutput{}, err
				}
				entry.Fields = detail.Fields
			}
			results = append(results, entry)
		}
	}

	return nil, SearchSecretsOutput{Items: results}, nil
}

// --- Tool 4: find_login_hint ---

type FindLoginHintInput struct {
	Domain string `json:"domain" jsonschema:"Website domain or URL to search for Login hints (e.g. github.com)"`
}

type LoginHint struct {
	VaultTitle string `json:"vault_title"`
	ItemTitle  string `json:"item_title"`
	URL        string `json:"url"`
}

type FindLoginHintOutput struct {
	Hints   []LoginHint `json:"hints"`
	Message string      `json:"message,omitempty"`
}

func (b *Broker) handleFindLoginHint(ctx context.Context, _ *mcp.CallToolRequest, input FindLoginHintInput) (*mcp.CallToolResult, FindLoginHintOutput, error) {
	domain := normalizeDomain(input.Domain)
	if domain == "" {
		return nil, FindLoginHintOutput{}, errors.New("domain is required")
	}

	pol, err := b.loadPolicy()
	if err != nil {
		return nil, FindLoginHintOutput{}, err
	}
	if len(pol.AllowedVaults) == 0 {
		return nil, FindLoginHintOutput{
			Hints:   []LoginHint{},
			Message: "No 1Password vaults are allowlisted in policy.json (default-deny). Run `agy-1pass policy allow-vault <vault-id-or-name>` to approve a vault.",
		}, nil
	}

	vaults, err := b.op.ListVaults(ctx)
	if err != nil {
		return nil, FindLoginHintOutput{}, err
	}

	hints := make([]LoginHint, 0)
	for _, v := range vaults {
		if !pol.IsVaultAllowed(v.ID, v.Title) {
			continue
		}
		items, err := b.op.ListItems(ctx, v.ID)
		if err != nil {
			return nil, FindLoginHintOutput{}, err
		}
		for _, it := range items {
			if normalizeCategory(it.Category) != "login" {
				continue
			}
			for _, u := range it.Websites {
				if domainMatches(u, domain) {
					// SECURITY: Return ONLY {vault_title, item_title, url}.
					hints = append(hints, LoginHint{
						VaultTitle: v.Title,
						ItemTitle:  it.Title,
						URL:        u,
					})
					break
				}
			}
		}
	}

	msg := "Pause and ask the user to sign in directly in the browser (using 1Password autofill). Never request or type passwords or TOTP codes."
	if len(hints) == 0 {
		msg = fmt.Sprintf("No matching Login items found for domain %q in allowlisted vaults.", domain)
	}
	return nil, FindLoginHintOutput{
		Hints:   hints,
		Message: msg,
	}, nil
}

// --- Tool 5: inspect_manifest ---

type InspectManifestInput struct {
	ProjectDir string `json:"project_dir,omitempty" jsonschema:"Project directory containing agy-1pass.json (defaults to current working directory)"`
}

type HostApprovalStatus struct {
	Host     string `json:"host"`
	Approved bool   `json:"approved"`
}

type ManifestSecretStatus struct {
	Alias                string               `json:"alias"`
	Ref                  string               `json:"ref"`
	ValidRef             bool                 `json:"valid_ref"`
	RefError             string               `json:"ref_error,omitempty"`
	Vault                string               `json:"vault,omitempty"`
	VaultAllowed         bool                 `json:"vault_allowed"`
	ManifestAllowedHosts []HostApprovalStatus `json:"manifest_allowed_hosts,omitempty"`
	PolicyApprovedHosts  []string             `json:"policy_approved_hosts,omitempty"`
}

type InspectManifestOutput struct {
	ProjectDir         string                 `json:"project_dir"`
	ManifestFound      bool                   `json:"manifest_found"`
	PolicyPath         string                 `json:"policy_path"`
	DefaultAccountSet  bool                   `json:"default_account_set"`
	Environment        string                 `json:"environment,omitempty"`
	EnvironmentAllowed bool                   `json:"environment_allowed,omitempty"`
	Secrets            []ManifestSecretStatus `json:"secrets"`
	SuggestedCommands  []string               `json:"suggested_commands,omitempty"`
	Message            string                 `json:"message,omitempty"`
}

func (b *Broker) handleInspectManifest(_ context.Context, _ *mcp.CallToolRequest, input InspectManifestInput) (*mcp.CallToolResult, InspectManifestOutput, error) {
	dir := strings.TrimSpace(input.ProjectDir)
	if dir == "" {
		var err error
		dir, err = os.Getwd()
		if err != nil {
			return nil, InspectManifestOutput{}, fmt.Errorf("failed to resolve working directory: %w", err)
		}
	}

	pol, err := b.loadPolicy()
	if err != nil {
		return nil, InspectManifestOutput{}, err
	}
	manifest, err := policy.LoadManifest(dir)
	if err != nil {
		return nil, InspectManifestOutput{}, fmt.Errorf("failed to load project manifest in %q: %w", dir, err)
	}

	manifestFound := fileExists(filepath.Join(dir, "agy-1pass.json")) || fileExists(filepath.Join(dir, "agy-1pass.local.json"))

	out := InspectManifestOutput{
		ProjectDir:        dir,
		ManifestFound:     manifestFound,
		PolicyPath:        b.policyPath,
		DefaultAccountSet: strings.TrimSpace(pol.DefaultAccount) != "" || strings.TrimSpace(os.Getenv(opclient.EnvAccountName)) != "",
		Secrets:           make([]ManifestSecretStatus, 0, len(manifest.Secrets)),
	}

	seenCmds := make(map[string]struct{})
	addCmd := func(cmd string) {
		if _, ok := seenCmds[cmd]; !ok {
			seenCmds[cmd] = struct{}{}
			out.SuggestedCommands = append(out.SuggestedCommands, cmd)
		}
	}

	if !out.DefaultAccountSet && strings.TrimSpace(os.Getenv(opclient.EnvServiceAccountToken)) == "" {
		addCmd("agy-1pass policy set-account <account-name>")
	}

	if env := strings.TrimSpace(manifest.Environment); env != "" {
		out.Environment = env
		out.EnvironmentAllowed = pol.IsEnvironmentAllowed(env, env)
		if !out.EnvironmentAllowed {
			addCmd(fmt.Sprintf("agy-1pass policy allow-env %s", env))
		}
	}

	aliases := make([]string, 0, len(manifest.Secrets))
	for alias := range manifest.Secrets {
		aliases = append(aliases, alias)
	}
	sort.Strings(aliases)

	for _, alias := range aliases {
		binding := manifest.Secrets[alias]
		status := ManifestSecretStatus{
			Alias: alias,
			Ref:   binding.Ref,
		}

		parsed, parseErr := policy.ParseOpRef(binding.Ref)
		if parseErr != nil {
			status.ValidRef = false
			status.RefError = parseErr.Error()
		} else {
			status.ValidRef = true
			status.Vault = parsed.Vault
			status.VaultAllowed = pol.IsVaultAllowed(parsed.Vault, parsed.Vault)
			if !status.VaultAllowed {
				addCmd(fmt.Sprintf("agy-1pass policy allow-vault %s", parsed.Vault))
			}
		}

		for _, h := range binding.AllowedHosts {
			approved := pol.IsHostAllowed(alias, h) || (status.ValidRef && pol.IsHostAllowed(parsed.Raw, h))
			status.ManifestAllowedHosts = append(status.ManifestAllowedHosts, HostApprovalStatus{
				Host:     h,
				Approved: approved,
			})
			if !approved {
				addCmd(fmt.Sprintf("agy-1pass policy allow-host %s %s", alias, h))
			}
		}

		approvedHosts := collectApprovedHosts(pol, alias, binding.Ref)
		if len(approvedHosts) > 0 {
			status.PolicyApprovedHosts = approvedHosts
		}

		out.Secrets = append(out.Secrets, status)
	}

	if !manifestFound {
		out.Message = fmt.Sprintf("No agy-1pass.json found in %q. You can still use search_secrets on allowlisted vaults or add an agy-1pass.json manifest.", dir)
	} else if len(out.SuggestedCommands) > 0 {
		out.Message = "Some manifest entries are not yet approved in local policy.json. Project manifests cannot self-approve vaults, Environments, or egress hosts; ask the user to run the suggested `agy-1pass policy` commands."
	} else {
		out.Message = "All manifest bindings are approved in local policy.json."
	}

	return nil, out, nil
}

// --- Tool 6: authenticated_http ---

type AuthenticatedHTTPInput struct {
	Method         string            `json:"method" jsonschema:"HTTP method (GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS)"`
	URL            string            `json:"url" jsonschema:"Target HTTPS URL (must NOT contain {{...}} placeholders or userinfo credentials)"`
	Headers        map[string]string `json:"headers,omitempty" jsonschema:"HTTP request headers; {{ALIAS}} or {{op://vault/item/field}} placeholders are resolved in header values only (never Host)"`
	Body           string            `json:"body,omitempty" jsonschema:"Optional request body"`
	ProjectDir     string            `json:"project_dir,omitempty" jsonschema:"Optional project directory containing agy-1pass.json for resolving {{ALIAS}} bindings"`
	TimeoutSeconds int               `json:"timeout_seconds,omitempty" jsonschema:"Optional timeout in seconds (default 30, max 120)"`
}

type AuthenticatedHTTPOutput struct {
	StatusCode int               `json:"status_code"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body"`
	Truncated  bool              `json:"truncated,omitempty"`
}

func (b *Broker) handleAuthenticatedHTTP(ctx context.Context, _ *mcp.CallToolRequest, input AuthenticatedHTTPInput) (*mcp.CallToolResult, AuthenticatedHTTPOutput, error) {
	method := strings.ToUpper(strings.TrimSpace(input.Method))
	if method == "" {
		return nil, AuthenticatedHTTPOutput{}, errors.New("method is required")
	}
	if strings.TrimSpace(input.URL) == "" {
		return nil, AuthenticatedHTTPOutput{}, errors.New("url is required")
	}
	if !hasHeaderSecretPlaceholder(input.Headers) {
		return nil, AuthenticatedHTTPOutput{}, errors.New("authenticated_http requires at least one {{ALIAS}} or {{op://...}} secret placeholder in request headers; it cannot be used as a general unauthenticated HTTP proxy")
	}

	pol, err := b.loadPolicy()
	if err != nil {
		return nil, AuthenticatedHTTPOutput{}, err
	}
	manifest, err := loadOptionalManifest(input.ProjectDir)
	if err != nil {
		return nil, AuthenticatedHTTPOutput{}, err
	}

	var resolvedMu sync.Mutex
	var resolvedValues []string

	resolver := func(rctx context.Context, placeholder, targetHost string) (string, error) {
		opRef, policyKey, err := b.resolveAllowedBinding(rctx, pol, manifest, placeholder)
		if err != nil {
			return "", err
		}

		// SECURITY INVARIANT: ONLY local policy.json authorizes egress hosts.
		// ProjectManifest.Secrets[alias].AllowedHosts is strictly informational
		// and NEVER consulted to authorize egress.
		if !pol.IsHostAllowed(policyKey, targetHost) && !pol.IsHostAllowed(opRef, targetHost) {
			return "", fmt.Errorf(
				"host %q is not approved in local policy.json for secret %q (agy-1pass.json cannot self-approve hosts). "+
					"Run `agy-1pass policy allow-host %s %s` to authorize this host",
				targetHost, policyKey, policyKey, targetHost,
			)
		}

		val, err := b.op.ResolveSecret(rctx, opRef)
		if err != nil {
			return "", err
		}
		resolvedMu.Lock()
		resolvedValues = append(resolvedValues, val)
		resolvedMu.Unlock()
		return val, nil
	}

	resp, err := b.httpClient.Do(ctx, httpproxy.Request{
		Method:         method,
		URL:            input.URL,
		Headers:        input.Headers,
		Body:           input.Body,
		TimeoutSeconds: input.TimeoutSeconds,
	}, resolver)

	resolvedMu.Lock()
	scrubber := scrub.New(resolvedValues)
	resolvedMu.Unlock()

	if err != nil {
		return nil, AuthenticatedHTTPOutput{}, errors.New(scrubber.Scrub(err.Error()))
	}

	// Defense-in-depth scrub in addition to httpproxy's internal scrubbing.
	scrubbedHeaders := make(map[string]string, len(resp.Headers))
	for k, v := range resp.Headers {
		scrubbedHeaders[k] = scrubber.Scrub(v)
	}

	return nil, AuthenticatedHTTPOutput{
		StatusCode: resp.StatusCode,
		Headers:    scrubbedHeaders,
		Body:       scrubber.Scrub(resp.Body),
		Truncated:  resp.Truncated,
	}, nil
}

// --- Tool 7: run_with_secrets ---

type RunWithSecretsInput struct {
	Command        []string `json:"command" jsonschema:"Argv command array executed directly without a shell wrapper (e.g. [\"go\", \"test\", \"./...\"])"`
	Dir            string   `json:"dir,omitempty" jsonschema:"Optional working directory for the command"`
	Secrets        []string `json:"secrets,omitempty" jsonschema:"Optional list of secret aliases (from agy-1pass.json), NAME=ALIAS, NAME=op://..., or op://... references to inject into child process environment"`
	Environment    string   `json:"environment,omitempty" jsonschema:"Optional allowlisted 1Password Environment ID or name to inject into child process environment"`
	ProjectDir     string   `json:"project_dir,omitempty" jsonschema:"Optional project directory containing agy-1pass.json (defaults to dir or working directory)"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty" jsonschema:"Optional timeout in seconds (default 60, max 300)"`
}

type RunWithSecretsOutput struct {
	ExitCode  int    `json:"exit_code"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	TimedOut  bool   `json:"timed_out,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

func (b *Broker) handleRunWithSecrets(ctx context.Context, _ *mcp.CallToolRequest, input RunWithSecretsInput) (*mcp.CallToolResult, RunWithSecretsOutput, error) {
	// Require at least one non-empty secret or Environment so run_with_secrets
	// cannot be abused to run arbitrary host commands outside the agent sandbox.
	envRef := strings.TrimSpace(input.Environment)
	var nonEmptySecrets []string
	for _, rawSpec := range input.Secrets {
		if spec := strings.TrimSpace(rawSpec); spec != "" {
			nonEmptySecrets = append(nonEmptySecrets, spec)
		}
	}
	if envRef == "" && len(nonEmptySecrets) == 0 {
		return nil, RunWithSecretsOutput{}, errors.New("run_with_secrets requires at least one secret or environment; use run_command for normal commands")
	}

	// Validate command BEFORE touching policy or 1Password SDK.
	if err := runner.ValidateCommand(input.Command); err != nil {
		return nil, RunWithSecretsOutput{}, err
	}

	pol, err := b.loadPolicy()
	if err != nil {
		return nil, RunWithSecretsOutput{}, err
	}

	manifestDir := strings.TrimSpace(input.ProjectDir)
	if manifestDir == "" {
		manifestDir = strings.TrimSpace(input.Dir)
	}
	manifest, err := loadOptionalManifest(manifestDir)
	if err != nil {
		return nil, RunWithSecretsOutput{}, err
	}

	envMap := make(map[string]string)
	var secretValues []string

	scrubErr := func(e error) error {
		if e == nil {
			return nil
		}
		return errors.New(scrub.New(secretValues).Scrub(e.Error()))
	}

	if envRef != "" {
		resolvedEnvID, err := b.verifyAllowedEnvironment(ctx, pol, envRef)
		if err != nil {
			return nil, RunWithSecretsOutput{}, scrubErr(err)
		}
		envVars, err := b.op.ResolveEnvironment(ctx, resolvedEnvID)
		if err != nil {
			return nil, RunWithSecretsOutput{}, scrubErr(err)
		}
		for k, v := range envVars {
			envMap[k] = v
			secretValues = append(secretValues, v)
		}
	}

	for _, spec := range nonEmptySecrets {
		envName, bindingKey, err := parseSecretEnvSpec(spec)
		if err != nil {
			return nil, RunWithSecretsOutput{}, scrubErr(err)
		}
		opRef, _, err := b.resolveAllowedBinding(ctx, pol, manifest, bindingKey)
		if err != nil {
			return nil, RunWithSecretsOutput{}, scrubErr(err)
		}
		if envName == "" {
			parsed, parseErr := policy.ParseOpRef(opRef)
			if parseErr != nil {
				return nil, RunWithSecretsOutput{}, scrubErr(parseErr)
			}
			envName = deriveEnvNameFromField(parsed.Field)
		}
		val, err := b.op.ResolveSecret(ctx, opRef)
		if err != nil {
			return nil, RunWithSecretsOutput{}, scrubErr(err)
		}
		envMap[envName] = val
		secretValues = append(secretValues, val)
	}

	res, err := b.runnerFunc(ctx, runner.RunRequest{
		Command:        input.Command,
		Dir:            input.Dir,
		Env:            envMap,
		TimeoutSeconds: input.TimeoutSeconds,
	})
	scrubber := scrub.New(secretValues)
	if err != nil {
		return nil, RunWithSecretsOutput{}, errors.New(scrubber.Scrub(err.Error()))
	}

	return nil, RunWithSecretsOutput{
		ExitCode:  res.ExitCode,
		Stdout:    scrubber.Scrub(res.Stdout),
		Stderr:    scrubber.Scrub(res.Stderr),
		TimedOut:  res.TimedOut,
		Truncated: res.Truncated,
	}, nil
}

// resolveAllowedBinding resolves an alias or op:// reference and verifies that its vault
// is allowlisted in local policy.json. If policy.AllowedVaults holds a vault title while
// the reference uses a vault ID (or vice versa), it checks the vault's ID and title via
// 1Password metadata while strictly preserving default-deny.
func (b *Broker) resolveAllowedBinding(ctx context.Context, pol *policy.Policy, manifest *policy.ProjectManifest, aliasOrRef string) (string, string, error) {
	ref, policyKey, err := pol.ResolveBinding(manifest, aliasOrRef)
	if err == nil {
		return ref, policyKey, nil
	}

	// If no vaults are allowlisted at all, fail closed immediately without waking 1Password.
	if len(pol.AllowedVaults) == 0 {
		return "", "", fmt.Errorf("%w (run `agy-1pass policy allow-vault <vault-id-or-name>`)", err)
	}

	// Check whether the only reason ResolveBinding failed was a vault ID <-> Title mismatch.
	var candidateRef, candidateKey string
	if strings.HasPrefix(aliasOrRef, "op://") {
		candidateRef = aliasOrRef
		candidateKey = aliasOrRef
	} else if manifest != nil {
		if binding, ok := manifest.Secrets[aliasOrRef]; ok {
			candidateRef = binding.Ref
			candidateKey = aliasOrRef
		}
	}
	if candidateRef == "" {
		return "", "", err
	}

	parsed, parseErr := policy.ParseOpRef(candidateRef)
	if parseErr != nil {
		return "", "", err
	}

	vaults, listErr := b.op.ListVaults(ctx)
	if listErr != nil {
		return "", "", err
	}
	for _, v := range vaults {
		if v.ID == parsed.Vault || strings.EqualFold(v.Title, parsed.Vault) {
			if pol.IsVaultAllowed(v.ID, v.Title) {
				return parsed.Raw, candidateKey, nil
			}
			break
		}
	}

	return "", "", fmt.Errorf("%w (run `agy-1pass policy allow-vault %s`)", err, parsed.Vault)
}

func loadOptionalManifest(dir string) (*policy.ProjectManifest, error) {
	d := strings.TrimSpace(dir)
	if d == "" {
		wd, err := os.Getwd()
		if err != nil {
			return &policy.ProjectManifest{Secrets: map[string]policy.SecretBinding{}}, nil
		}
		d = wd
	}
	return policy.LoadManifest(d)
}

func collectApprovedHosts(pol *policy.Policy, alias, ref string) []string {
	seen := make(map[string]struct{})
	var hosts []string
	for _, key := range []string{alias, ref} {
		if key == "" {
			continue
		}
		for _, h := range pol.AllowedHosts[key] {
			if _, ok := seen[h]; !ok {
				seen[h] = struct{}{}
				hosts = append(hosts, h)
			}
		}
	}
	sort.Strings(hosts)
	return hosts
}

func matchesSearchFilters(it opclient.ItemMetadata, query, catFilter, domainFilter string) bool {
	if catFilter != "" && normalizeCategory(it.Category) != catFilter {
		return false
	}
	if domainFilter != "" {
		matched := false
		for _, u := range it.Websites {
			if domainMatches(u, domainFilter) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if query != "" {
		matched := strings.Contains(strings.ToLower(it.Title), query)
		if !matched {
			for _, tag := range it.Tags {
				if strings.Contains(strings.ToLower(tag), query) {
					matched = true
					break
				}
			}
		}
		if !matched {
			for _, u := range it.Websites {
				if strings.Contains(strings.ToLower(u), query) {
					matched = true
					break
				}
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func normalizeCategory(cat string) string {
	s := strings.ToLower(strings.TrimSpace(cat))
	s = strings.NewReplacer(" ", "", "_", "", "-", "").Replace(s)
	if s == "apicredential" {
		return "apicredentials"
	}
	return s
}

func normalizeDomain(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = strings.ToLower(u.Hostname())
		}
	} else {
		if idx := strings.IndexByte(s, '/'); idx >= 0 {
			s = s[:idx]
		}
		if host, _, err := net.SplitHostPort(s); err == nil {
			s = host
		}
	}
	s = strings.TrimSuffix(s, ".")
	return s
}

func domainMatches(websiteURL, targetDomain string) bool {
	host := normalizeDomain(websiteURL)
	target := normalizeDomain(targetDomain)
	if host == "" || target == "" {
		return false
	}
	if host == target || strings.HasSuffix(host, "."+target) {
		return true
	}
	if strings.HasPrefix(target, "www.") {
		bare := strings.TrimPrefix(target, "www.")
		if host == bare || strings.HasSuffix(host, "."+bare) {
			return true
		}
	}
	return false
}

func parseSecretEnvSpec(spec string) (envName string, bindingKey string, err error) {
	if strings.HasPrefix(spec, "op://") {
		return "", spec, nil
	}
	if idx := strings.IndexByte(spec, '='); idx >= 0 {
		name := strings.TrimSpace(spec[:idx])
		val := strings.TrimSpace(spec[idx+1:])
		if !isValidEnvVarName(name) {
			return "", "", fmt.Errorf("invalid environment variable name %q in secret spec", name)
		}
		if val == "" {
			return "", "", fmt.Errorf("empty secret binding for environment variable %q", name)
		}
		return name, val, nil
	}
	if !isValidEnvVarName(spec) {
		return "", "", fmt.Errorf("invalid secret alias %q: must be a valid environment variable name or op:// reference", spec)
	}
	return spec, spec, nil
}

func isValidEnvVarName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func deriveEnvNameFromField(field string) string {
	var b strings.Builder
	prevUnderscore := false
	for _, r := range strings.ToUpper(strings.TrimSpace(field)) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevUnderscore = false
		} else if !prevUnderscore {
			b.WriteByte('_')
			prevUnderscore = true
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "OP_SECRET"
	}
	if out[0] >= '0' && out[0] <= '9' {
		return "OP_" + out
	}
	return out
}

func hasHeaderSecretPlaceholder(headers map[string]string) bool {
	for k, v := range headers {
		if strings.EqualFold(strings.TrimSpace(k), "Host") {
			continue
		}
		for _, m := range headerPlaceholderRe.FindAllStringSubmatch(v, -1) {
			if len(m) == 2 && strings.TrimSpace(m[1]) != "" {
				return true
			}
		}
	}
	return false
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
