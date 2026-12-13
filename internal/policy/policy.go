package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"unicode"
)

// EnvPluginData is the environment variable pointing to the plugin's private data directory.
const EnvPluginData = "PLUGIN_DATA"

const (
	policyFileName        = "policy.json"
	manifestFileName      = "agy-1pass.json"
	localManifestFileName = "agy-1pass.local.json"
)

// Supported authMode values for Policy.AuthMode.
const (
	AuthModeAuto           = "auto"
	AuthModeServiceAccount = "service-account"
	AuthModeDesktop        = "desktop"
	AuthModeDesktopFirst   = "desktop-first"
)

// NormalizeAuthMode validates and canonicalizes a Policy.AuthMode value.
// Empty string defaults to AuthModeAuto. Unknown values fail closed.
func NormalizeAuthMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", AuthModeAuto:
		return AuthModeAuto, nil
	case AuthModeServiceAccount:
		return AuthModeServiceAccount, nil
	case AuthModeDesktop:
		return AuthModeDesktop, nil
	case AuthModeDesktopFirst:
		return AuthModeDesktopFirst, nil
	default:
		return "", fmt.Errorf("invalid authMode %q: must be one of %s, %s, %s, %s", raw, AuthModeAuto, AuthModeServiceAccount, AuthModeDesktop, AuthModeDesktopFirst)
	}
}

// WorkspacePolicy defines per-workspace allowlists stored inside the out-of-workspace
// policy.json under Policy.Workspaces.
type WorkspacePolicy struct {
	AllowedVaults       []string            `json:"allowedVaults,omitempty"`
	AllowedEnvironments []string            `json:"allowedEnvironments,omitempty"`
	AllowedHosts        map[string][]string `json:"allowedHosts,omitempty"`
	SSHHostKeys         map[string]string   `json:"sshHostKeys,omitempty"`
}

// Policy defines the local, user-controlled allowlists that authorize vault,
// Environment, and outbound host access. Empty lists are default-deny.
type Policy struct {
	AuthMode            string                     `json:"authMode,omitempty"`
	DefaultAccount      string                     `json:"defaultAccount,omitempty"`
	AllowedVaults       []string                   `json:"allowedVaults"`
	AllowedEnvironments []string                   `json:"allowedEnvironments"`
	AllowedHosts        map[string][]string        `json:"allowedHosts"`
	SSHHostKeys         map[string]string          `json:"sshHostKeys,omitempty"`
	Workspaces          map[string]WorkspacePolicy `json:"workspaces,omitempty"`
}

// SecretBinding maps an alias in a repository manifest to a 1Password op:// reference.
// AllowedHosts here is informational ONLY and never authorizes egress by itself.
type SecretBinding struct {
	Ref          string   `json:"ref"`
	AllowedHosts []string `json:"allowedHosts,omitempty"`
}

// ProjectManifest represents repository-level agy-1pass.json metadata.
// It is untrusted input and cannot self-approve vaults, Environments, or hosts.
type ProjectManifest struct {
	Environment string                   `json:"environment,omitempty"`
	Secrets     map[string]SecretBinding `json:"secrets,omitempty"`
}

// OpRef is a parsed 1Password secret reference of the form
// op://<vault>/<item>/[section/]<field>[?attribute=...].
type OpRef struct {
	Raw       string
	Vault     string
	Item      string
	Section   string
	Field     string
	Attribute string
}

// ParseOpRef parses and validates a 1Password op:// secret reference.
// It rejects non-op:// schemes, empty segments, control characters/newlines,
// path traversal ("." / ".." / backslashes), and malformed query parameters.
func ParseOpRef(raw string) (OpRef, error) {
	if raw == "" {
		return OpRef{}, errors.New("empty op:// reference")
	}
	if strings.TrimSpace(raw) != raw {
		return OpRef{}, errors.New("op:// reference must not have leading or trailing whitespace")
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return OpRef{}, errors.New("op:// reference contains control character")
		}
	}
	if !strings.HasPrefix(raw, "op://") {
		return OpRef{}, errors.New("secret reference must use op:// scheme")
	}

	rest := strings.TrimPrefix(raw, "op://")
	pathPart := rest
	var attr string

	if idx := strings.IndexByte(rest, '?'); idx >= 0 {
		pathPart = rest[:idx]
		queryPart := rest[idx+1:]
		if queryPart == "" {
			return OpRef{}, errors.New("op:// reference has empty query string")
		}
		if strings.ContainsRune(queryPart, '?') {
			return OpRef{}, errors.New("op:// reference contains multiple '?' characters")
		}
		vals, err := url.ParseQuery(queryPart)
		if err != nil {
			return OpRef{}, fmt.Errorf("invalid op:// query string: %w", err)
		}
		if len(vals) != 1 {
			return OpRef{}, errors.New("op:// query string must specify only attribute")
		}
		attrVals, ok := vals["attribute"]
		if !ok || len(attrVals) != 1 {
			return OpRef{}, errors.New("op:// query string only supports a single attribute parameter")
		}
		attr = attrVals[0]
		if attr == "" || strings.TrimSpace(attr) != attr || strings.ContainsAny(attr, "/\\") || strings.Contains(attr, "..") {
			return OpRef{}, errors.New("invalid op:// attribute value")
		}
	}

	parts := strings.Split(pathPart, "/")
	if len(parts) != 3 && len(parts) != 4 {
		return OpRef{}, errors.New("op:// reference must have 3 or 4 path segments (vault/item/[section/]field)")
	}

	for _, seg := range parts {
		if seg == "" || strings.TrimSpace(seg) == "" {
			return OpRef{}, errors.New("op:// reference contains empty segment")
		}
		if seg == "." || seg == ".." || strings.ContainsRune(seg, '\\') {
			return OpRef{}, errors.New("op:// reference contains disallowed path segment")
		}
	}

	ref := OpRef{
		Raw:       raw,
		Vault:     parts[0],
		Item:      parts[1],
		Attribute: attr,
	}
	if len(parts) == 3 {
		ref.Field = parts[2]
	} else {
		ref.Section = parts[2]
		ref.Field = parts[3]
	}
	return ref, nil
}

// Policy path resolution source labels returned by ResolvePolicyPath.
const (
	PolicySourceFlag         = "--policy"
	PolicySourcePluginData   = "PLUGIN_DATA"
	PolicySourceAutoDetected = "auto-detected Antigravity global plugin"
	PolicySourceUserConfig   = "OS user config dir"
)

type pathEnv struct {
	getenv        func(string) string
	userHomeDir   func() (string, error)
	userConfigDir func() (string, error)
	stat          func(string) (os.FileInfo, error)
}

func defaultPathEnv() pathEnv {
	return pathEnv{
		getenv:        os.Getenv,
		userHomeDir:   os.UserHomeDir,
		userConfigDir: os.UserConfigDir,
		stat:          os.Stat,
	}
}

// ResolvePolicyPath resolves the active policy.json path and reports which source
// selected it, in strict precedence order:
//  1. Explicit --policy <path> if non-empty.
//  2. PLUGIN_DATA environment variable (<PLUGIN_DATA>/policy.json).
//  3. Auto-detected installed Antigravity global plugin
//     (<home>/.gemini/config/plugins/agy-1pass exists ->
//     <home>/.gemini/antigravity/plugin_data/agy-1pass/policy.json).
//  4. Fallback to <os.UserConfigDir()>/agy-1pass/policy.json.
func ResolvePolicyPath(explicit string) (path string, source string) {
	return resolvePolicyPathWith(explicit, defaultPathEnv())
}

func resolvePolicyPathWith(explicit string, env pathEnv) (path string, source string) {
	if p := strings.TrimSpace(explicit); p != "" {
		return p, PolicySourceFlag
	}
	if env.getenv != nil {
		if pluginData := strings.TrimSpace(env.getenv(EnvPluginData)); pluginData != "" {
			return filepath.Join(pluginData, policyFileName), PolicySourcePluginData
		}
	}
	var homeDir string
	if env.userHomeDir != nil {
		if h, err := env.userHomeDir(); err == nil {
			homeDir = strings.TrimSpace(h)
		}
	}
	if homeDir != "" && env.stat != nil {
		pluginDir := filepath.Join(homeDir, ".gemini", "config", "plugins", "agy-1pass")
		if info, err := env.stat(pluginDir); err == nil && info.IsDir() {
			return filepath.Join(homeDir, ".gemini", "antigravity", "plugin_data", "agy-1pass", policyFileName), PolicySourceAutoDetected
		}
	}
	if env.userConfigDir != nil {
		if cfgDir, err := env.userConfigDir(); err == nil && strings.TrimSpace(cfgDir) != "" {
			return filepath.Join(cfgDir, "agy-1pass", policyFileName), PolicySourceUserConfig
		}
	}
	if homeDir != "" {
		return filepath.Join(homeDir, ".config", "agy-1pass", policyFileName), PolicySourceUserConfig
	}
	return policyFileName, PolicySourceUserConfig
}

// DefaultPolicyPath returns the resolved path to policy.json using ResolvePolicyPath("").
func DefaultPolicyPath() string {
	p, _ := ResolvePolicyPath("")
	return p
}

// LoadPolicy loads a local policy file.
// If the file does not exist, it returns an empty default-deny Policy with nil error.
// If the file exists and cannot be read or parsed as a JSON object, it fails closed with an error.
func LoadPolicy(path string) (*Policy, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("policy path is empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return newEmptyPolicy(), nil
		}
		return nil, fmt.Errorf("read policy file: %w", err)
	}

	var p Policy
	if err := decodeStrictJSONObject(data, &p); err != nil {
		return nil, fmt.Errorf("parse policy file %q: %w", path, err)
	}
	if strings.TrimSpace(p.AuthMode) != "" {
		normMode, err := NormalizeAuthMode(p.AuthMode)
		if err != nil {
			return nil, fmt.Errorf("parse policy file %q: %w", path, err)
		}
		p.AuthMode = normMode
	}
	if len(p.SSHHostKeys) > 0 {
		normSSH, err := validateAndNormalizeSSHHostKeys(p.SSHHostKeys)
		if err != nil {
			return nil, fmt.Errorf("parse policy file %q: sshHostKeys: %w", path, err)
		}
		p.SSHHostKeys = normSSH
	}
	for k, ws := range p.Workspaces {
		if strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("parse policy file %q: workspaces contains an empty path key", path)
		}
		if len(ws.SSHHostKeys) > 0 {
			normSSH, err := validateAndNormalizeSSHHostKeys(ws.SSHHostKeys)
			if err != nil {
				return nil, fmt.Errorf("parse policy file %q: workspaces[%q].sshHostKeys: %w", path, k, err)
			}
			ws.SSHHostKeys = normSSH
			p.Workspaces[k] = ws
		}
	}
	normalizePolicy(&p)
	return &p, nil
}

// SavePolicy writes policy.json atomically (0700 parent dir, 0600 file, UTF-8 without BOM).
func SavePolicy(path string, p *Policy) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("policy path is empty")
	}
	if p == nil {
		return errors.New("policy is nil")
	}
	var normAuthMode string
	if strings.TrimSpace(p.AuthMode) != "" {
		var err error
		normAuthMode, err = NormalizeAuthMode(p.AuthMode)
		if err != nil {
			return err
		}
	}
	normGlobalSSH, err := validateAndNormalizeSSHHostKeys(p.SSHHostKeys)
	if err != nil {
		return fmt.Errorf("sshHostKeys: %w", err)
	}
	clonedWS := cloneWorkspacesMap(p.Workspaces)
	for k, ws := range clonedWS {
		if len(ws.SSHHostKeys) > 0 {
			normWSSSH, err := validateAndNormalizeSSHHostKeys(ws.SSHHostKeys)
			if err != nil {
				return fmt.Errorf("workspaces[%q].sshHostKeys: %w", k, err)
			}
			ws.SSHHostKeys = normWSSSH
			clonedWS[k] = ws
		}
	}

	out := Policy{
		AuthMode:            normAuthMode,
		DefaultAccount:      p.DefaultAccount,
		AllowedVaults:       cloneSliceNonNil(p.AllowedVaults),
		AllowedEnvironments: cloneSliceNonNil(p.AllowedEnvironments),
		AllowedHosts:        cloneHostMapNonNil(p.AllowedHosts),
		SSHHostKeys:         normGlobalSSH,
		Workspaces:          clonedWS,
	}

	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal policy: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create policy directory: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".policy-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp policy file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("set temp policy permissions: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp policy file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp policy file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp policy file: %w", err)
	}

	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace policy file: %w", err)
	}
	cleanup = false
	return nil
}

// LoadManifest reads agy-1pass.json in dir and merges optional agy-1pass.local.json overrides.
// If neither file exists, an empty initialized ProjectManifest is returned with nil error.
func LoadManifest(dir string) (*ProjectManifest, error) {
	if strings.TrimSpace(dir) == "" {
		dir = "."
	}

	merged := &ProjectManifest{
		Secrets: make(map[string]SecretBinding),
	}

	base, baseFound, err := loadManifestFile(filepath.Join(dir, manifestFileName))
	if err != nil {
		return nil, err
	}
	if baseFound {
		merged.Environment = base.Environment
		for k, v := range base.Secrets {
			merged.Secrets[k] = v
		}
	}

	local, localFound, err := loadManifestFile(filepath.Join(dir, localManifestFileName))
	if err != nil {
		return nil, err
	}
	if localFound {
		if local.Environment != "" {
			merged.Environment = local.Environment
		}
		for k, v := range local.Secrets {
			merged.Secrets[k] = v
		}
	}

	return merged, nil
}

// IsVaultAllowed reports whether the vault is allowlisted in local policy.
// Default-deny: returns false if policy is nil or AllowedVaults is empty.
// Vault IDs are matched exactly; vault titles are matched case-insensitively.
func (p *Policy) IsVaultAllowed(vaultID, vaultTitle string) bool {
	if p == nil || len(p.AllowedVaults) == 0 {
		return false
	}
	if vaultID == "" && vaultTitle == "" {
		return false
	}
	for _, entry := range p.AllowedVaults {
		allowed := strings.TrimSpace(entry)
		if allowed == "" || allowed == "*" {
			continue
		}
		if vaultID != "" && allowed == vaultID {
			return true
		}
		if vaultTitle != "" && strings.EqualFold(allowed, vaultTitle) {
			return true
		}
	}
	return false
}

// IsEnvironmentAllowed reports whether the 1Password Environment is allowlisted in local policy.
// Default-deny: returns false if policy is nil or AllowedEnvironments is empty.
// Environment IDs are matched exactly; names are matched case-insensitively.
func (p *Policy) IsEnvironmentAllowed(envID, envName string) bool {
	if p == nil || len(p.AllowedEnvironments) == 0 {
		return false
	}
	if envID == "" && envName == "" {
		return false
	}
	for _, entry := range p.AllowedEnvironments {
		allowed := strings.TrimSpace(entry)
		if allowed == "" || allowed == "*" {
			continue
		}
		if envID != "" && allowed == envID {
			return true
		}
		if envName != "" && strings.EqualFold(allowed, envName) {
			return true
		}
	}
	return false
}

// IsHostAllowed reports whether target host is authorized for key in local Policy.AllowedHosts.
// Blanket "*" wildcards are never permitted. Supports exact hostname matches and
// strict single-level subdomain patterns ("*.example.com" matching "sub.example.com" only,
// never "example.com", "evil-example.com", or nested "a.b.example.com").
// ProjectManifest.AllowedHosts is never consulted here.
func (p *Policy) IsHostAllowed(key string, host string) bool {
	if p == nil || key == "" || len(p.AllowedHosts) == 0 {
		return false
	}
	patterns := p.AllowedHosts[key]
	if len(patterns) == 0 {
		return false
	}

	normHost, ok := normalizeHost(host)
	if !ok {
		return false
	}

	for _, rawPat := range patterns {
		if matchHostPattern(rawPat, normHost) {
			return true
		}
	}
	return false
}

// ResolveBinding resolves an alias (from manifest) or direct op:// reference
// and verifies that its vault is allowlisted in local policy.
// For a direct op:// ref, returns (parsed.Raw, parsed.Raw, nil).
// For an alias, returns (parsed.Raw, aliasOrRef, nil).
func (p *Policy) ResolveBinding(manifest *ProjectManifest, aliasOrRef string) (ref string, policyKey string, err error) {
	if p == nil {
		return "", "", errors.New("policy is nil (default-deny)")
	}
	if aliasOrRef == "" {
		return "", "", errors.New("secret alias or op:// reference is empty")
	}

	if strings.HasPrefix(aliasOrRef, "op://") {
		parsed, err := ParseOpRef(aliasOrRef)
		if err != nil {
			return "", "", err
		}
		if !p.IsVaultAllowed(parsed.Vault, parsed.Vault) {
			return "", "", fmt.Errorf("vault %q is not allowlisted in local policy", parsed.Vault)
		}
		return parsed.Raw, parsed.Raw, nil
	}

	if manifest == nil || len(manifest.Secrets) == 0 {
		return "", "", fmt.Errorf("secret alias %q not found in project manifest", aliasOrRef)
	}
	binding, ok := manifest.Secrets[aliasOrRef]
	if !ok {
		return "", "", fmt.Errorf("secret alias %q not found in project manifest", aliasOrRef)
	}
	parsed, err := ParseOpRef(binding.Ref)
	if err != nil {
		return "", "", fmt.Errorf("invalid op:// reference for alias %q: %w", aliasOrRef, err)
	}
	if !p.IsVaultAllowed(parsed.Vault, parsed.Vault) {
		return "", "", fmt.Errorf("vault %q for alias %q is not allowlisted in local policy", parsed.Vault, aliasOrRef)
	}
	return parsed.Raw, aliasOrRef, nil
}

// NormalizeSSHHostPattern validates and normalizes an SSH host pattern for Policy.SSHHostKeys.
// Accepts exact lowercase hostnames / IP literals or strict single-level subdomain wildcards
// ("*.example.com"). Rejects blanket "*", TLD wildcards ("*.com"), URLs, and whitespace/control chars.
func NormalizeSSHHostPattern(raw string) (string, error) {
	pat := strings.TrimSpace(strings.ToLower(raw))
	if pat == "" {
		return "", errors.New("SSH hostname must not be empty")
	}
	for _, r := range pat {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", fmt.Errorf("SSH hostname %q contains whitespace or control characters", raw)
		}
	}
	if strings.Contains(pat, "://") || strings.ContainsAny(pat, "/\\@?") {
		return "", fmt.Errorf("SSH hostname %q must be a bare host or single-level wildcard (e.g. github.com or *.corp.example.com)", raw)
	}
	if pat == "*" {
		return "", errors.New("blanket wildcard \"*\" SSH hostnames are forbidden")
	}

	if !strings.ContainsRune(pat, '*') {
		norm, ok := normalizeHost(pat)
		if !ok {
			return "", fmt.Errorf("invalid SSH hostname %q", raw)
		}
		return norm, nil
	}

	pat = strings.TrimSuffix(pat, ".")
	if strings.ContainsRune(pat, ':') || !strings.HasPrefix(pat, "*.") {
		return "", fmt.Errorf("invalid wildcard SSH host pattern %q: only strict single-level subdomain patterns like *.example.com are allowed", raw)
	}
	base := pat[2:]
	if base == "" || strings.ContainsRune(base, '*') || strings.HasPrefix(base, ".") || strings.HasSuffix(base, ".") || strings.Contains(base, "..") || !strings.ContainsRune(base, '.') {
		return "", fmt.Errorf("invalid wildcard SSH host pattern %q: base domain must have at least two DNS labels (e.g. *.example.com)", raw)
	}
	return pat, nil
}

// ResolveSSHHostKey looks up the configured SSH key selector (item title, item ID,
// or SHA256 fingerprint) for target host in p.SSHHostKeys.
// Exact hostname matches take precedence over strict single-level wildcard matches.
func (p *Policy) ResolveSSHHostKey(host string) (selector string, ok bool) {
	if p == nil || len(p.SSHHostKeys) == 0 {
		return "", false
	}
	normHost, valid := normalizeHost(host)
	if !valid {
		return "", false
	}

	keys := make([]string, 0, len(p.SSHHostKeys))
	for k := range p.SSHHostKeys {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	// Pass 1: exact host match.
	for _, rawPat := range keys {
		pat, err := NormalizeSSHHostPattern(rawPat)
		if err != nil || strings.ContainsRune(pat, '*') {
			continue
		}
		if pat == normHost {
			if sel := strings.TrimSpace(p.SSHHostKeys[rawPat]); sel != "" {
				return sel, true
			}
		}
	}

	// Pass 2: strict single-level wildcard match (*.example.com).
	for _, rawPat := range keys {
		pat, err := NormalizeSSHHostPattern(rawPat)
		if err != nil || !strings.ContainsRune(pat, '*') {
			continue
		}
		if matchHostPattern(pat, normHost) {
			if sel := strings.TrimSpace(p.SSHHostKeys[rawPat]); sel != "" {
				return sel, true
			}
		}
	}

	return "", false
}

// NormalizeWorkspacePath canonicalizes a workspace directory path for storage and matching:
// filepath.Abs -> filepath.Clean -> best-effort filepath.EvalSymlinks -> forward slashes ->
// strip trailing slash (while preserving "/" and Windows drive root "C:/").
func NormalizeWorkspacePath(dir string) (string, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return "", errors.New("workspace directory path must not be empty")
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("resolve workspace path %q: %w", dir, err)
	}
	cleaned := evalSymlinksBestEffort(filepath.Clean(abs))
	slashed := filepath.ToSlash(cleaned)
	// Canonicalize Windows drive letter to uppercase for consistent storage.
	if len(slashed) >= 2 && slashed[1] == ':' && slashed[0] >= 'a' && slashed[0] <= 'z' {
		slashed = strings.ToUpper(slashed[:1]) + slashed[1:]
	}
	return trimTrailingSlashPreserveRoot(slashed), nil
}

// evalSymlinksBestEffort resolves symlinks (and Windows 8.3 short paths such as
// RUNNER~1 -> runneradmin) on cleaned. If cleaned does not exist yet on disk, it
// walks up to the deepest existing ancestor, resolves symlinks on that ancestor,
// and rejoins the remaining non-existent path segments.
func evalSymlinksBestEffort(cleaned string) string {
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil && strings.TrimSpace(resolved) != "" {
		return filepath.Clean(resolved)
	}

	cur := cleaned
	var missingTail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return cleaned
		}
		missingTail = append(missingTail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil && strings.TrimSpace(resolved) != "" {
			parts := make([]string, 0, 1+len(missingTail))
			parts = append(parts, resolved)
			for i := len(missingTail) - 1; i >= 0; i-- {
				parts = append(parts, missingTail[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
	}
}

// IsPathWithinDir reports whether targetDir is equal to or a strict subdirectory of rootDir
// using canonical directory-boundary matching (never matching sibling prefixes like repo-a-evil).
func IsPathWithinDir(targetDir, rootDir string) (bool, error) {
	normTarget, err := NormalizeWorkspacePath(targetDir)
	if err != nil {
		return false, err
	}
	normRoot, err := NormalizeWorkspacePath(rootDir)
	if err != nil {
		return false, err
	}
	return pathMatchesPrefixForOS(normTarget, normRoot, runtime.GOOS), nil
}

// EffectivePolicy computes the effective Policy for projectDir by taking a fresh copy of
// global allowlists and unioning the longest canonical directory-prefix match from p.Workspaces.
// The receiver p is never mutated, and returned slices/maps never alias p's internals.
func (p *Policy) EffectivePolicy(projectDir string) (effective *Policy, matchedWorkspace string) {
	if p == nil {
		return newEmptyPolicy(), ""
	}
	eff := &Policy{
		AuthMode:            p.AuthMode,
		DefaultAccount:      p.DefaultAccount,
		AllowedVaults:       cloneSliceNonNil(p.AllowedVaults),
		AllowedEnvironments: cloneSliceNonNil(p.AllowedEnvironments),
		AllowedHosts:        cloneHostMapNonNil(p.AllowedHosts),
		SSHHostKeys:         cloneStringMap(p.SSHHostKeys),
	}

	trimmedDir := strings.TrimSpace(projectDir)
	if trimmedDir == "" || len(p.Workspaces) == 0 {
		return eff, ""
	}

	normTarget, err := NormalizeWorkspacePath(trimmedDir)
	if err != nil {
		return eff, ""
	}

	keys := make([]string, 0, len(p.Workspaces))
	for k := range p.Workspaces {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var bestOrigKey string
	var bestNormLen int
	var bestMatched bool

	for _, origKey := range keys {
		normKey, err := NormalizeWorkspacePath(origKey)
		if err != nil {
			continue
		}
		if !pathMatchesPrefixForOS(normTarget, normKey, runtime.GOOS) {
			continue
		}
		if !bestMatched || len(normKey) > bestNormLen {
			bestOrigKey = origKey
			bestNormLen = len(normKey)
			bestMatched = true
		}
	}

	if !bestMatched {
		return eff, ""
	}

	ws := p.Workspaces[bestOrigKey]
	for _, v := range ws.AllowedVaults {
		eff.AllowedVaults = appendUniqueString(eff.AllowedVaults, v)
	}
	for _, e := range ws.AllowedEnvironments {
		eff.AllowedEnvironments = appendUniqueString(eff.AllowedEnvironments, e)
	}
	for hostKey, hosts := range ws.AllowedHosts {
		for _, h := range hosts {
			eff.AllowedHosts[hostKey] = appendUniqueFoldString(eff.AllowedHosts[hostKey], h)
		}
	}
	if len(ws.SSHHostKeys) > 0 {
		if eff.SSHHostKeys == nil {
			eff.SSHHostKeys = make(map[string]string, len(ws.SSHHostKeys))
		}
		// Workspace rule overrides global rule for the same normalized SSH host pattern.
		wsKeys := make([]string, 0, len(ws.SSHHostKeys))
		for k := range ws.SSHHostKeys {
			wsKeys = append(wsKeys, k)
		}
		sort.Strings(wsKeys)
		for _, rawHost := range wsKeys {
			sel := strings.TrimSpace(ws.SSHHostKeys[rawHost])
			if sel == "" {
				continue
			}
			normHostPat, err := NormalizeSSHHostPattern(rawHost)
			if err != nil {
				continue
			}
			// Remove any pre-existing casing variant of the same host pattern before setting.
			for existingKey := range eff.SSHHostKeys {
				if exNorm, exErr := NormalizeSSHHostPattern(existingKey); exErr == nil && exNorm == normHostPat && existingKey != normHostPat {
					delete(eff.SSHHostKeys, existingKey)
				}
			}
			eff.SSHHostKeys[normHostPat] = sel
		}
	}

	return eff, bestOrigKey
}

// EnsureWorkspace normalizes dir, ensures a WorkspacePolicy entry exists in p.Workspaces
// (reusing an existing case-equivalent key on Windows), and returns the canonical key.
func (p *Policy) EnsureWorkspace(dir string) (string, error) {
	if p == nil {
		return "", errors.New("policy is nil")
	}
	norm, err := NormalizeWorkspacePath(dir)
	if err != nil {
		return "", err
	}
	if p.Workspaces == nil {
		p.Workspaces = make(map[string]WorkspacePolicy)
	}

	targetCmp := canonicalWorkspaceCompareKeyForOS(norm, runtime.GOOS)
	keys := make([]string, 0, len(p.Workspaces))
	for k := range p.Workspaces {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, existingKey := range keys {
		existingNorm, normErr := NormalizeWorkspacePath(existingKey)
		if normErr != nil {
			continue
		}
		if canonicalWorkspaceCompareKeyForOS(existingNorm, runtime.GOOS) == targetCmp {
			ws := p.Workspaces[existingKey]
			if ws.AllowedHosts == nil {
				ws.AllowedHosts = make(map[string][]string)
			}
			p.Workspaces[existingKey] = ws
			return existingKey, nil
		}
	}

	p.Workspaces[norm] = WorkspacePolicy{
		AllowedHosts: make(map[string][]string),
	}
	return norm, nil
}

func trimTrailingSlashPreserveRoot(p string) string {
	for len(p) > 1 && strings.HasSuffix(p, "/") {
		// Preserve Windows drive root like "C:/".
		if len(p) == 3 && p[1] == ':' && isASCIIAlpha(p[0]) {
			break
		}
		p = strings.TrimSuffix(p, "/")
	}
	return p
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func canonicalWorkspaceCompareKeyForOS(normPath, goos string) string {
	normPath = trimTrailingSlashPreserveRoot(normPath)
	if goos == "windows" {
		return strings.ToLower(normPath)
	}
	return normPath
}

func pathMatchesPrefixForOS(targetNorm, prefixNorm, goos string) bool {
	target := canonicalWorkspaceCompareKeyForOS(targetNorm, goos)
	prefix := canonicalWorkspaceCompareKeyForOS(prefixNorm, goos)
	if target == "" || prefix == "" {
		return false
	}
	if target == prefix {
		return true
	}
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(target, prefix)
	}
	return strings.HasPrefix(target, prefix+"/")
}

func appendUniqueString(slice []string, item string) []string {
	for _, existing := range slice {
		if existing == item {
			return slice
		}
	}
	return append(slice, item)
}

func appendUniqueFoldString(slice []string, item string) []string {
	for _, existing := range slice {
		if strings.EqualFold(existing, item) {
			return slice
		}
	}
	return append(slice, item)
}

func cloneWorkspacesMap(in map[string]WorkspacePolicy) map[string]WorkspacePolicy {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]WorkspacePolicy, len(in))
	for k, ws := range in {
		var hosts map[string][]string
		if len(ws.AllowedHosts) > 0 {
			hosts = cloneHostMapNonNil(ws.AllowedHosts)
		}
		var vaults []string
		if len(ws.AllowedVaults) > 0 {
			vaults = cloneSliceNonNil(ws.AllowedVaults)
		}
		var envs []string
		if len(ws.AllowedEnvironments) > 0 {
			envs = cloneSliceNonNil(ws.AllowedEnvironments)
		}
		var sshHosts map[string]string
		if len(ws.SSHHostKeys) > 0 {
			sshHosts = cloneStringMap(ws.SSHHostKeys)
		}
		out[k] = WorkspacePolicy{
			AllowedVaults:       vaults,
			AllowedEnvironments: envs,
			AllowedHosts:        hosts,
			SSHHostKeys:         sshHosts,
		}
	}
	return out
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func validateAndNormalizeSSHHostKeys(in map[string]string) (map[string]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(in))
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, rawHost := range keys {
		normPat, err := NormalizeSSHHostPattern(rawHost)
		if err != nil {
			return nil, err
		}
		sel := strings.TrimSpace(in[rawHost])
		if sel == "" {
			return nil, fmt.Errorf("SSH key selector for host %q must not be empty", rawHost)
		}
		out[normPat] = sel
	}
	return out, nil
}

func newEmptyPolicy() *Policy {
	return &Policy{
		AllowedVaults:       []string{},
		AllowedEnvironments: []string{},
		AllowedHosts:        make(map[string][]string),
	}
}

func normalizePolicy(p *Policy) {
	if p.AllowedVaults == nil {
		p.AllowedVaults = []string{}
	}
	if p.AllowedEnvironments == nil {
		p.AllowedEnvironments = []string{}
	}
	if p.AllowedHosts == nil {
		p.AllowedHosts = make(map[string][]string)
	}
}

func cloneSliceNonNil(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneHostMapNonNil(in map[string][]string) map[string][]string {
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = cloneSliceNonNil(v)
	}
	return out
}

func loadManifestFile(path string) (*ProjectManifest, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("read manifest %q: %w", path, err)
	}
	var m ProjectManifest
	if err := decodeStrictJSONObject(data, &m); err != nil {
		return nil, false, fmt.Errorf("parse manifest %q: %w", path, err)
	}
	if m.Secrets == nil {
		m.Secrets = make(map[string]SecretBinding)
	}
	return &m, true, nil
}

func decodeStrictJSONObject(data []byte, dst any) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("expected JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing data after JSON object")
	}
	return nil
}

func normalizeHost(raw string) (string, bool) {
	h := strings.TrimSpace(raw)
	if h == "" {
		return "", false
	}
	for _, r := range h {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return "", false
		}
	}
	if strings.ContainsAny(h, "/\\@*?") {
		return "", false
	}

	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}

	h = strings.ToLower(h)
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return "", false
	}
	// Reject invalid punctuation (allow valid IPv6 literals containing ':').
	if _, err := netip.ParseAddr(h); err != nil {
		if strings.ContainsRune(h, ':') {
			return "", false
		}
		if strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") || strings.Contains(h, "..") {
			return "", false
		}
	}
	return h, true
}

func matchHostPattern(rawPattern, normHost string) bool {
	pat := strings.TrimSpace(strings.ToLower(rawPattern))
	pat = strings.TrimSuffix(pat, ".")
	if pat == "" || pat == "*" {
		return false
	}
	for _, r := range pat {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	if strings.ContainsAny(pat, "/\\@?") {
		return false
	}

	if !strings.ContainsRune(pat, '*') {
		if _, err := netip.ParseAddr(pat); err != nil {
			if strings.ContainsRune(pat, ':') {
				return false
			}
			if strings.HasPrefix(pat, ".") || strings.HasSuffix(pat, ".") || strings.Contains(pat, "..") {
				return false
			}
		}
		return pat == normHost
	}

	if strings.ContainsRune(pat, ':') {
		return false
	}

	// Only strict single-level subdomain wildcards of the form "*.example.com" are supported.
	if !strings.HasPrefix(pat, "*.") {
		return false
	}
	base := pat[2:]
	if base == "" || strings.ContainsRune(base, '*') || strings.HasPrefix(base, ".") || strings.HasSuffix(base, ".") || strings.Contains(base, "..") {
		return false
	}
	// Require at least two DNS labels in base (reject overly broad TLD wildcards like "*.com").
	if !strings.ContainsRune(base, '.') {
		return false
	}
	// Do not match wildcard patterns against IP literals.
	if _, err := netip.ParseAddr(normHost); err == nil {
		return false
	}

	suffix := "." + base
	if !strings.HasSuffix(normHost, suffix) {
		return false
	}
	prefix := strings.TrimSuffix(normHost, suffix)
	if prefix == "" || strings.ContainsRune(prefix, '.') {
		return false
	}
	return true
}
