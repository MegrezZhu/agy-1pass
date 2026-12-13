package sshagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"agy-1pass/internal/opclient"
	"agy-1pass/internal/policy"
)

const (
	// CacheFileName is stored alongside policy.json (never inside a Git repository).
	CacheFileName = "ssh-pubkey-cache.json"
	// CacheVersion is the on-disk schema version of ssh-pubkey-cache.json.
	CacheVersion = 1
	// EnvSSHCacheTTL optionally overrides DefaultCacheTTL with a Go duration string
	// (e.g., "12h", "30m", or "0" to disable soft TTL expiration).
	EnvSSHCacheTTL = "AGY_1PASS_SSH_CACHE_TTL"
	// DefaultCacheTTL is the default soft TTL after which ssh exec / scp / sftp / ssh run / -Y sign
	// proactively refreshes ssh-pubkey-cache.json.
	DefaultCacheTTL = 24 * time.Hour
)

// CacheSummary describes the non-secret status and age of ssh-pubkey-cache.json
// filtered to the caller's effective policy.
type CacheSummary struct {
	Exists    bool
	UpdatedAt time.Time
	Age       time.Duration
	Stale     bool
	Entries   []CacheEntry
}

// EffectiveCacheTTL returns the active soft TTL for ssh-pubkey-cache.json.
// Reads AGY_1PASS_SSH_CACHE_TTL ("0" disables TTL; invalid or negative values
// fall back to DefaultCacheTTL).
func EffectiveCacheTTL() time.Duration {
	return effectiveCacheTTLWith(os.Getenv)
}

func effectiveCacheTTLWith(getenv func(string) string) time.Duration {
	if getenv == nil {
		return DefaultCacheTTL
	}
	raw := strings.TrimSpace(getenv(EnvSSHCacheTTL))
	if raw == "" {
		return DefaultCacheTTL
	}
	if raw == "0" {
		return 0
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return DefaultCacheTTL
	}
	return d
}

// CacheInfo inspects ssh-pubkey-cache.json adjacent to policyPath and returns
// strictly non-secret cache metadata filtered to effPolicy.IsVaultAllowed.
func CacheInfo(policyPath string, effPolicy *policy.Policy) (*CacheSummary, error) {
	cachePath := CachePath(policyPath)
	c, err := LoadCache(cachePath, effPolicy)
	if err != nil {
		if errors.Is(err, ErrCacheNotFound) {
			return &CacheSummary{
				Exists:  false,
				Stale:   false,
				Entries: []CacheEntry{},
			}, nil
		}
		return nil, err
	}
	return summarizeCache(c, time.Now().UTC(), EffectiveCacheTTL()), nil
}

func summarizeCache(c *Cache, now time.Time, ttl time.Duration) *CacheSummary {
	var age time.Duration
	stale := false
	if !c.UpdatedAt.IsZero() {
		age = now.Sub(c.UpdatedAt)
		if age < 0 {
			age = 0
		}
		if ttl > 0 && age > ttl {
			stale = true
		}
	}
	entries := c.Entries
	if entries == nil {
		entries = []CacheEntry{}
	}
	return &CacheSummary{
		Exists:    true,
		UpdatedAt: c.UpdatedAt,
		Age:       age,
		Stale:     stale,
		Entries:   entries,
	}
}

// FormatAge formats a cache age duration as a concise human-readable string.
func FormatAge(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < 5*time.Second:
		return "just now"
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

// MatchesKeyFilter reports whether entry matches an sshHostKeys selector
// (case-insensitive ItemTitle, exact ItemID, or exact SHA256 Fingerprint).
func MatchesKeyFilter(e CacheEntry, selector string) bool {
	sel := strings.TrimSpace(selector)
	if sel == "" {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(e.ItemTitle), sel) {
		return true
	}
	if strings.TrimSpace(e.ItemID) == sel {
		return true
	}
	fp := strings.TrimSpace(e.Fingerprint)
	if fp != "" && fp == sel {
		return true
	}
	if strings.HasPrefix(fp, "SHA256:") {
		bareFP := strings.TrimPrefix(fp, "SHA256:")
		bareSel := strings.TrimPrefix(sel, "SHA256:")
		if len(bareSel) >= 32 && bareFP == bareSel {
			return true
		}
	}
	return false
}

// FilterEntriesByKeySelector returns entries matching selector (or all entries if selector is empty).
func FilterEntriesByKeySelector(entries []CacheEntry, selector string) []CacheEntry {
	sel := strings.TrimSpace(selector)
	if sel == "" {
		return append([]CacheEntry(nil), entries...)
	}
	out := make([]CacheEntry, 0, len(entries))
	for _, e := range entries {
		if MatchesKeyFilter(e, sel) {
			out = append(out, e)
		}
	}
	return out
}

// FingerprintSet returns the set of SHA256 fingerprints across entries.
func FingerprintSet(entries []CacheEntry) map[string]struct{} {
	set := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		if fp := strings.TrimSpace(e.Fingerprint); fp != "" {
			set[fp] = struct{}{}
		}
	}
	return set
}

// FingerprintSetsEqual reports whether two fingerprint sets contain the exact same keys.
func FingerprintSetsEqual(a, b map[string]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

var (
	// ErrCacheNotFound is returned when ssh-pubkey-cache.json does not yet exist.
	ErrCacheNotFound = errors.New("ssh public-key cache not found")
	// ErrNoAllowedVaults is returned when the effective policy allows zero vaults (default-deny).
	ErrNoAllowedVaults = errors.New("no 1Password vaults are allowlisted in policy.json")
)

// Cache holds strictly non-secret SSH public-key metadata discovered from 1Password.
// SECURITY INVARIANT: Private keys are NEVER written to ssh-pubkey-cache.json.
type Cache struct {
	Version   int          `json:"version"`
	UpdatedAt time.Time    `json:"updatedAt"`
	Entries   []CacheEntry `json:"entries"`
}

// CacheEntry maps a canonical OpenSSH public key to its 1Password op:// reference.
type CacheEntry struct {
	PublicKey   string    `json:"publicKey"`
	Fingerprint string    `json:"fingerprint"`
	VaultID     string    `json:"vaultId"`
	VaultTitle  string    `json:"vaultTitle"`
	ItemID      string    `json:"itemId"`
	ItemTitle   string    `json:"itemTitle"`
	OpRef       string    `json:"opRef"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// CachePath returns the ssh-pubkey-cache.json path adjacent to policyPath.
func CachePath(policyPath string) string {
	return filepath.Join(filepath.Dir(policyPath), CacheFileName)
}

// LoadCache reads ssh-pubkey-cache.json and returns ONLY entries whose vault is
// allowed by effPolicy. If effPolicy is nil or allows no vaults, Entries is empty.
func LoadCache(cachePath string, effPolicy *policy.Policy) (*Cache, error) {
	if strings.TrimSpace(cachePath) == "" {
		return nil, errors.New("ssh cache path is empty")
	}
	raw, err := loadRawCache(cachePath)
	if err != nil {
		return nil, err
	}
	filtered := filterEntriesByPolicy(raw.Entries, effPolicy)
	return &Cache{
		Version:   raw.Version,
		UpdatedAt: raw.UpdatedAt,
		Entries:   filtered,
	}, nil
}

func loadRawCache(cachePath string) (*Cache, error) {
	data, err := os.ReadFile(cachePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrCacheNotFound
		}
		return nil, fmt.Errorf("read ssh public-key cache %q: %w", cachePath, err)
	}

	var c Cache
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse ssh public-key cache %q: %w", cachePath, err)
	}
	if c.Version != CacheVersion {
		return nil, fmt.Errorf("unsupported ssh public-key cache version %d in %q", c.Version, cachePath)
	}

	validated := make([]CacheEntry, 0, len(c.Entries))
	for i, e := range c.Entries {
		clean, err := sanitizeCacheEntry(e)
		if err != nil {
			return nil, fmt.Errorf("invalid entry %d in ssh public-key cache %q: %w", i, cachePath, err)
		}
		validated = append(validated, clean)
	}
	sortCacheEntries(validated)
	c.Entries = validated
	return &c, nil
}

// SaveCache writes ssh-pubkey-cache.json atomically (0700 parent dir, 0600 file,
// strict UTF-8 without BOM). Refuses any entry that is not a valid OpenSSH public key.
func SaveCache(cachePath string, cache *Cache) error {
	if strings.TrimSpace(cachePath) == "" {
		return errors.New("ssh cache path is empty")
	}
	if cache == nil {
		return errors.New("ssh cache is nil")
	}

	sanitized := make([]CacheEntry, 0, len(cache.Entries))
	for i, e := range cache.Entries {
		clean, err := sanitizeCacheEntry(e)
		if err != nil {
			return fmt.Errorf("refusing to write invalid ssh cache entry %d: %w", i, err)
		}
		sanitized = append(sanitized, clean)
	}
	sortCacheEntries(sanitized)

	updatedAt := cache.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}

	out := Cache{
		Version:   CacheVersion,
		UpdatedAt: updatedAt.UTC(),
		Entries:   sanitized,
	}

	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal ssh public-key cache: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(cachePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create ssh cache directory: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".ssh-pubkey-cache-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp ssh cache file: %w", err)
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
		return fmt.Errorf("chmod temp ssh cache file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp ssh cache file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp ssh cache file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp ssh cache file: %w", err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return fmt.Errorf("set permissions on temp ssh cache file: %w", err)
	}
	if err := os.Rename(tmpName, cachePath); err != nil {
		return fmt.Errorf("replace ssh public-key cache %q: %w", cachePath, err)
	}
	cleanup = false
	_ = os.Chmod(cachePath, 0o600)
	return nil
}

// RefreshCache discovers active SSH Key items across vaults allowed by effPolicy,
// updates ssh-pubkey-cache.json on disk (merging non-overlapping vaults for
// multi-workspace setups), and returns ONLY entries allowed by effPolicy.
func RefreshCache(ctx context.Context, cachePath string, client opclient.Client, effPolicy *policy.Policy) (*Cache, error) {
	if client == nil {
		return nil, errors.New("1Password client is nil")
	}
	if effPolicy == nil || len(effPolicy.AllowedVaults) == 0 {
		return nil, fmt.Errorf(
			"%w: run `agy-1pass policy allow-vault \"<vault>\"` (or pass `--workspace <dir>` if your vault is allowlisted per-workspace)",
			ErrNoAllowedVaults,
		)
	}

	vaults, err := client.ListVaults(ctx)
	if err != nil {
		return nil, fmt.Errorf("list 1Password vaults for SSH discovery: %w", err)
	}

	allowedIDs := make([]string, 0, len(vaults))
	vaultTitles := make(map[string]string, len(vaults))
	refreshedVaults := make(map[string]struct{}, len(vaults))
	for _, v := range vaults {
		if effPolicy.IsVaultAllowed(v.ID, v.Title) {
			allowedIDs = append(allowedIDs, v.ID)
			vaultTitles[v.ID] = v.Title
			refreshedVaults[v.ID] = struct{}{}
		}
	}
	if len(allowedIDs) == 0 {
		return nil, fmt.Errorf(
			"none of the allowlisted vaults (%s) were found among accessible 1Password vaults; verify the vault name/ID and (for Service Account auth) confirm the Service Account has access to that vault",
			strings.Join(effPolicy.AllowedVaults, ", "),
		)
	}

	discovered, err := client.DiscoverSSHKeys(ctx, allowedIDs)
	if err != nil {
		return nil, fmt.Errorf("discover SSH keys from 1Password: %w", err)
	}

	now := time.Now().UTC()
	freshEntries := make([]CacheEntry, 0, len(discovered))
	for _, k := range discovered {
		vTitle := strings.TrimSpace(k.VaultTitle)
		if vTitle == "" {
			vTitle = vaultTitles[k.VaultID]
		}
		entry, err := sanitizeCacheEntry(CacheEntry{
			PublicKey:  k.PublicKey,
			VaultID:    k.VaultID,
			VaultTitle: vTitle,
			ItemID:     k.ItemID,
			ItemTitle:  k.ItemTitle,
			OpRef:      k.OpRef,
			UpdatedAt:  now,
		})
		if err != nil {
			continue
		}
		freshEntries = append(freshEntries, entry)
	}

	// Preserve cached entries from OTHER vaults (e.g., other workspaces) while
	// replacing all entries belonging to the vaults just refreshed.
	merged := make([]CacheEntry, 0, len(freshEntries))
	if existing, err := loadRawCache(cachePath); err == nil {
		for _, e := range existing.Entries {
			if _, wasRefreshed := refreshedVaults[e.VaultID]; wasRefreshed {
				continue
			}
			merged = append(merged, e)
		}
	}
	merged = append(merged, freshEntries...)
	sortCacheEntries(merged)

	if err := SaveCache(cachePath, &Cache{
		Version:   CacheVersion,
		UpdatedAt: now,
		Entries:   merged,
	}); err != nil {
		return nil, err
	}

	return &Cache{
		Version:   CacheVersion,
		UpdatedAt: now,
		Entries:   filterEntriesByPolicy(freshEntries, effPolicy),
	}, nil
}

func filterEntriesByPolicy(entries []CacheEntry, effPolicy *policy.Policy) []CacheEntry {
	if effPolicy == nil || len(effPolicy.AllowedVaults) == 0 {
		return []CacheEntry{}
	}
	out := make([]CacheEntry, 0, len(entries))
	for _, e := range entries {
		if effPolicy.IsVaultAllowed(e.VaultID, e.VaultTitle) {
			out = append(out, e)
		}
	}
	sortCacheEntries(out)
	return out
}

func sanitizeCacheEntry(e CacheEntry) (CacheEntry, error) {
	rawPub := strings.TrimSpace(e.PublicKey)
	if rawPub == "" {
		return CacheEntry{}, errors.New("publicKey is empty")
	}
	// SECURITY: Defensively reject any PEM private key block before parsing.
	if strings.Contains(rawPub, "PRIVATE KEY") {
		return CacheEntry{}, errors.New("refusing private key material in public-key cache")
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(rawPub))
	if err != nil || pub == nil {
		return CacheEntry{}, fmt.Errorf("invalid OpenSSH public key: %w", err)
	}
	canonicalPub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	fingerprint := ssh.FingerprintSHA256(pub)

	opRef := strings.TrimSpace(e.OpRef)
	if !strings.HasPrefix(opRef, "op://") {
		return CacheEntry{}, errors.New("opRef must start with op://")
	}
	vaultID := strings.TrimSpace(e.VaultID)
	itemID := strings.TrimSpace(e.ItemID)
	if vaultID == "" || itemID == "" {
		return CacheEntry{}, errors.New("vaultId and itemId are required")
	}

	return CacheEntry{
		PublicKey:   canonicalPub,
		Fingerprint: fingerprint,
		VaultID:     vaultID,
		VaultTitle:  strings.TrimSpace(e.VaultTitle),
		ItemID:      itemID,
		ItemTitle:   strings.TrimSpace(e.ItemTitle),
		OpRef:       opRef,
		UpdatedAt:   e.UpdatedAt.UTC(),
	}, nil
}

func sortCacheEntries(entries []CacheEntry) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].VaultTitle != entries[j].VaultTitle {
			return entries[i].VaultTitle < entries[j].VaultTitle
		}
		if entries[i].ItemTitle != entries[j].ItemTitle {
			return entries[i].ItemTitle < entries[j].ItemTitle
		}
		if entries[i].ItemID != entries[j].ItemID {
			return entries[i].ItemID < entries[j].ItemID
		}
		return entries[i].Fingerprint < entries[j].Fingerprint
	})
}
