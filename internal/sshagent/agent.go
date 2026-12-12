package sshagent

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"agy-1pass/internal/opclient"
	"agy-1pass/internal/policy"
	"agy-1pass/internal/scrub"
	"agy-1pass/internal/tokenstore"
)

// ErrReadOnly is returned for all mutating SSH agent protocol operations.
var ErrReadOnly = errors.New("agy-1pass ssh-agent is read-only")

// AgentConfig configures a lazy, read-only in-memory SSH agent backed by 1Password.
type AgentConfig struct {
	CachePath string
	Client    opclient.Client
	Policy    *policy.Policy
}

// Agent implements golang.org/x/crypto/ssh/agent.ExtendedAgent as a strictly
// read-only, lazy-signing SSH agent:
//   - List() serves cached public keys filtered by Policy with 0 private-key fetches.
//   - Sign() / SignWithFlags() resolves ONLY the 1 requested private key on demand,
//     verifies the derived public key matches, signs in memory, and wipes PEM bytes.
type Agent struct {
	ctx       context.Context
	cachePath string
	client    opclient.Client
	policy    *policy.Policy

	mu        sync.Mutex
	entries   []CacheEntry
	loaded    bool
	refreshed bool
}

var _ agent.ExtendedAgent = (*Agent)(nil)

// NewAgent constructs a lazy read-only SSH agent. No 1Password API call occurs until
// a cache miss on List() or a Sign()/SignWithFlags() request.
func NewAgent(ctx context.Context, cfg AgentConfig) (*Agent, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(cfg.CachePath) == "" {
		return nil, errors.New("ssh agent cache path is required")
	}
	if cfg.Client == nil {
		return nil, errors.New("ssh agent 1Password client is required")
	}
	if cfg.Policy == nil {
		return nil, errors.New("ssh agent effective policy is required")
	}
	return &Agent{
		ctx:       ctx,
		cachePath: cfg.CachePath,
		client:    cfg.Client,
		policy:    cfg.Policy,
	}, nil
}

// List returns the public keys available in allowlisted vaults without resolving any
// private keys. If the cache file is missing or empty on first run, triggers at most
// one auto-refresh from 1Password.
func (a *Agent) List() ([]*agent.Key, error) {
	a.mu.Lock()
	entries, err := a.ensureEntriesLocked(true)
	a.mu.Unlock()
	if err != nil {
		return nil, a.scrubErr(nil, err)
	}

	keys := make([]*agent.Key, 0, len(entries))
	for _, e := range entries {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(e.PublicKey))
		if err != nil || pub == nil {
			continue
		}
		keys = append(keys, &agent.Key{
			Format:  pub.Type(),
			Blob:    pub.Marshal(),
			Comment: formatKeyComment(e),
		})
	}
	return keys, nil
}

// Sign delegates to SignWithFlags with flags = 0.
func (a *Agent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

// SignWithFlags lazily resolves ONLY the single matching SSH private key from 1Password,
// verifies its derived public key matches key, signs data respecting flags, and wipes
// PEM bytes immediately before returning.
func (a *Agent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	if key == nil {
		return nil, errors.New("public key is nil")
	}
	if err := validateSignatureFlags(flags); err != nil {
		return nil, err
	}

	targetBlob := key.Marshal()
	targetFP := ssh.FingerprintSHA256(key)

	entry, err := a.findEntryForPublicKey(targetBlob, targetFP)
	if err != nil {
		return nil, a.scrubErr(nil, err)
	}

	// Defense in depth: re-verify vault allowlist immediately before resolving secret.
	if a.policy == nil || !a.policy.IsVaultAllowed(entry.VaultID, entry.VaultTitle) {
		return nil, fmt.Errorf("vault %q is not allowlisted in effective policy", entry.VaultTitle)
	}

	rawSecret, err := a.client.ResolveSecret(a.ctx, entry.OpRef)
	if err != nil {
		// If the cached opRef went stale (e.g., field moved or older cache format) and
		// we have not yet refreshed this agent, auto-refresh once and retry if OpRef changed.
		if refreshedEntry, ok := a.tryRefreshStaleEntry(targetBlob, entry.OpRef); ok {
			if a.policy == nil || !a.policy.IsVaultAllowed(refreshedEntry.VaultID, refreshedEntry.VaultTitle) {
				return nil, fmt.Errorf("vault %q is not allowlisted in effective policy", refreshedEntry.VaultTitle)
			}
			entry = refreshedEntry
			rawSecret, err = a.client.ResolveSecret(a.ctx, entry.OpRef)
		}
		if err != nil {
			return nil, a.scrubErr(nil, fmt.Errorf("resolve SSH private key %q from 1Password: %w", entry.ItemTitle, err))
		}
	}

	pemBytes := []byte(rawSecret)
	rawSecret = ""
	defer tokenstore.WipeBytes(pemBytes)

	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		var passErr *ssh.PassphraseMissingError
		if errors.As(err, &passErr) {
			return nil, fmt.Errorf("SSH private key %q is passphrase-protected (passphrase-protected keys are not supported in headless Service Account mode)", entry.ItemTitle)
		}
		return nil, a.scrubErr(pemBytes, fmt.Errorf("parse SSH private key %q: %w", entry.ItemTitle, err))
	}

	// CRITICAL SECURITY INVARIANT: Fail closed if the resolved private key's derived
	// public key does not exactly match the requested public key (e.g., item swapped/rotated).
	if !bytes.Equal(signer.PublicKey().Marshal(), targetBlob) {
		return nil, fmt.Errorf(
			"public key mismatch for item %q (vault %q): resolved private key does not match requested key %s; run `agy-1pass ssh refresh`",
			entry.ItemTitle, entry.VaultTitle, targetFP,
		)
	}

	sig, err := signWithAlgorithmFlags(signer, data, flags, entry.ItemTitle)
	if err != nil {
		return nil, a.scrubErr(pemBytes, err)
	}
	return sig, nil
}

func validateSignatureFlags(flags agent.SignatureFlags) error {
	const knownMask = agent.SignatureFlagRsaSha256 | agent.SignatureFlagRsaSha512
	if flags&^knownMask != 0 {
		return fmt.Errorf("unsupported SSH agent signature flags: 0x%x", uint32(flags))
	}
	if flags&agent.SignatureFlagRsaSha256 != 0 && flags&agent.SignatureFlagRsaSha512 != 0 {
		return errors.New("conflicting SSH agent RSA SHA-256 and SHA-512 signature flags")
	}
	return nil
}

func signWithAlgorithmFlags(signer ssh.Signer, data []byte, flags agent.SignatureFlags, itemTitle string) (*ssh.Signature, error) {
	switch {
	case flags&agent.SignatureFlagRsaSha256 != 0:
		algSigner, ok := signer.(ssh.AlgorithmSigner)
		if !ok {
			return nil, fmt.Errorf("SSH key %q does not support RSA SHA-256 signing", itemTitle)
		}
		return algSigner.SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA256)
	case flags&agent.SignatureFlagRsaSha512 != 0:
		algSigner, ok := signer.(ssh.AlgorithmSigner)
		if !ok {
			return nil, fmt.Errorf("SSH key %q does not support RSA SHA-512 signing", itemTitle)
		}
		return algSigner.SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA512)
	default:
		return signer.Sign(rand.Reader, data)
	}
}

func (a *Agent) findEntryForPublicKey(targetBlob []byte, targetFP string) (CacheEntry, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	entries, err := a.ensureEntriesLocked(false)
	if err != nil && !errors.Is(err, ErrCacheNotFound) {
		return CacheEntry{}, err
	}
	if entry, ok := matchEntryByBlob(entries, targetBlob); ok {
		return entry, nil
	}

	// Cache miss: trigger at most ONE auto-refresh from 1Password and retry.
	if !a.refreshed {
		refreshed, rErr := a.refreshLocked()
		if rErr != nil {
			return CacheEntry{}, rErr
		}
		if entry, ok := matchEntryByBlob(refreshed, targetBlob); ok {
			return entry, nil
		}
	}

	return CacheEntry{}, fmt.Errorf(
		"no matching SSH key (%s) found in allowlisted 1Password vaults; run `agy-1pass ssh refresh` and `agy-1pass ssh list` to inspect available keys",
		targetFP,
	)
}

func (a *Agent) tryRefreshStaleEntry(targetBlob []byte, prevOpRef string) (CacheEntry, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.refreshed {
		return CacheEntry{}, false
	}
	refreshed, err := a.refreshLocked()
	if err != nil {
		return CacheEntry{}, false
	}
	entry, ok := matchEntryByBlob(refreshed, targetBlob)
	if !ok || entry.OpRef == prevOpRef {
		return CacheEntry{}, false
	}
	return entry, true
}

func (a *Agent) ensureEntriesLocked(autoRefreshIfEmpty bool) ([]CacheEntry, error) {
	if !a.loaded {
		c, err := LoadCache(a.cachePath, a.policy)
		if err == nil {
			a.entries = c.Entries
			a.loaded = true
		} else if errors.Is(err, ErrCacheNotFound) {
			a.entries = nil
			a.loaded = true
			if !autoRefreshIfEmpty {
				return nil, ErrCacheNotFound
			}
		} else {
			return nil, err
		}
	}

	if autoRefreshIfEmpty && len(a.entries) == 0 && !a.refreshed {
		return a.refreshLocked()
	}

	return append([]CacheEntry(nil), a.entries...), nil
}

func (a *Agent) refreshLocked() ([]CacheEntry, error) {
	a.refreshed = true
	c, err := RefreshCache(a.ctx, a.cachePath, a.client, a.policy)
	if err != nil {
		return nil, err
	}
	a.entries = c.Entries
	a.loaded = true
	return append([]CacheEntry(nil), a.entries...), nil
}

func matchEntryByBlob(entries []CacheEntry, targetBlob []byte) (CacheEntry, bool) {
	for _, e := range entries {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(e.PublicKey))
		if err != nil || pub == nil {
			continue
		}
		if bytes.Equal(pub.Marshal(), targetBlob) {
			return e, true
		}
	}
	return CacheEntry{}, false
}

func formatKeyComment(e CacheEntry) string {
	title := strings.TrimSpace(e.ItemTitle)
	vault := strings.TrimSpace(e.VaultTitle)
	switch {
	case title != "" && vault != "":
		return fmt.Sprintf("%s (%s)", title, vault)
	case title != "":
		return title
	case vault != "":
		return fmt.Sprintf("%s (%s)", e.ItemID, vault)
	default:
		return e.ItemID
	}
}

func (a *Agent) scrubErr(pemBytes []byte, err error) error {
	if err == nil {
		return nil
	}
	secrets := make([]string, 0, 2)
	if len(pemBytes) > 0 {
		secrets = append(secrets, string(pemBytes))
	}
	type activeSecretsProvider interface {
		ActiveSecrets() []string
	}
	if p, ok := a.client.(activeSecretsProvider); ok {
		secrets = append(secrets, p.ActiveSecrets()...)
	}
	if len(secrets) == 0 {
		return err
	}
	msg := err.Error()
	scrubbed := scrub.New(secrets).Scrub(msg)
	if scrubbed == msg {
		return err
	}
	return errors.New(scrubbed)
}

// Add is explicitly refused because this SSH agent is read-only.
func (a *Agent) Add(_ agent.AddedKey) error {
	return ErrReadOnly
}

// Remove is explicitly refused because this SSH agent is read-only.
func (a *Agent) Remove(_ ssh.PublicKey) error {
	return ErrReadOnly
}

// RemoveAll is explicitly refused because this SSH agent is read-only.
func (a *Agent) RemoveAll() error {
	return ErrReadOnly
}

// Lock is explicitly refused because this SSH agent is read-only.
func (a *Agent) Lock(_ []byte) error {
	return ErrReadOnly
}

// Unlock is explicitly refused because this SSH agent is read-only.
func (a *Agent) Unlock(_ []byte) error {
	return ErrReadOnly
}

// Signers is explicitly refused to avoid eager private-key resolution or exporting raw signers.
func (a *Agent) Signers() ([]ssh.Signer, error) {
	return nil, ErrReadOnly
}

// Extension is explicitly unsupported on this read-only SSH agent.
func (a *Agent) Extension(_ string, _ []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}
