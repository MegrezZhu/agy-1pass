package sshagent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"agy-1pass/internal/opclient"
	"agy-1pass/internal/policy"
)

type fakeOpClient struct {
	mu              sync.Mutex
	vaults          []opclient.VaultMetadata
	discovered      map[string][]opclient.SSHKeyItem // keyed by vaultID
	resolvedSecrets map[string]string
	activeSecrets   []string

	listVaultsCalls    int
	discoverCalls      int
	resolveSecretCalls int
	lastResolvedRef    string
	resolveErr         error
}

func (f *fakeOpClient) ActiveSecrets() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.activeSecrets...)
}

func (f *fakeOpClient) ListVaults(_ context.Context) ([]opclient.VaultMetadata, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listVaultsCalls++
	return append([]opclient.VaultMetadata(nil), f.vaults...), nil
}

func (f *fakeOpClient) ListItems(_ context.Context, _ string) ([]opclient.ItemMetadata, error) {
	return nil, errors.New("not implemented")
}

func (f *fakeOpClient) GetItemMetadata(_ context.Context, _, _ string) (*opclient.ItemDetailMetadata, error) {
	return nil, errors.New("not implemented")
}

func (f *fakeOpClient) ListEnvironments(_ context.Context) ([]opclient.EnvironmentMetadata, error) {
	return nil, errors.New("not implemented")
}

func (f *fakeOpClient) ListEnvironmentSecretNames(_ context.Context, _ string) ([]opclient.EnvironmentSecretMetadata, error) {
	return nil, errors.New("not implemented")
}

func (f *fakeOpClient) DiscoverSSHKeys(_ context.Context, vaultIDs []string) ([]opclient.SSHKeyItem, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.discoverCalls++
	var out []opclient.SSHKeyItem
	for _, id := range vaultIDs {
		out = append(out, f.discovered[id]...)
	}
	return out, nil
}

func (f *fakeOpClient) ResolveSecret(_ context.Context, opRef string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resolveSecretCalls++
	f.lastResolvedRef = opRef
	if f.resolveErr != nil {
		return "", f.resolveErr
	}
	v, ok := f.resolvedSecrets[opRef]
	if !ok {
		return "", errors.New("secret not found")
	}
	return v, nil
}

func (f *fakeOpClient) ResolveEnvironment(_ context.Context, _ string) (map[string]string, error) {
	return nil, errors.New("not implemented")
}

func (f *fakeOpClient) counts() (listVaults, discover, resolve int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.listVaultsCalls, f.discoverCalls, f.resolveSecretCalls
}

type testKeypair struct {
	pub        ssh.PublicKey
	pubLine    string
	fp         string
	privPEM    string
	signer     ssh.Signer
}

func generateTestEd25519Key(t *testing.T) testKeypair {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("MarshalPrivateKey(ed25519): %v", err)
	}
	privPEM := string(pem.EncodeToMemory(block))
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey: %v", err)
	}
	return testKeypair{
		pub:     sshPub,
		pubLine: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))),
		fp:      ssh.FingerprintSHA256(sshPub),
		privPEM: privPEM,
		signer:  signer,
	}
}

func generateTestRSAKey(t *testing.T) testKeypair {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("MarshalPrivateKey(rsa): %v", err)
	}
	privPEM := string(pem.EncodeToMemory(block))
	sshPub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey(rsa): %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("ssh.NewSignerFromKey(rsa): %v", err)
	}
	return testKeypair{
		pub:     sshPub,
		pubLine: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))),
		fp:      ssh.FingerprintSHA256(sshPub),
		privPEM: privPEM,
		signer:  signer,
	}
}

func TestCache_RoundTripPolicyFilteringAndZeroPrivateKeysOnDisk(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	cachePath := CachePath(policyPath)
	if filepath.Base(cachePath) != CacheFileName {
		t.Fatalf("unexpected CachePath: %q", cachePath)
	}

	kDev := generateTestEd25519Key(t)
	kOther := generateTestEd25519Key(t)

	client := &fakeOpClient{
		vaults: []opclient.VaultMetadata{
			{ID: "v-dev", Title: "Dev"},
			{ID: "v-other", Title: "Other"},
		},
		discovered: map[string][]opclient.SSHKeyItem{
			"v-dev": {
				{
					VaultID:    "v-dev",
					VaultTitle: "Dev",
					ItemID:     "i-dev",
					ItemTitle:  "Dev Key",
					PublicKey:  kDev.pubLine,
					OpRef:      "op://v-dev/i-dev/private key?ssh-format=openssh",
				},
			},
			"v-other": {
				{
					VaultID:    "v-other",
					VaultTitle: "Other",
					ItemID:     "i-other",
					ItemTitle:  "Other Key",
					PublicKey:  kOther.pubLine,
					OpRef:      "op://v-other/i-other/private key?ssh-format=openssh",
				},
			},
		},
		resolvedSecrets: map[string]string{
			"op://v-dev/i-dev/private key?ssh-format=openssh":     kDev.privPEM,
			"op://v-other/i-other/private key?ssh-format=openssh": kOther.privPEM,
		},
	}

	// Default-deny policy (no allowed vaults) MUST fail with actionable hint.
	_, err := RefreshCache(context.Background(), cachePath, client, &policy.Policy{})
	if !errors.Is(err, ErrNoAllowedVaults) {
		t.Fatalf("expected ErrNoAllowedVaults, got %v", err)
	}
	if !strings.Contains(err.Error(), "agy-1pass policy allow-vault") {
		t.Fatalf("expected allow-vault hint in error, got %q", err.Error())
	}

	// Refresh with both vaults allowed.
	bothPol := &policy.Policy{AllowedVaults: []string{"Dev", "Other"}}
	c, err := RefreshCache(context.Background(), cachePath, client, bothPol)
	if err != nil {
		t.Fatalf("RefreshCache failed: %v", err)
	}
	if len(c.Entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(c.Entries))
	}

	// Verify file on disk: UTF-8 without BOM, zero private keys.
	raw, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("read cache file: %v", err)
	}
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatalf("ssh-pubkey-cache.json must not have UTF-8 BOM")
	}
	if strings.Contains(string(raw), "PRIVATE KEY") || strings.Contains(string(raw), kDev.privPEM) {
		t.Fatalf("ssh-pubkey-cache.json leaked private key material!")
	}
	if _, _, resolves := client.counts(); resolves != 0 {
		t.Fatalf("RefreshCache must never resolve private keys, got %d ResolveSecret calls", resolves)
	}

	// LoadCache with narrower policy (only Dev allowed) MUST strictly hide Other vault's key.
	devOnlyPol := &policy.Policy{AllowedVaults: []string{"Dev"}}
	filtered, err := LoadCache(cachePath, devOnlyPol)
	if err != nil {
		t.Fatalf("LoadCache failed: %v", err)
	}
	if len(filtered.Entries) != 1 || filtered.Entries[0].ItemID != "i-dev" || filtered.Entries[0].Fingerprint != kDev.fp {
		t.Fatalf("expected only Dev key after filtering, got %+v", filtered.Entries)
	}

	// SaveCache MUST refuse private key material in PublicKey field.
	badErr := SaveCache(cachePath, &Cache{
		Version:   CacheVersion,
		UpdatedAt: time.Now().UTC(),
		Entries: []CacheEntry{
			{
				PublicKey: kDev.privPEM,
				VaultID:   "v-dev",
				ItemID:    "i-dev",
				OpRef:     "op://v-dev/i-dev/private key?ssh-format=openssh",
			},
		},
	})
	if badErr == nil {
		t.Fatalf("expected SaveCache to refuse private key PEM")
	}
}

func TestAgent_LazyListSignRSAFlagsMismatchRefreshAndReadOnly(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, CacheFileName)

	kEd := generateTestEd25519Key(t)
	kRSA := generateTestRSAKey(t)
	kOther := generateTestEd25519Key(t)

	refEd := "op://v-dev/i-ed/private key?ssh-format=openssh"
	refRSA := "op://v-dev/i-rsa/private key?ssh-format=openssh"

	pol := &policy.Policy{AllowedVaults: []string{"Dev"}}
	if err := SaveCache(cachePath, &Cache{
		Version:   CacheVersion,
		UpdatedAt: time.Now().UTC(),
		Entries: []CacheEntry{
			{
				PublicKey:  kEd.pubLine,
				VaultID:    "v-dev",
				VaultTitle: "Dev",
				ItemID:     "i-ed",
				ItemTitle:  "Ed25519 Key",
				OpRef:      refEd,
			},
		},
	}); err != nil {
		t.Fatalf("SaveCache: %v", err)
	}

	client := &fakeOpClient{
		vaults: []opclient.VaultMetadata{{ID: "v-dev", Title: "Dev"}},
		discovered: map[string][]opclient.SSHKeyItem{
			"v-dev": {
				{VaultID: "v-dev", VaultTitle: "Dev", ItemID: "i-ed", ItemTitle: "Ed25519 Key", PublicKey: kEd.pubLine, OpRef: refEd},
				{VaultID: "v-dev", VaultTitle: "Dev", ItemID: "i-rsa", ItemTitle: "RSA Key", PublicKey: kRSA.pubLine, OpRef: refRSA},
			},
		},
		resolvedSecrets: map[string]string{
			refEd:  kEd.privPEM,
			refRSA: kRSA.privPEM,
		},
		activeSecrets: []string{"ops_SECRET_TOKEN_12345"},
	}

	ag, err := NewAgent(context.Background(), AgentConfig{
		CachePath: cachePath,
		Client:    client,
		Policy:    pol,
	})
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}

	// 1. List() reads warm cache with ZERO 1Password API calls!
	keys, err := ag.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(keys) != 1 || !bytes.Equal(keys[0].Blob, kEd.pub.Marshal()) {
		t.Fatalf("unexpected List keys: %+v", keys)
	}
	lv, disc, res := client.counts()
	if lv != 0 || disc != 0 || res != 0 {
		t.Fatalf("expected 0 API calls on warm List(), got listVaults=%d discover=%d resolve=%d", lv, disc, res)
	}

	// 2. Ed25519 Sign() resolves ONLY that 1 key and verifies cleanly.
	payload := []byte("hello agy-1pass commit signing")
	sig, err := ag.Sign(kEd.pub, payload)
	if err != nil {
		t.Fatalf("Ed25519 Sign: %v", err)
	}
	if err := kEd.pub.Verify(payload, sig); err != nil {
		t.Fatalf("Ed25519 signature verification failed: %v", err)
	}
	lv, disc, res = client.counts()
	if lv != 0 || disc != 0 || res != 1 {
		t.Fatalf("expected 0 discovery and 1 resolve after Ed25519 Sign, got lv=%d disc=%d res=%d", lv, disc, res)
	}

	// 3. Cache-miss on kRSA triggers AT MOST ONE auto-refresh, then signs with RSA SHA-256 and SHA-512!
	sig256, err := ag.SignWithFlags(kRSA.pub, payload, agent.SignatureFlagRsaSha256)
	if err != nil {
		t.Fatalf("RSA SHA-256 SignWithFlags: %v", err)
	}
	if sig256.Format != ssh.KeyAlgoRSASHA256 {
		t.Fatalf("expected signature format %q, got %q", ssh.KeyAlgoRSASHA256, sig256.Format)
	}
	if err := kRSA.pub.Verify(payload, sig256); err != nil {
		t.Fatalf("RSA SHA-256 verify failed: %v", err)
	}

	sig512, err := ag.SignWithFlags(kRSA.pub, payload, agent.SignatureFlagRsaSha512)
	if err != nil {
		t.Fatalf("RSA SHA-512 SignWithFlags: %v", err)
	}
	if sig512.Format != ssh.KeyAlgoRSASHA512 {
		t.Fatalf("expected signature format %q, got %q", ssh.KeyAlgoRSASHA512, sig512.Format)
	}
	if err := kRSA.pub.Verify(payload, sig512); err != nil {
		t.Fatalf("RSA SHA-512 verify failed: %v", err)
	}
	lv, disc, res = client.counts()
	if disc != 1 || res != 3 {
		t.Fatalf("expected 1 auto-refresh and 3 resolves, got lv=%d disc=%d res=%d", lv, disc, res)
	}

	// 4. Unknown key after already refreshed MUST NOT trigger a second refresh!
	if _, err := ag.Sign(kOther.pub, payload); err == nil {
		t.Fatalf("expected error for unknown key")
	}
	_, discAfter, _ := client.counts()
	if discAfter != 1 {
		t.Fatalf("expected at most 1 auto-refresh per agent lifetime, got %d", discAfter)
	}

	// 5. Public-key mismatch (item rotated/swapped in 1Password) MUST fail closed!
	client.mu.Lock()
	client.resolvedSecrets[refEd] = kOther.privPEM // Wrong private key returned for refEd!
	client.mu.Unlock()
	_, mismatchErr := ag.Sign(kEd.pub, payload)
	if mismatchErr == nil || !strings.Contains(mismatchErr.Error(), "public key mismatch") {
		t.Fatalf("expected public key mismatch fail-closed error, got %v", mismatchErr)
	}
	if strings.Contains(mismatchErr.Error(), "PRIVATE KEY") {
		t.Fatalf("mismatch error leaked private key material: %v", mismatchErr)
	}

	// 6. Conflicting RSA flags rejected.
	if _, err := ag.SignWithFlags(kRSA.pub, payload, agent.SignatureFlagRsaSha256|agent.SignatureFlagRsaSha512); err == nil {
		t.Fatalf("expected error for conflicting RSA flags")
	}

	// 7. Error scrubbing: never leak active Service Account token in Sign errors.
	client.mu.Lock()
	client.resolveErr = errors.New("backend failure token=ops_SECRET_TOKEN_12345")
	client.mu.Unlock()
	_, scrubErr := ag.Sign(kEd.pub, payload)
	if scrubErr == nil || strings.Contains(scrubErr.Error(), "ops_SECRET_TOKEN_12345") {
		t.Fatalf("Sign error leaked active Service Account token: %v", scrubErr)
	}

	// 8. Strictly read-only: ALL mutating/unsupported ExtendedAgent methods return explicit errors.
	if err := ag.Add(agent.AddedKey{}); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("Add: expected ErrReadOnly, got %v", err)
	}
	if err := ag.Remove(kEd.pub); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("Remove: expected ErrReadOnly, got %v", err)
	}
	if err := ag.RemoveAll(); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("RemoveAll: expected ErrReadOnly, got %v", err)
	}
	if err := ag.Lock([]byte("pw")); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("Lock: expected ErrReadOnly, got %v", err)
	}
	if err := ag.Unlock([]byte("pw")); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("Unlock: expected ErrReadOnly, got %v", err)
	}
	if _, err := ag.Signers(); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("Signers: expected ErrReadOnly, got %v", err)
	}
	if _, err := ag.Extension("query", nil); !errors.Is(err, agent.ErrExtensionUnsupported) {
		t.Fatalf("Extension: expected ErrExtensionUnsupported, got %v", err)
	}
}

func TestAgent_StaleOpRefSelfHealsViaSingleAutoRefresh(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, CacheFileName)
	kp := generateTestEd25519Key(t)

	const staleRef = "op://v-dev/i-loc/private key?ssh-format=openssh"
	const fixedRef = "op://v-dev/i-loc/private_key?ssh-format=openssh"

	if err := SaveCache(cachePath, &Cache{
		Version:   CacheVersion,
		UpdatedAt: time.Now().UTC(),
		Entries: []CacheEntry{{
			PublicKey:  kp.pubLine,
			VaultID:    "v-dev",
			VaultTitle: "Dev",
			ItemID:     "i-loc",
			ItemTitle:  "Localized Key",
			OpRef:      staleRef,
		}},
	}); err != nil {
		t.Fatalf("SaveCache: %v", err)
	}

	client := &fakeOpClient{
		vaults: []opclient.VaultMetadata{{ID: "v-dev", Title: "Dev"}},
		discovered: map[string][]opclient.SSHKeyItem{
			"v-dev": {{
				VaultID:    "v-dev",
				VaultTitle: "Dev",
				ItemID:     "i-loc",
				ItemTitle:  "Localized Key",
				PublicKey:  kp.pubLine,
				OpRef:      fixedRef,
			}},
		},
		resolvedSecrets: map[string]string{
			fixedRef: kp.privPEM,
		},
	}

	ag, err := NewAgent(context.Background(), AgentConfig{
		CachePath: cachePath,
		Client:    client,
		Policy:    &policy.Policy{AllowedVaults: []string{"Dev"}},
	})
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}

	payload := []byte("self-heal stale opRef test")
	sig, err := ag.Sign(kp.pub, payload)
	if err != nil {
		t.Fatalf("Sign with stale cached opRef failed to self-heal: %v", err)
	}
	if err := kp.pub.Verify(payload, sig); err != nil {
		t.Fatalf("verify signature: %v", err)
	}
	_, disc, res := client.counts()
	if disc != 1 || res != 2 {
		t.Fatalf("expected 1 auto-refresh and 2 ResolveSecret attempts (stale fail + fixed success), got disc=%d res=%d", disc, res)
	}
}

func TestCacheInfo_SoftTTLAndFormatAge(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "policy.json")
	pol := &policy.Policy{AllowedVaults: []string{"Dev"}}

	// Missing cache returns Exists=false, Stale=false, no error.
	info, err := CacheInfo(policyPath, pol)
	if err != nil || info.Exists || info.Stale || len(info.Entries) != 0 {
		t.Fatalf("missing CacheInfo = (%+v, %v)", info, err)
	}

	// EffectiveCacheTTL parsing: default, custom, "0" disables, invalid falls back.
	if got := effectiveCacheTTLWith(func(string) string { return "" }); got != DefaultCacheTTL {
		t.Fatalf("default TTL = %v, want %v", got, DefaultCacheTTL)
	}
	if got := effectiveCacheTTLWith(func(string) string { return "15m" }); got != 15*time.Minute {
		t.Fatalf("15m TTL = %v", got)
	}
	if got := effectiveCacheTTLWith(func(string) string { return "0" }); got != 0 {
		t.Fatalf("0 TTL = %v, want 0", got)
	}
	if got := effectiveCacheTTLWith(func(string) string { return "not-a-duration" }); got != DefaultCacheTTL {
		t.Fatalf("invalid TTL = %v, want default", got)
	}

	// Save stale cache (30h old) and verify CacheInfo reports Stale=true unless TTL=0.
	kp := generateTestEd25519Key(t)
	oldTime := time.Now().UTC().Add(-30 * time.Hour)
	if err := SaveCache(CachePath(policyPath), &Cache{
		Version:   CacheVersion,
		UpdatedAt: oldTime,
		Entries: []CacheEntry{{
			PublicKey:  kp.pubLine,
			VaultID:    "v-dev",
			VaultTitle: "Dev",
			ItemID:     "i-1",
			ItemTitle:  "Git Key",
			OpRef:      "op://v-dev/i-1/private_key?ssh-format=openssh",
			UpdatedAt:  oldTime,
		}},
	}); err != nil {
		t.Fatalf("SaveCache: %v", err)
	}

	t.Setenv(EnvSSHCacheTTL, "")
	staleInfo, err := CacheInfo(policyPath, pol)
	if err != nil || !staleInfo.Exists || !staleInfo.Stale || len(staleInfo.Entries) != 1 {
		t.Fatalf("expected stale CacheInfo, got (%+v, %v)", staleInfo, err)
	}

	t.Setenv(EnvSSHCacheTTL, "0")
	disabledInfo, err := CacheInfo(policyPath, pol)
	if err != nil || !disabledInfo.Exists || disabledInfo.Stale {
		t.Fatalf("expected Stale=false when TTL=0, got (%+v, %v)", disabledInfo, err)
	}

	if FormatAge(2*time.Second) != "just now" || FormatAge(12*time.Minute) != "12m ago" || FormatAge(3*time.Hour) != "3h ago" || FormatAge(50*time.Hour) != "2d ago" {
		t.Fatalf("unexpected FormatAge outputs")
	}
}

func TestAgent_EnsurePublicKeyAndKeyFilterScoping(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, CacheFileName)
	k1 := generateTestEd25519Key(t)
	k2 := generateTestEd25519Key(t)

	ref1 := "op://v-dev/i-gh/private_key?ssh-format=openssh"
	ref2 := "op://v-dev/i-work/private_key?ssh-format=openssh"
	pol := &policy.Policy{AllowedVaults: []string{"Dev"}}

	// Seed cache with ONLY k1 initially.
	if err := SaveCache(cachePath, &Cache{
		Version:   CacheVersion,
		UpdatedAt: time.Now().UTC(),
		Entries: []CacheEntry{{
			PublicKey:  k1.pubLine,
			VaultID:    "v-dev",
			VaultTitle: "Dev",
			ItemID:     "i-gh",
			ItemTitle:  "GitHub Key",
			OpRef:      ref1,
		}},
	}); err != nil {
		t.Fatalf("SaveCache: %v", err)
	}

	client := &fakeOpClient{
		vaults: []opclient.VaultMetadata{{ID: "v-dev", Title: "Dev"}},
		discovered: map[string][]opclient.SSHKeyItem{
			"v-dev": {
				{VaultID: "v-dev", VaultTitle: "Dev", ItemID: "i-gh", ItemTitle: "GitHub Key", PublicKey: k1.pubLine, OpRef: ref1},
				{VaultID: "v-dev", VaultTitle: "Dev", ItemID: "i-work", ItemTitle: "Work GitLab Key", PublicKey: k2.pubLine, OpRef: ref2},
			},
		},
		resolvedSecrets: map[string]string{
			ref1: k1.privPEM,
			ref2: k2.privPEM,
		},
	}

	// 1. EnsurePublicKey on warm k1 makes 0 discovery calls.
	ag, err := NewAgent(context.Background(), AgentConfig{CachePath: cachePath, Client: client, Policy: pol})
	if err != nil {
		t.Fatalf("NewAgent: %v", err)
	}
	if err := ag.EnsurePublicKey(context.Background(), k1.pub); err != nil {
		t.Fatalf("EnsurePublicKey(k1): %v", err)
	}
	if _, disc, _ := client.counts(); disc != 0 {
		t.Fatalf("warm EnsurePublicKey(k1) must make 0 discovery calls, got %d", disc)
	}

	// 2. EnsurePublicKey on missing k2 triggers exactly 1 pre-flight refresh so List() immediately sees k2!
	if err := ag.EnsurePublicKey(context.Background(), k2.pub); err != nil {
		t.Fatalf("EnsurePublicKey(k2): %v", err)
	}
	if _, disc, _ := client.counts(); disc != 1 {
		t.Fatalf("miss EnsurePublicKey(k2) should make 1 discovery call, got %d", disc)
	}
	keys, err := ag.List()
	if err != nil || len(keys) != 2 {
		t.Fatalf("expected 2 keys after EnsurePublicKey(k2), got %d err=%v", len(keys), err)
	}

	// 3. KeyFilter offers STRICTLY the 1 matching key (by title, ID, or fingerprint) and refuses unrelated key.
	for _, selector := range []string{"work gitlab key", "i-work", k2.fp} {
		filteredAg, err := NewAgent(context.Background(), AgentConfig{
			CachePath: cachePath,
			Client:    client,
			Policy:    pol,
			KeyFilter: selector,
		})
		if err != nil {
			t.Fatalf("NewAgent(selector=%q): %v", selector, err)
		}
		fKeys, err := filteredAg.List()
		if err != nil || len(fKeys) != 1 || !bytes.Equal(fKeys[0].Blob, k2.pub.Marshal()) {
			t.Fatalf("selector %q: expected strictly k2, got %d keys err=%v", selector, len(fKeys), err)
		}
		// Refuses signing with k1 even though k1 is in allowlisted vault.
		if _, err := filteredAg.Sign(k1.pub, []byte("payload")); err == nil {
			t.Fatalf("selector %q must refuse unrelated key k1", selector)
		}
	}

	// 4. Unmatched selector returns clear error naming selector and available key titles.
	badAg, err := NewAgent(context.Background(), AgentConfig{
		CachePath: cachePath,
		Client:    client,
		Policy:    pol,
		KeyFilter: "Nonexistent Key",
	})
	if err != nil {
		t.Fatalf("NewAgent(bad selector): %v", err)
	}
	_, listErr := badAg.List()
	if listErr == nil || !strings.Contains(listErr.Error(), "Nonexistent Key") || !strings.Contains(listErr.Error(), "GitHub Key") {
		t.Fatalf("expected clear error naming selector and available titles, got %v", listErr)
	}
}
