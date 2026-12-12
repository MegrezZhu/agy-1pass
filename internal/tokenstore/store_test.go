package tokenstore

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeKeyring is an in-memory Keyring so unit tests NEVER touch the host OS keyring.
type fakeKeyring struct {
	mu      sync.Mutex
	entries map[string]string
}

func newFakeKeyring() *fakeKeyring {
	return &fakeKeyring{entries: make(map[string]string)}
}

func (f *fakeKeyring) key(service, user string) string {
	return service + "\x00" + user
}

func (f *fakeKeyring) Set(service, user, secret string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries[f.key(service, user)] = secret
	return nil
}

func (f *fakeKeyring) Get(service, user string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.entries[f.key(service, user)]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

func (f *fakeKeyring) Delete(service, user string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := f.key(service, user)
	if _, ok := f.entries[k]; !ok {
		return ErrNotFound
	}
	delete(f.entries, k)
	return nil
}

func TestStore_RoundTripZeroPlaintextAndKeySizeBound(t *testing.T) {
	kr := newFakeKeyring()
	policyPath := filepath.Join(t.TempDir(), "policy.json")
	store := New(policyPath, kr)

	if store.Exists() {
		t.Fatalf("expected Exists() == false before Set")
	}
	if _, err := store.Get(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound before Set, got %v", err)
	}

	// Simulate a realistic long (~1KB+) 1Password Service Account JWT token.
	longToken := "ops_" + strings.Repeat("eyJhbGciOiJSUzI1NiJ9_SUPER_SECRET_SA_TOKEN_", 30)
	if err := store.Set(longToken); err != nil {
		t.Fatalf("Set failed: %v", err)
	}
	if !store.Exists() {
		t.Fatalf("expected Exists() == true after Set")
	}

	// Verify envelope on disk has zero plaintext and no UTF-8 BOM.
	rawEnv, err := os.ReadFile(store.EnvelopePath())
	if err != nil {
		t.Fatalf("read envelope: %v", err)
	}
	if bytes.HasPrefix(rawEnv, []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatalf("service-account.enc must not have UTF-8 BOM")
	}
	if strings.Contains(string(rawEnv), "ops_") || strings.Contains(string(rawEnv), "SUPER_SECRET_SA_TOKEN") {
		t.Fatalf("plaintext token leaked into service-account.enc!")
	}

	// Verify ONLY the small 32-byte key (base64 = 44 bytes, well under 128 bytes & Windows 2,560-byte limit) lives in keyring!
	krVal, err := kr.Get(KeyringService, store.KeyringUser())
	if err != nil {
		t.Fatalf("keyring missing key: %v", err)
	}
	if len(krVal) >= 128 {
		t.Fatalf("expected keyring value < 128 bytes, got %d bytes", len(krVal))
	}
	if strings.Contains(krVal, "ops_") {
		t.Fatalf("keyring should hold ONLY the 32-byte AES key, never the token itself")
	}

	got, err := store.Get()
	if err != nil {
		t.Fatalf("Get failed: %v", err)
	}
	if got != longToken {
		t.Fatalf("round-trip mismatch: got len %d, want len %d", len(got), len(longToken))
	}

	// Idempotent Clear removes both keyring key and envelope file.
	if err := store.Clear(); err != nil {
		t.Fatalf("Clear 1 failed: %v", err)
	}
	if store.Exists() {
		t.Fatalf("expected Exists() == false after Clear")
	}
	if _, err := kr.Get(KeyringService, store.KeyringUser()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected keyring entry deleted after Clear, got %v", err)
	}
	if err := store.Clear(); err != nil {
		t.Fatalf("second idempotent Clear failed: %v", err)
	}
}

func TestStore_TamperMissingKeyAndMovedDirFailClosed(t *testing.T) {
	kr := newFakeKeyring()
	dirA := t.TempDir()
	dirB := t.TempDir()

	storeA := New(filepath.Join(dirA, "policy.json"), kr)
	storeB := New(filepath.Join(dirB, "policy.json"), kr)

	// Distinct policy directories produce distinct keyring user keys.
	if storeA.KeyringUser() == storeB.KeyringUser() {
		t.Fatalf("expected distinct keyring users for distinct policy dirs, both got %q", storeA.KeyringUser())
	}

	if err := storeA.Set("ops_TEST_SECRET_TOKEN_ABCDEF123456"); err != nil {
		t.Fatalf("storeA.Set: %v", err)
	}

	// 1. Copying envelope + key to another policy directory fails closed due to AAD mismatch!
	rawEnv, err := os.ReadFile(storeA.EnvelopePath())
	if err != nil {
		t.Fatalf("read envA: %v", err)
	}
	if err := os.WriteFile(storeB.EnvelopePath(), rawEnv, 0o600); err != nil {
		t.Fatalf("write envB: %v", err)
	}
	keyA, _ := kr.Get(KeyringService, storeA.KeyringUser())
	_ = kr.Set(KeyringService, storeB.KeyringUser(), keyA)
	if _, err := storeB.Get(); err == nil {
		t.Fatalf("expected AAD mismatch when envelope is moved to a different policy directory")
	}

	// 2. Tampering ciphertext byte fails closed!
	var env envelope
	if err := json.Unmarshal(rawEnv, &env); err != nil {
		t.Fatalf("unmarshal env: %v", err)
	}
	ctBytes, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		t.Fatalf("decode ct: %v", err)
	}
	ctBytes[0] ^= 0xFF
	env.Ciphertext = base64.StdEncoding.EncodeToString(ctBytes)
	tampered, _ := json.Marshal(env)
	if err := os.WriteFile(storeA.EnvelopePath(), tampered, 0o600); err != nil {
		t.Fatalf("write tampered: %v", err)
	}
	if _, err := storeA.Get(); err == nil {
		t.Fatalf("expected tampered ciphertext to fail closed")
	}

	// 3. Restoring valid envelope but deleting keyring key fails closed!
	if err := os.WriteFile(storeA.EnvelopePath(), rawEnv, 0o600); err != nil {
		t.Fatalf("restore env: %v", err)
	}
	_ = kr.Delete(KeyringService, storeA.KeyringUser())
	if _, err := storeA.Get(); err == nil || !strings.Contains(err.Error(), "missing from the OS keyring") {
		t.Fatalf("expected missing keyring key fail-closed error, got: %v", err)
	}
}

func TestStore_RejectsEmptyTokenAndWipeBytes(t *testing.T) {
	store := New(filepath.Join(t.TempDir(), "policy.json"), newFakeKeyring())
	if err := store.Set("   "); err == nil {
		t.Fatalf("expected empty token to be rejected")
	}
	buf := []byte("secret-bytes")
	WipeBytes(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("WipeBytes left non-zero byte at %d", i)
		}
	}
}
