package tokenstore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/zalando/go-keyring"

	"agy-1pass/internal/policy"
)

const (
	// KeyringService is the native OS keyring service name used by agy-1pass.
	KeyringService = "agy-1pass"

	envelopeFileName = "service-account.enc"
	envelopeVersion  = 1
	envelopeAlg      = "AES-256-GCM"
	keySizeBytes     = 32
	aadPrefix        = "agy-1pass:service-account:v1:"
)

// ErrNotFound is returned when no stored Service Account token exists.
var ErrNotFound = errors.New("service account token not found")

// Keyring abstracts the native OS credential store for deterministic, host-safe tests.
type Keyring interface {
	Set(service, user, secret string) error
	Get(service, user string) (string, error)
	Delete(service, user string) error
}

// OSKeyring wraps github.com/zalando/go-keyring (Windows Credential Manager,
// macOS Keychain, Linux Secret Service).
type OSKeyring struct{}

func (OSKeyring) Set(service, user, secret string) error {
	return keyring.Set(service, user, secret)
}

func (OSKeyring) Get(service, user string) (string, error) {
	val, err := keyring.Get(service, user)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", ErrNotFound
	}
	return val, err
}

func (OSKeyring) Delete(service, user string) error {
	err := keyring.Delete(service, user)
	if errors.Is(err, keyring.ErrNotFound) {
		return ErrNotFound
	}
	return err
}

// WipeBytes overwrites b with zeros to minimize secret residency in memory.
func WipeBytes(b []byte) {
	clear(b)
}

type envelope struct {
	Version    int    `json:"version"`
	Alg        string `json:"alg"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

// Store persists a 1Password Service Account token using envelope encryption:
// a random 32-byte AES-256-GCM key lives ONLY in the native OS keyring, and the
// encrypted token envelope lives in service-account.enc alongside policy.json.
type Store struct {
	envelopePath string
	keyUser      string
	kr           Keyring
}

// New constructs a Store bound to the directory containing policyPath.
// When kr is nil, OSKeyring is used.
func New(policyPath string, kr Keyring) *Store {
	if kr == nil {
		kr = OSKeyring{}
	}
	dir := filepath.Dir(strings.TrimSpace(policyPath))
	if dir == "" {
		dir = "."
	}
	normDir, err := policy.NormalizeWorkspacePath(dir)
	if err != nil {
		normDir = filepath.ToSlash(filepath.Clean(dir))
	}
	hashInput := normDir
	if runtime.GOOS == "windows" {
		hashInput = strings.ToLower(hashInput)
	}
	sum := sha256.Sum256([]byte(hashInput))
	keyUser := "sa-key-" + hex.EncodeToString(sum[:])[:16]

	return &Store{
		envelopePath: filepath.Join(dir, envelopeFileName),
		keyUser:      keyUser,
		kr:           kr,
	}
}

// EnvelopePath returns the path to service-account.enc alongside policy.json.
func (s *Store) EnvelopePath() string {
	return s.envelopePath
}

// KeyringUser returns the policy-dir-scoped keyring account identifier.
func (s *Store) KeyringUser() string {
	return s.keyUser
}

// Exists reports whether service-account.enc is present on disk without touching the OS keyring.
func (s *Store) Exists() bool {
	info, err := os.Stat(s.envelopePath)
	return err == nil && !info.IsDir()
}

// Set encrypts token using a freshly generated 32-byte AES-256-GCM key, stores ONLY
// the 32-byte key in the OS keyring, and writes the versioned JSON envelope atomically (0600).
func (s *Store) Set(token string) error {
	trimmed := strings.TrimSpace(token)
	if trimmed == "" {
		return errors.New("service account token must not be empty")
	}
	plaintext := []byte(trimmed)
	defer WipeBytes(plaintext)

	key := make([]byte, keySizeBytes)
	defer WipeBytes(key)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return fmt.Errorf("generate AES-256 key: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return fmt.Errorf("init AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return fmt.Errorf("init AES-GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return fmt.Errorf("generate AES-GCM nonce: %w", err)
	}

	aad := []byte(aadPrefix + s.keyUser)
	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)

	env := envelope{
		Version:    envelopeVersion,
		Alg:        envelopeAlg,
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	}
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal token envelope: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(s.envelopePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create envelope directory: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".service-account-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp envelope file: %w", err)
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
		return fmt.Errorf("set envelope permissions: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp envelope file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp envelope file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp envelope file: %w", err)
	}

	keyB64 := base64.StdEncoding.EncodeToString(key)
	if err := s.kr.Set(KeyringService, s.keyUser, keyB64); err != nil {
		return fmt.Errorf("store decryption key in OS keyring: %w", err)
	}

	if err := os.Rename(tmpName, s.envelopePath); err != nil {
		return fmt.Errorf("replace token envelope file: %w", err)
	}
	cleanup = false
	return nil
}

// Get loads and decrypts the stored Service Account token.
// Returns ErrNotFound if service-account.enc does not exist.
// Fails closed if service-account.enc exists but is corrupted, tampered, moved, or missing its keyring key.
func (s *Store) Get() (string, error) {
	data, err := os.ReadFile(s.envelopePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("read token envelope %q: %w", s.envelopePath, err)
	}

	var env envelope
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return "", fmt.Errorf("parse token envelope %q (fail-closed): %w", s.envelopePath, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return "", fmt.Errorf("parse token envelope %q (fail-closed): unexpected trailing data", s.envelopePath)
	}
	if env.Version != envelopeVersion {
		return "", fmt.Errorf("unsupported token envelope version %d in %q", env.Version, s.envelopePath)
	}
	if env.Alg != envelopeAlg {
		return "", fmt.Errorf("unsupported token envelope algorithm %q in %q", env.Alg, s.envelopePath)
	}

	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return "", fmt.Errorf("decode envelope nonce: %w", err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil || len(ciphertext) == 0 {
		return "", errors.New("decode envelope ciphertext: invalid or empty ciphertext")
	}

	keyB64, err := s.kr.Get(KeyringService, s.keyUser)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, keyring.ErrNotFound) {
			return "", fmt.Errorf(
				"token envelope %q exists but decryption key %q is missing from the OS keyring (fail-closed): "+
					"run `agy-1pass auth set-service-account` to re-store or `agy-1pass auth clear-service-account` to clear",
				s.envelopePath, s.keyUser,
			)
		}
		return "", fmt.Errorf("load decryption key from OS keyring: %w", err)
	}

	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(keyB64))
	if err != nil {
		return "", fmt.Errorf("decode OS keyring key: %w", err)
	}
	defer WipeBytes(key)
	if len(key) != keySizeBytes {
		return "", fmt.Errorf("invalid OS keyring key length %d (expected %d)", len(key), keySizeBytes)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("init AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("init AES-GCM: %w", err)
	}
	if len(nonce) != gcm.NonceSize() {
		return "", fmt.Errorf("invalid envelope nonce length %d (expected %d)", len(nonce), gcm.NonceSize())
	}

	aad := []byte(aadPrefix + s.keyUser)
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return "", fmt.Errorf(
			"failed to decrypt token envelope %q (envelope may be corrupted, tampered with, or moved from another policy directory): %w",
			s.envelopePath, err,
		)
	}
	defer WipeBytes(plaintext)

	return string(plaintext), nil
}

// Clear removes both the OS keyring entry and service-account.enc.
// It is idempotent when either or both are already absent.
func (s *Store) Clear() error {
	var errs []error
	if err := s.kr.Delete(KeyringService, s.keyUser); err != nil && !errors.Is(err, ErrNotFound) && !errors.Is(err, keyring.ErrNotFound) {
		errs = append(errs, fmt.Errorf("delete OS keyring key: %w", err))
	}
	if err := os.Remove(s.envelopePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("remove %q: %w", s.envelopePath, err))
	}
	return errors.Join(errs...)
}
