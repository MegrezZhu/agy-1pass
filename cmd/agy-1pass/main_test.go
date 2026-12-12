package main

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"agy-1pass/internal/opclient"
	"agy-1pass/internal/policy"
)

func TestCLI_PolicyFlagBeforeAndAfterSubcommand(t *testing.T) {
	tmpPolicy := filepath.Join(t.TempDir(), "custom-policy.json")

	// 1. policy --policy <path> init
	var stdout, stderr bytes.Buffer
	code := runWithDeps([]string{"policy", "--policy", tmpPolicy, "init"}, strings.NewReader(""), &stdout, &stderr, cliDeps{})
	if code != 0 {
		t.Fatalf("policy init failed (code %d): stderr=%q", code, stderr.String())
	}

	// 2. doctor --policy <path> reports explicit path and source (--policy)
	stdout.Reset()
	stderr.Reset()
	code = runWithDeps([]string{"doctor", "--policy", tmpPolicy}, strings.NewReader(""), &stdout, &stderr, cliDeps{})
	if code != 0 {
		t.Fatalf("doctor failed (code %d): stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), tmpPolicy) || !strings.Contains(stdout.String(), "(--policy)") {
		t.Fatalf("expected doctor to show explicit policy path and source (--policy), got:\n%s", stdout.String())
	}

	// 3. --policy=<path> policy show
	stdout.Reset()
	stderr.Reset()
	code = runWithDeps([]string{"--policy=" + tmpPolicy, "policy", "show"}, strings.NewReader(""), &stdout, &stderr, cliDeps{})
	if code != 0 || !strings.Contains(stdout.String(), "source: --policy") {
		t.Fatalf("policy show failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestCLI_SetAccount_NoVerify(t *testing.T) {
	tmpPolicy := filepath.Join(t.TempDir(), "policy.json")
	validateCalled := false
	deps := cliDeps{
		validateAccount: func(_ context.Context, _ string) error {
			validateCalled = true
			return errors.New("should not be called with --no-verify")
		},
	}

	var stdout, stderr bytes.Buffer
	code := runWithDeps(
		[]string{"policy", "--policy", tmpPolicy, "set-account", "--no-verify", "Offline Account"},
		strings.NewReader(""),
		&stdout, &stderr, deps,
	)
	if code != 0 {
		t.Fatalf("set-account --no-verify failed (code %d): stderr=%q", code, stderr.String())
	}
	if validateCalled {
		t.Fatalf("expected Desktop validation to be skipped under --no-verify")
	}

	pol, err := policy.LoadPolicy(tmpPolicy)
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	if pol.DefaultAccount != "Offline Account" {
		t.Fatalf("DefaultAccount = %q, want Offline Account", pol.DefaultAccount)
	}
}

func TestCLI_SetAccount_CurlyApostropheRetryAndNotFoundHints(t *testing.T) {
	t.Run("retries ASCII apostrophe with curly apostrophe and saves", func(t *testing.T) {
		tmpPolicy := filepath.Join(t.TempDir(), "policy.json")
		deps := cliDeps{
			validateAccount: func(_ context.Context, acct string) error {
				if acct == "Alice's Family" {
					return errors.New("1Password Desktop verification failed: Account not found")
				}
				return nil
			},
			retryValidateAcct: func(_ context.Context, acct string) error {
				if acct == "Alice\u2019s Family" {
					return nil
				}
				return errors.New("Account not found")
			},
		}

		var stdout, stderr bytes.Buffer
		code := runWithDeps(
			[]string{"policy", "--policy", tmpPolicy, "set-account", "Alice's Family"},
			strings.NewReader(""),
			&stdout, &stderr, deps,
		)
		if code != 0 {
			t.Fatalf("expected curly-apostrophe retry to succeed, code=%d stderr=%q", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "curly apostrophe") {
			t.Fatalf("expected curly apostrophe notice in stdout, got: %q", stdout.String())
		}

		pol, err := policy.LoadPolicy(tmpPolicy)
		if err != nil {
			t.Fatalf("LoadPolicy: %v", err)
		}
		if pol.DefaultAccount != "Alice\u2019s Family" {
			t.Fatalf("DefaultAccount = %q, want %q", pol.DefaultAccount, "Alice\u2019s Family")
		}
	})

	t.Run("failing verification does not overwrite policy and prints hints", func(t *testing.T) {
		tmpPolicy := filepath.Join(t.TempDir(), "policy.json")
		deps := cliDeps{
			validateAccount: func(_ context.Context, _ string) error {
				return errors.New("Account not found")
			},
			retryValidateAcct: func(_ context.Context, _ string) error {
				return errors.New("Account not found")
			},
		}

		var stdout, stderr bytes.Buffer
		code := runWithDeps(
			[]string{"policy", "--policy", tmpPolicy, "set-account", "Wrong's Name"},
			strings.NewReader(""),
			&stdout, &stderr, deps,
		)
		if code == 0 {
			t.Fatalf("expected non-zero exit when verification fails")
		}
		errMsg := stderr.String()
		for _, want := range []string{"agy-1pass policy set-account", "Integrate with other apps", "\u2019"} {
			if !strings.Contains(errMsg, want) {
				t.Errorf("expected hint %q in stderr:\n%s", want, errMsg)
			}
		}
		if fileExists(tmpPolicy) {
			t.Fatalf("policy file should not be written when account verification fails")
		}
	})
}

func TestCLI_SetAccount_AutoDetectViaMCPAndOPCLIFallback(t *testing.T) {
	t.Run("no args detects via 1password-mcp and validates before saving", func(t *testing.T) {
		tmpPolicy := filepath.Join(t.TempDir(), "policy.json")
		var validated string
		deps := cliDeps{
			detectViaMCP: func(_ context.Context) (*opclient.DetectedAccount, error) {
				return &opclient.DetectedAccount{
					AccountID:   "ACCTUUID123456789012345678",
					AccountName: "Alice\u2019s Family",
					Source:      "1password-mcp",
				}, nil
			},
			validateAccount: func(_ context.Context, acct string) error {
				validated = acct
				return nil
			},
		}

		var stdout, stderr bytes.Buffer
		code := runWithDeps(
			[]string{"policy", "--policy", tmpPolicy, "set-account"},
			strings.NewReader(""),
			&stdout, &stderr, deps,
		)
		if code != 0 {
			t.Fatalf("set-account auto-detect failed (code %d): stderr=%q", code, stderr.String())
		}
		if validated != "ACCTUUID123456789012345678" {
			t.Fatalf("expected AccountID to be validated first, got %q", validated)
		}

		pol, err := policy.LoadPolicy(tmpPolicy)
		if err != nil {
			t.Fatalf("LoadPolicy: %v", err)
		}
		if pol.DefaultAccount != "ACCTUUID123456789012345678" {
			t.Fatalf("DefaultAccount = %q, want ACCTUUID123456789012345678", pol.DefaultAccount)
		}
	})

	t.Run("--detect falls back to op CLI numbered picker when 1password-mcp missing", func(t *testing.T) {
		tmpPolicy := filepath.Join(t.TempDir(), "policy.json")
		deps := cliDeps{
			detectViaMCP: func(_ context.Context) (*opclient.DetectedAccount, error) {
				return nil, opclient.ErrMCPNotFound
			},
			detectViaOPCLI: func(_ context.Context) ([]opclient.DetectedAccount, error) {
				return []opclient.DetectedAccount{
					{AccountID: "UUID_1", AccountName: "personal", URL: "my.1password.com", Source: "op-cli"},
					{AccountID: "UUID_2", AccountName: "work", URL: "acme.1password.com", Source: "op-cli"},
				}, nil
			},
			validateAccount: func(_ context.Context, acct string) error {
				if acct != "UUID_2" {
					return errors.New("unexpected account validated: " + acct)
				}
				return nil
			},
		}

		var stdout, stderr bytes.Buffer
		code := runWithDeps(
			[]string{"policy", "--policy", tmpPolicy, "set-account", "--detect"},
			strings.NewReader("2\n"),
			&stdout, &stderr, deps,
		)
		if code != 0 {
			t.Fatalf("op CLI picker failed (code %d): stderr=%q", code, stderr.String())
		}
		pol, err := policy.LoadPolicy(tmpPolicy)
		if err != nil {
			t.Fatalf("LoadPolicy: %v", err)
		}
		if pol.DefaultAccount != "UUID_2" {
			t.Fatalf("DefaultAccount = %q, want UUID_2", pol.DefaultAccount)
		}
	})

	t.Run("missing both 1password-mcp and op prints setup instructions", func(t *testing.T) {
		tmpPolicy := filepath.Join(t.TempDir(), "policy.json")
		deps := cliDeps{
			detectViaMCP: func(_ context.Context) (*opclient.DetectedAccount, error) {
				return nil, opclient.ErrMCPNotFound
			},
			detectViaOPCLI: func(_ context.Context) ([]opclient.DetectedAccount, error) {
				return nil, opclient.ErrOPCLINotFound
			},
		}

		var stdout, stderr bytes.Buffer
		code := runWithDeps(
			[]string{"policy", "--policy", tmpPolicy, "set-account"},
			strings.NewReader(""),
			&stdout, &stderr, deps,
		)
		if code == 0 {
			t.Fatalf("expected error when neither 1password-mcp nor op is available")
		}
		if !strings.Contains(stderr.String(), "Integrate with MCP clients") {
			t.Fatalf("expected MCP client integration guidance in stderr, got:\n%s", stderr.String())
		}
	})
}
