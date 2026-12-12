package opclient

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestValidateDesktopAccountWithRetry_CurlyApostrophe(t *testing.T) {
	t.Run("ASCII apostrophe retries with curly apostrophe via RetryValidateFunc", func(t *testing.T) {
		var calls []string
		resolved, usedAlt, err := ValidateDesktopAccountWithRetry(context.Background(), "Alice's Family", ValidateOptions{
			ValidateFunc: func(_ context.Context, acct string) error {
				calls = append(calls, "primary:"+acct)
				if acct == "Alice's Family" {
					return errors.New("error initializing client: Account not found")
				}
				return nil
			},
			RetryValidateFunc: func(_ context.Context, acct string) error {
				calls = append(calls, "retry:"+acct)
				if acct == "Alice\u2019s Family" {
					return nil
				}
				return errors.New("Account not found")
			},
		})
		if err != nil {
			t.Fatalf("expected retry to succeed, got err: %v", err)
		}
		if !usedAlt || resolved != "Alice\u2019s Family" {
			t.Fatalf("got (%q, %v), want (%q, true)", resolved, usedAlt, "Alice\u2019s Family")
		}
		if len(calls) != 2 || calls[0] != "primary:Alice's Family" || calls[1] != "retry:Alice\u2019s Family" {
			t.Fatalf("unexpected call order: %v", calls)
		}
	})

	t.Run("curly apostrophe retries with ASCII apostrophe", func(t *testing.T) {
		resolved, usedAlt, err := ValidateDesktopAccountWithRetry(context.Background(), "Alice\u2019s Family", ValidateOptions{
			ValidateFunc: func(_ context.Context, acct string) error {
				if acct == "Alice's Family" {
					return nil
				}
				return errors.New("account not found")
			},
		})
		if err != nil {
			t.Fatalf("expected ASCII retry to succeed, got: %v", err)
		}
		if !usedAlt || resolved != "Alice's Family" {
			t.Fatalf("got (%q, %v), want (%q, true)", resolved, usedAlt, "Alice's Family")
		}
	})

	t.Run("Account not found returns improved actionable hints", func(t *testing.T) {
		_, _, err := ValidateDesktopAccountWithRetry(context.Background(), "Nonexistent's Vault", ValidateOptions{
			ValidateFunc: func(_ context.Context, _ string) error {
				return errors.New("Account not found")
			},
		})
		if err == nil {
			t.Fatalf("expected error")
		}
		msg := err.Error()
		for _, want := range []string{
			"agy-1pass policy set-account",
			"Integrate with other apps",
			"\u2019",
			"Account ID",
		} {
			if !strings.Contains(msg, want) {
				t.Errorf("expected hint %q in error:\n%s", want, msg)
			}
		}
	})

	t.Run("non-account-not-found error does not retry", func(t *testing.T) {
		calls := 0
		_, _, err := ValidateDesktopAccountWithRetry(context.Background(), "Alice's Family", ValidateOptions{
			ValidateFunc: func(_ context.Context, _ string) error {
				calls++
				return errors.New("desktop app connection channel is closed")
			},
		})
		if err == nil || calls != 1 {
			t.Fatalf("expected single call and error, got calls=%d err=%v", calls, err)
		}
	})
}

func TestSelectAndValidateDetectedAccount(t *testing.T) {
	t.Run("prefers AccountID when valid", func(t *testing.T) {
		var tried []string
		got, err := SelectAndValidateDetectedAccount(context.Background(), &DetectedAccount{
			AccountID:   "ACCTUUID123456789012345678",
			AccountName: "Alice's Family",
		}, ValidateOptions{
			ValidateFunc: func(_ context.Context, acct string) error {
				tried = append(tried, acct)
				return nil
			},
		})
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if got != "ACCTUUID123456789012345678" || len(tried) != 1 {
			t.Fatalf("got %q tried=%v", got, tried)
		}
	})

	t.Run("falls back to AccountName and curly apostrophe via RetryValidateFunc", func(t *testing.T) {
		var tried []string
		got, err := SelectAndValidateDetectedAccount(context.Background(), &DetectedAccount{
			AccountID:   "BADUUID",
			AccountName: "Alice's Family",
		}, ValidateOptions{
			ValidateFunc: func(_ context.Context, acct string) error {
				tried = append(tried, "p:"+acct)
				return errors.New("Account not found")
			},
			RetryValidateFunc: func(_ context.Context, acct string) error {
				tried = append(tried, "r:"+acct)
				if acct == "Alice\u2019s Family" {
					return nil
				}
				return errors.New("Account not found")
			},
		})
		if err != nil {
			t.Fatalf("expected fallback to succeed, got: %v", err)
		}
		if got != "Alice\u2019s Family" {
			t.Fatalf("got %q, want Alice’s Family (tried=%v)", got, tried)
		}
	})
}

func TestDetectAccountViaMCP_StructuredAndContentText(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	t.Run("structuredContent with notification skipped", func(t *testing.T) {
		got, err := DetectAccountViaMCPWithCmd(
			context.Background(),
			exe, "-test.run=^TestOpClientDetectHelperProcess$", "--", "mcp-structured",
		)
		if err != nil {
			t.Fatalf("DetectAccountViaMCPWithCmd failed: %v", err)
		}
		if got.AccountID != "A1B2C3D4E5F6G7H8I9J0K1L2M3" || got.AccountName != "Alice\u2019s Family" || got.Source != "1password-mcp" {
			t.Fatalf("unexpected detected account: %+v", got)
		}
	})

	t.Run("content[].text JSON string", func(t *testing.T) {
		got, err := DetectAccountViaMCPWithCmd(
			context.Background(),
			exe, "-test.run=^TestOpClientDetectHelperProcess$", "--", "mcp-text-json",
		)
		if err != nil {
			t.Fatalf("DetectAccountViaMCPWithCmd failed: %v", err)
		}
		if got.AccountID != "TEXTUUID9876543210ABCDEFGH" || got.Source != "1password-mcp" {
			t.Fatalf("unexpected detected account: %+v", got)
		}
	})

	t.Run("tool error propagates message", func(t *testing.T) {
		_, err := DetectAccountViaMCPWithCmd(
			context.Background(),
			exe, "-test.run=^TestOpClientDetectHelperProcess$", "--", "mcp-error",
		)
		if err == nil || !strings.Contains(err.Error(), "user cancelled authentication") {
			t.Fatalf("expected tool error message, got: %v", err)
		}
	})

	t.Run("timeout cleans up hanging child process promptly", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := DetectAccountViaMCPWithCmd(
			ctx,
			exe, "-test.run=^TestOpClientDetectHelperProcess$", "--", "mcp-hang",
		)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatalf("expected timeout error")
		}
		if elapsed > 3*time.Second {
			t.Fatalf("timeout cleanup took too long (%v), child may not have been killed", elapsed)
		}
	})
}

func TestDetectAccountsViaOPCLI(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	accounts, err := DetectAccountsViaOPCLIWithCmd(
		context.Background(),
		exe, "-test.run=^TestOpClientDetectHelperProcess$", "--", "op-account-list",
	)
	if err != nil {
		t.Fatalf("DetectAccountsViaOPCLIWithCmd failed: %v", err)
	}
	if len(accounts) != 2 {
		t.Fatalf("expected 2 accounts, got %d: %+v", len(accounts), accounts)
	}
	if accounts[0].AccountID != "UUID_FAMILY_111" || accounts[0].AccountName != "family" || accounts[0].URL != "my.1password.com" || accounts[0].Source != "op-cli" {
		t.Fatalf("unexpected first account: %+v", accounts[0])
	}
	if accounts[1].AccountID != "UUID_WORK_222" || accounts[1].Email != "dev@acme.test" {
		t.Fatalf("unexpected second account: %+v", accounts[1])
	}
}

// TestOpClientDetectHelperProcess simulates `1password-mcp` and `op account list --format json`
// in subprocess tests without touching any real 1Password installation.
func TestOpClientDetectHelperProcess(t *testing.T) {
	mode := ""
	for i, arg := range os.Args {
		if arg == "--" && i+1 < len(os.Args) {
			mode = os.Args[i+1]
			break
		}
	}
	if mode == "" {
		return
	}

	switch mode {
	case "op-account-list":
		fmt.Println(`[
  {"url":"my.1password.com","email":"user@example.com","user_uuid":"USR1","account_uuid":"UUID_FAMILY_111","shorthand":"family"},
  {"url":"acme.1password.com","email":"dev@acme.test","user_uuid":"USR2","account_uuid":"UUID_WORK_222","shorthand":"acme"}
]`)
		os.Exit(0)

	case "mcp-structured", "mcp-text-json", "mcp-error", "mcp-hang":
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			var req struct {
				ID     any    `json:"id"`
				Method string `json:"method"`
				Params struct {
					Name string `json:"name"`
				} `json:"params"`
			}
			if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
				continue
			}
			switch req.Method {
			case "initialize":
				// Emit a notification before the response to verify notification skipping.
				fmt.Println(`{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"starting"}}`)
				fmt.Println(`{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"fake-1password-mcp","version":"0.0.1"}}}`)
			case "notifications/initialized":
				// No response for notifications.
			case "tools/call":
				if req.Params.Name != "authenticate" {
					fmt.Println(`{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"unexpected tool"}}`)
					continue
				}
				switch mode {
				case "mcp-structured":
					fmt.Println(`{"jsonrpc":"2.0","id":2,"result":{"structuredContent":{"account_id":"A1B2C3D4E5F6G7H8I9J0K1L2M3","account_name":"Alice\u2019s Family"},"content":[{"type":"text","text":"Authenticated"}]}}`)
				case "mcp-text-json":
					fmt.Println(`{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"{\"account_id\":\"TEXTUUID9876543210ABCDEFGH\"}"}]}}`)
				case "mcp-error":
					fmt.Println(`{"jsonrpc":"2.0","id":2,"result":{"isError":true,"content":[{"type":"text","text":"user cancelled authentication"}]}}`)
				case "mcp-hang":
					time.Sleep(30 * time.Second)
				}
			}
		}
		os.Exit(0)
	}
}
