package runner

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"agy-1pass/internal/scrub"
)

// TestHelperProcess acts as a fast, OS-portable subprocess fixture invoked by
// runner unit tests via os.Executable() with GO_WANT_HELPER_PROCESS=1.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}

	args := os.Args
	sep := -1
	for i, a := range args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep == -1 || sep+1 >= len(args) {
		os.Exit(2)
	}

	mode := args[sep+1]
	switch mode {
	case "echo-secret":
		secret := os.Getenv("INJECTED_API_KEY")
		if secret == "" {
			fmt.Fprintln(os.Stderr, "missing INJECTED_API_KEY")
			os.Exit(3)
		}
		fmt.Fprintf(os.Stdout, "ok raw=%s b64=%s rawb64=%s hex=%s HEX=%s url=%s\n",
			secret,
			base64.StdEncoding.EncodeToString([]byte(secret)),
			base64.RawStdEncoding.EncodeToString([]byte(secret)),
			hex.EncodeToString([]byte(secret)),
			strings.ToUpper(hex.EncodeToString([]byte(secret))),
			url.QueryEscape(secret),
		)
		fmt.Fprintf(os.Stderr, "err raw=%s b64=%s hex=%s\n",
			secret,
			base64.StdEncoding.EncodeToString([]byte(secret)),
			hex.EncodeToString([]byte(secret)),
		)
		os.Exit(0)

	case "verify-injected":
		secret := os.Getenv("INJECTED_API_KEY")
		if secret == "sk-super-secret-value-12345" {
			fmt.Fprintln(os.Stdout, "SECRET_VERIFIED")
			os.Exit(0)
		}
		fmt.Fprintln(os.Stderr, "SECRET_MISMATCH")
		os.Exit(4)

	case "exit-nonzero":
		secret := os.Getenv("INJECTED_API_KEY")
		fmt.Fprintf(os.Stdout, "stdout leaked %s\n", secret)
		fmt.Fprintf(os.Stderr, "stderr failed with %s\n", secret)
		os.Exit(42)

	case "sleep":
		secret := os.Getenv("INJECTED_API_KEY")
		fmt.Fprintf(os.Stdout, "before-sleep %s\n", secret)
		time.Sleep(10 * time.Second)
		os.Exit(0)

	case "big-output":
		chunk := strings.Repeat("A", 1024)
		for i := 0; i < (MaxOutputBytes/1024)+32; i++ {
			fmt.Fprint(os.Stdout, chunk)
		}
		os.Exit(0)

	case "big-stderr":
		chunk := strings.Repeat("E", 1024)
		for i := 0; i < (MaxOutputBytes/1024)+16; i++ {
			fmt.Fprint(os.Stderr, chunk)
		}
		os.Exit(0)

	case "pwd":
		wd, err := os.Getwd()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(5)
		}
		fmt.Fprintln(os.Stdout, wd)
		os.Exit(0)

	case "check-dedup":
		target := "AGY_TEST_DEDUP_VAR"
		count := 0
		var lastVal string
		for _, kv := range os.Environ() {
			k, v, ok := strings.Cut(kv, "=")
			if ok && strings.EqualFold(k, target) {
				count++
				lastVal = v
			}
		}
		fmt.Fprintf(os.Stdout, "count=%d val=%s\n", count, lastVal)
		os.Exit(0)

	case "check-stripped-broker-env":
		var leaked []string
		for _, kv := range os.Environ() {
			k, _, ok := strings.Cut(kv, "=")
			if !ok {
				continue
			}
			upper := strings.ToUpper(k)
			if upper == "OP_SERVICE_ACCOUNT_TOKEN" ||
				upper == "OP_CONNECT_TOKEN" ||
				upper == "OP_CONNECT_HOST" ||
				upper == "OP_RUN_NO_MASKING" ||
				strings.HasPrefix(upper, "OP_SESSION_") {
				leaked = append(leaked, k)
			}
		}
		if len(leaked) > 0 {
			fmt.Fprintf(os.Stderr, "leaked=%s\n", strings.Join(leaked, ","))
			os.Exit(6)
		}
		fmt.Fprintln(os.Stdout, "CLEAN_ENV")
		os.Exit(0)

	case "check-extra-env":
		fmt.Fprintf(os.Stdout, "NONSECRET=%s COLLISION=%s SECRET=%s\n",
			os.Getenv("NON_SECRET_CFG"),
			os.Getenv("COLLISION_KEY"),
			os.Getenv("SECRET_ONLY"),
		)
		os.Exit(0)

	default:
		fmt.Fprintf(os.Stderr, "unknown helper mode: %s\n", mode)
		os.Exit(2)
	}
}

func helperCommand(t *testing.T, mode string) []string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable failed: %v", err)
	}
	return []string{exe, "-test.run=^TestHelperProcess$", "--", mode}
}

func TestValidateCommand(t *testing.T) {
	blocked := []struct {
		name string
		cmd  []string
	}{
		{name: "empty slice", cmd: nil},
		{name: "empty executable", cmd: []string{""}},
		{name: "whitespace executable", cmd: []string{"   "}},
		{name: "env", cmd: []string{"env"}},
		{name: "full path env", cmd: []string{"/usr/bin/env"}},
		{name: "printenv", cmd: []string{"printenv", "OPENAI_API_KEY"}},
		{name: "printenv.exe", cmd: []string{`C:\Tools\PRINTENV.EXE`}},
		{name: "set", cmd: []string{"set"}},
		{name: "export", cmd: []string{"export", "-p"}},
		{name: "declare", cmd: []string{"declare", "-p"}},
		{name: "compgen", cmd: []string{"compgen", "-e"}},
		{name: "typeset", cmd: []string{"typeset", "-p"}},
		{name: "op read", cmd: []string{"op", "read", "op://Dev/Key/cred"}},
		{name: "op.exe read with account", cmd: []string{`C:\Tools\op.exe`, "--account", "my.1password.com", "read", "op://Dev/Key/cred"}},
		{name: "op item get", cmd: []string{"op", "item", "get", "OpenAI"}},
		{name: "op item get with flags", cmd: []string{"op", "--account", "a", "item", "--vault", "Dev", "get", "OpenAI"}},
		{name: "op --reveal", cmd: []string{"op", "item", "list", "--reveal"}},
		{name: "op --no-masking", cmd: []string{"op", "run", "--no-masking", "--", "pytest"}},
		{name: "op run wrapping env", cmd: []string{"op", "run", "--", "env"}},
		{name: "sh -c env", cmd: []string{"sh", "-c", "env"}},
		{name: "bash -c printenv", cmd: []string{"bash", "-c", "printenv OPENAI_API_KEY"}},
		{name: "zsh -c export -p", cmd: []string{"zsh", "-c", "export -p"}},
		{name: "sh -c bare set", cmd: []string{"sh", "-c", "set"}},
		{name: "cmd /c set", cmd: []string{"cmd.exe", "/c", "set"}},
		{name: "cmd /c set prefix", cmd: []string{"cmd", "/c", "set OPENAI"}},
		{name: "cmd /c %VAR%", cmd: []string{"cmd", "/c", "echo %OPENAI_API_KEY%"}},
		{name: "powershell Get-ChildItem Env:", cmd: []string{"powershell.exe", "-Command", "Get-ChildItem Env:"}},
		{name: "pwsh dir env:", cmd: []string{"pwsh", "-Command", "dir env:"}},
		{name: "powershell $env:", cmd: []string{"powershell", "-Command", "Write-Output $env:OPENAI_API_KEY"}},
		{name: "bash -c op read", cmd: []string{"bash", "-c", "op read op://Dev/Key/cred"}},
		{name: "pwsh OP_RUN_NO_MASKING", cmd: []string{"pwsh", "-Command", "$x='OP_RUN_NO_MASKING'"}},
	}

	for _, tc := range blocked {
		t.Run("block_"+tc.name, func(t *testing.T) {
			if err := ValidateCommand(tc.cmd); err == nil {
				t.Fatalf("ValidateCommand(%v) = nil, expected error", tc.cmd)
			}
		})
	}

	allowed := []struct {
		name string
		cmd  []string
	}{
		{name: "pytest", cmd: []string{"pytest", "-q"}},
		{name: "go test", cmd: []string{"go", "test", "./..."}},
		{name: "python script", cmd: []string{"python", "scripts/check.py"}},
		{name: "npm test", cmd: []string{"npm", "test"}},
		{name: "cargo test", cmd: []string{"cargo", "test"}},
		{name: "make build", cmd: []string{"make", "build"}},
		{name: "bash safe test script", cmd: []string{"bash", "-c", "set -euo pipefail; pytest -q"}},
		{name: "pwsh safe output", cmd: []string{"pwsh", "-Command", "Write-Output 'hello'"}},
		{name: "cmd safe echo", cmd: []string{"cmd", "/c", "echo hello"}},
	}

	for _, tc := range allowed {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			if err := ValidateCommand(tc.cmd); err != nil {
				t.Fatalf("ValidateCommand(%v) unexpected error: %v", tc.cmd, err)
			}
		})
	}
}

func TestRunEnvInjectionAndMultiEncodingScrubbing(t *testing.T) {
	secret := "sk-super-secret-value-12345"

	// 1. Verify secret actually reaches child process environment intact.
	verifyRes, err := Run(context.Background(), RunRequest{
		Command: helperCommand(t, "verify-injected"),
		Env: map[string]string{
			"GO_WANT_HELPER_PROCESS": "1",
			"INJECTED_API_KEY":       secret,
		},
		TimeoutSeconds: 15,
	})
	if err != nil {
		t.Fatalf("Run(verify-injected) failed: %v", err)
	}
	if verifyRes.ExitCode != 0 || !strings.Contains(verifyRes.Stdout, "SECRET_VERIFIED") {
		t.Fatalf("unexpected verify-injected result: %+v", verifyRes)
	}

	// 2. Verify raw, base64, raw-base64, hex (lower/upper), URL-encoded variants are scrubbed from BOTH stdout and stderr.
	res, err := Run(context.Background(), RunRequest{
		Command: helperCommand(t, "echo-secret"),
		Env: map[string]string{
			"GO_WANT_HELPER_PROCESS": "1",
			"INJECTED_API_KEY":       secret,
		},
		TimeoutSeconds: 15,
	})
	if err != nil {
		t.Fatalf("Run(echo-secret) failed: %v", err)
	}
	if res.ExitCode != 0 || res.TimedOut || res.Truncated {
		t.Fatalf("unexpected result metadata: %+v", res)
	}

	leakedForms := []string{
		secret,
		base64.StdEncoding.EncodeToString([]byte(secret)),
		base64.RawStdEncoding.EncodeToString([]byte(secret)),
		hex.EncodeToString([]byte(secret)),
		strings.ToUpper(hex.EncodeToString([]byte(secret))),
		url.QueryEscape(secret),
	}
	for _, form := range leakedForms {
		if strings.Contains(res.Stdout, form) {
			t.Fatalf("stdout leaked secret variant %q in: %q", form, res.Stdout)
		}
		if strings.Contains(res.Stderr, form) {
			t.Fatalf("stderr leaked secret variant %q in: %q", form, res.Stderr)
		}
	}
	if !strings.Contains(res.Stdout, scrub.RedactedPlaceholder) {
		t.Fatalf("expected redacted placeholder in stdout, got: %q", res.Stdout)
	}
	if !strings.Contains(res.Stderr, scrub.RedactedPlaceholder) {
		t.Fatalf("expected redacted placeholder in stderr, got: %q", res.Stderr)
	}
}

func TestRunNonZeroExitCodeAndScrubbing(t *testing.T) {
	secret := "tok-nonzero-secret-98765"
	res, err := Run(context.Background(), RunRequest{
		Command: helperCommand(t, "exit-nonzero"),
		Env: map[string]string{
			"GO_WANT_HELPER_PROCESS": "1",
			"INJECTED_API_KEY":       secret,
		},
		TimeoutSeconds: 15,
	})
	if err != nil {
		t.Fatalf("expected nil error for normal non-zero ExitError, got: %v", err)
	}
	if res.ExitCode != 42 {
		t.Fatalf("ExitCode = %d, want 42", res.ExitCode)
	}
	if res.TimedOut {
		t.Fatalf("TimedOut = true, want false")
	}
	if strings.Contains(res.Stdout, secret) || strings.Contains(res.Stderr, secret) {
		t.Fatalf("secret leaked on non-zero exit: stdout=%q stderr=%q", res.Stdout, res.Stderr)
	}
	if !strings.Contains(res.Stdout, scrub.RedactedPlaceholder) || !strings.Contains(res.Stderr, scrub.RedactedPlaceholder) {
		t.Fatalf("expected redaction on both stdout and stderr: stdout=%q stderr=%q", res.Stdout, res.Stderr)
	}
}

func TestRunTimeout(t *testing.T) {
	secret := "tok-timeout-secret-55555"
	start := time.Now()
	res, err := Run(context.Background(), RunRequest{
		Command: helperCommand(t, "sleep"),
		Env: map[string]string{
			"GO_WANT_HELPER_PROCESS": "1",
			"INJECTED_API_KEY":       secret,
		},
		TimeoutSeconds: 1,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("expected nil error with TimedOut=true, got err: %v", err)
	}
	if !res.TimedOut {
		t.Fatalf("TimedOut = false, want true (result: %+v)", res)
	}
	if elapsed > 6*time.Second {
		t.Fatalf("timeout took too long: %v", elapsed)
	}
	if strings.Contains(res.Stdout, secret) || strings.Contains(res.Stderr, secret) {
		t.Fatalf("secret leaked on timeout: stdout=%q stderr=%q", res.Stdout, res.Stderr)
	}
}

func TestRunContextCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	res, err := Run(ctx, RunRequest{
		Command: helperCommand(t, "sleep"),
		Env: map[string]string{
			"GO_WANT_HELPER_PROCESS": "1",
			"INJECTED_API_KEY":       "tok-cancel-secret-11111",
		},
		TimeoutSeconds: 15,
	})
	if err == nil || res != nil {
		t.Fatalf("expected cancellation error and nil result, got res=%+v err=%v", res, err)
	}
}

func TestRunOutputTruncation(t *testing.T) {
	t.Run("stdout truncation", func(t *testing.T) {
		res, err := Run(context.Background(), RunRequest{
			Command: helperCommand(t, "big-output"),
			Env: map[string]string{
				"GO_WANT_HELPER_PROCESS": "1",
			},
			TimeoutSeconds: 15,
		})
		if err != nil {
			t.Fatalf("Run(big-output) failed: %v", err)
		}
		if !res.Truncated {
			t.Fatalf("expected Truncated=true")
		}
		if len(res.Stdout) != MaxOutputBytes {
			t.Fatalf("len(Stdout) = %d, want %d", len(res.Stdout), MaxOutputBytes)
		}
	})

	t.Run("stderr truncation", func(t *testing.T) {
		res, err := Run(context.Background(), RunRequest{
			Command: helperCommand(t, "big-stderr"),
			Env: map[string]string{
				"GO_WANT_HELPER_PROCESS": "1",
			},
			TimeoutSeconds: 15,
		})
		if err != nil {
			t.Fatalf("Run(big-stderr) failed: %v", err)
		}
		if !res.Truncated {
			t.Fatalf("expected Truncated=true")
		}
		if len(res.Stderr) != MaxOutputBytes {
			t.Fatalf("len(Stderr) = %d, want %d", len(res.Stderr), MaxOutputBytes)
		}
	})
}

func TestRunWorkingDirectory(t *testing.T) {
	tmpDir := t.TempDir()
	res, err := Run(context.Background(), RunRequest{
		Command: helperCommand(t, "pwd"),
		Dir:     tmpDir,
		Env: map[string]string{
			"GO_WANT_HELPER_PROCESS": "1",
		},
		TimeoutSeconds: 15,
	})
	if err != nil {
		t.Fatalf("Run(pwd) failed: %v", err)
	}
	got := strings.TrimSpace(res.Stdout)
	wantEval, _ := filepath.EvalSymlinks(tmpDir)
	gotEval, _ := filepath.EvalSymlinks(got)
	if !strings.EqualFold(filepath.Clean(gotEval), filepath.Clean(wantEval)) {
		t.Fatalf("working dir = %q, want %q", gotEval, wantEval)
	}
}

func TestRunExecNotFoundAndScrubbedError(t *testing.T) {
	secret := "nonexistent-secret-binary-99999"
	res, err := Run(context.Background(), RunRequest{
		Command: []string{secret},
		Env: map[string]string{
			"MY_KEY": secret,
		},
		TimeoutSeconds: 5,
	})
	if res != nil {
		t.Fatalf("expected nil result on exec-not-found, got %+v", res)
	}
	if err == nil {
		t.Fatalf("expected error on exec-not-found")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error message leaked secret: %q", err.Error())
	}

	// Normal exec-not-found preserves exec.ErrNotFound when no secret is in the error message.
	_, err2 := Run(context.Background(), RunRequest{
		Command:        []string{"definitely-not-a-real-agy-1pass-binary-xyz"},
		TimeoutSeconds: 5,
	})
	if err2 == nil {
		t.Fatalf("expected error on missing binary")
	}
	if !strings.Contains(err2.Error(), exec.ErrNotFound.Error()) && !os.IsNotExist(err2) {
		t.Fatalf("expected not-found error, got: %v", err2)
	}
}

func TestRunBlockedCommandRejectedBeforeExec(t *testing.T) {
	res, err := Run(context.Background(), RunRequest{
		Command: []string{"env"},
		Env: map[string]string{
			"INJECTED_API_KEY": "sk-never-executed-12345",
		},
	})
	if err == nil || res != nil {
		t.Fatalf("expected validation error for blocked command, got res=%+v err=%v", res, err)
	}
}

func TestMergeEnvCaseInsensitiveDeduplication(t *testing.T) {
	base := []string{
		"Path=C:\\Windows\\System32",
		"api_key=old-value",
		"=C:=C:\\",
	}
	overrides := map[string]string{
		"API_KEY": "new-secret-value",
		"PATH":    "C:\\Custom",
		"EXTRA":   "1",
	}

	winEnv := mergeEnv(base, overrides, true)
	seen := map[string]int{}
	values := map[string]string{}
	for _, entry := range winEnv {
		k, v, ok := strings.Cut(entry, "=")
		if !ok || k == "" {
			continue
		}
		upper := strings.ToUpper(k)
		seen[upper]++
		values[upper] = v
	}
	for k, count := range seen {
		if count != 1 {
			t.Fatalf("case-insensitive duplicate env key %q appeared %d times in %v", k, count, winEnv)
		}
	}
	if values["API_KEY"] != "new-secret-value" {
		t.Fatalf("API_KEY = %q, want %q", values["API_KEY"], "new-secret-value")
	}
	if values["PATH"] != "C:\\Custom" {
		t.Fatalf("PATH = %q, want %q", values["PATH"], "C:\\Custom")
	}

	// Verify case-sensitive mode keeps distinct casings on POSIX.
	posixEnv := mergeEnv([]string{"api_key=old"}, map[string]string{"API_KEY": "new"}, false)
	if len(posixEnv) != 2 {
		t.Fatalf("case-sensitive mergeEnv len = %d, want 2 (%v)", len(posixEnv), posixEnv)
	}
}

func TestRunCaseInsensitiveEnvDedupEndToEnd(t *testing.T) {
	t.Run("case-variant parent env respects OS case semantics", func(t *testing.T) {
		t.Setenv("agy_test_dedup_var", "initial-lowercase-val")
		res, err := Run(context.Background(), RunRequest{
			Command: helperCommand(t, "check-dedup"),
			Env: map[string]string{
				"GO_WANT_HELPER_PROCESS": "1",
				"AGY_TEST_DEDUP_VAR":     "override-val-xyz",
			},
			TimeoutSeconds: 15,
		})
		if err != nil {
			t.Fatalf("Run(check-dedup) failed: %v", err)
		}
		if res.ExitCode != 0 {
			t.Fatalf("check-dedup exit=%d stderr=%q", res.ExitCode, res.Stderr)
		}
		// Value itself is scrubbed in stdout because it was passed in req.Env.
		// On Windows env keys are case-insensitive (count=1 deduplicated);
		// on POSIX env keys are case-sensitive (count=2 preserves distinct casings).
		wantCount := "count=2"
		if runtime.GOOS == "windows" {
			wantCount = "count=1"
		}
		if !strings.Contains(res.Stdout, wantCount) {
			t.Fatalf("expected %s on %s, got stdout=%q", wantCount, runtime.GOOS, res.Stdout)
		}
		if strings.Contains(res.Stdout, "override-val-xyz") {
			t.Fatalf("expected injected env value to be scrubbed from stdout, got %q", res.Stdout)
		}
	})

	t.Run("exact-case parent env is deduplicated on all platforms", func(t *testing.T) {
		t.Setenv("AGY_TEST_DEDUP_VAR", "initial-uppercase-val")
		res, err := Run(context.Background(), RunRequest{
			Command: helperCommand(t, "check-dedup"),
			Env: map[string]string{
				"GO_WANT_HELPER_PROCESS": "1",
				"AGY_TEST_DEDUP_VAR":     "override-exact-xyz",
			},
			TimeoutSeconds: 15,
		})
		if err != nil {
			t.Fatalf("Run(check-dedup exact) failed: %v", err)
		}
		if res.ExitCode != 0 {
			t.Fatalf("check-dedup exact exit=%d stderr=%q", res.ExitCode, res.Stderr)
		}
		if !strings.Contains(res.Stdout, "count=1") {
			t.Fatalf("expected deduplicated exact-case env key count=1, got stdout=%q", res.Stdout)
		}
		if strings.Contains(res.Stdout, "override-exact-xyz") {
			t.Fatalf("expected injected env value to be scrubbed from stdout, got %q", res.Stdout)
		}
	})
}

func TestMergeEnvStripsBrokerAuthVars(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"OP_SERVICE_ACCOUNT_TOKEN=ops_super_secret_token",
		"op_connect_token=connect_secret_token",
		"OP_CONNECT_HOST=https://connect.internal",
		"op_run_no_masking=1",
		"OP_SESSION_MY=session_secret_1",
		"op_session_work=session_secret_2",
		"SAFE_VAR=keep-me",
	}

	for _, ci := range []bool{false, true} {
		merged := mergeEnv(base, map[string]string{"APP_KEY": "app-secret"}, ci)
		found := map[string]string{}
		for _, kv := range merged {
			k, v, ok := strings.Cut(kv, "=")
			if ok {
				found[strings.ToUpper(k)] = v
			}
		}
		for _, stripped := range []string{
			"OP_SERVICE_ACCOUNT_TOKEN",
			"OP_CONNECT_TOKEN",
			"OP_CONNECT_HOST",
			"OP_RUN_NO_MASKING",
			"OP_SESSION_MY",
			"OP_SESSION_WORK",
		} {
			if _, exists := found[stripped]; exists {
				t.Fatalf("caseInsensitive=%v: expected %s to be stripped from merged env, got %v", ci, stripped, merged)
			}
		}
		if found["SAFE_VAR"] != "keep-me" || found["APP_KEY"] != "app-secret" {
			t.Fatalf("caseInsensitive=%v: expected safe/override vars preserved, got %v", ci, found)
		}
	}
}

func TestRunDoesNotInheritParentBrokerAuthVars(t *testing.T) {
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "ops_parent_broker_secret_do_not_inherit")
	t.Setenv("OP_CONNECT_TOKEN", "connect_parent_secret_do_not_inherit")
	t.Setenv("OP_CONNECT_HOST", "https://connect.example.internal")
	t.Setenv("OP_RUN_NO_MASKING", "1")
	t.Setenv("OP_SESSION_MY", "session_parent_secret_do_not_inherit")

	res, err := Run(context.Background(), RunRequest{
		Command: helperCommand(t, "check-stripped-broker-env"),
		Env: map[string]string{
			"GO_WANT_HELPER_PROCESS": "1",
		},
		TimeoutSeconds: 15,
	})
	if err != nil {
		t.Fatalf("Run(check-stripped-broker-env) failed: %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.Stdout, "CLEAN_ENV") {
		t.Fatalf("child inherited sensitive broker env vars: exit=%d stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
	}
}

func TestRunExtraEnvPrecedenceScrubIsolationAndAuthBlocking(t *testing.T) {
	// 1. Blocked 1Password auth/unmasking keys in ExtraEnv MUST fail before exec.
	for _, blockedKey := range []string{
		"OP_SERVICE_ACCOUNT_TOKEN",
		"op_connect_token",
		"OP_CONNECT_HOST",
		"OP_RUN_NO_MASKING",
		"OP_SESSION_MY",
	} {
		res, err := Run(context.Background(), RunRequest{
			Command: helperCommand(t, "check-extra-env"),
			Env: map[string]string{
				"GO_WANT_HELPER_PROCESS": "1",
				"SECRET_ONLY":            "top-secret-val-123",
			},
			ExtraEnv: map[string]string{
				blockedKey: "forbidden",
			},
			TimeoutSeconds: 15,
		})
		if err == nil || res != nil {
			t.Fatalf("expected ExtraEnv key %q to be blocked, got res=%+v err=%v", blockedKey, res, err)
		}
	}

	// 2. Non-secret ExtraEnv reaches child un-scrubbed; secret Env overrides ExtraEnv on collision and IS scrubbed!
	const secretCollision = "real-secret-override-98765"
	const secretOnly = "real-secret-only-54321"
	const nonSecretVal = "plain-config-visible-value"

	res, err := Run(context.Background(), RunRequest{
		Command: helperCommand(t, "check-extra-env"),
		Env: map[string]string{
			"GO_WANT_HELPER_PROCESS": "1",
			"COLLISION_KEY":          secretCollision,
			"SECRET_ONLY":            secretOnly,
		},
		ExtraEnv: map[string]string{
			"NON_SECRET_CFG": nonSecretVal,
			"COLLISION_KEY":  "extra-should-lose-to-secret",
		},
		TimeoutSeconds: 15,
	})
	if err != nil {
		t.Fatalf("Run(check-extra-env) failed: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("check-extra-env exit=%d stderr=%q", res.ExitCode, res.Stderr)
	}
	if !strings.Contains(res.Stdout, "NONSECRET="+nonSecretVal) {
		t.Fatalf("expected non-secret ExtraEnv value NOT to be scrubbed, got stdout=%q", res.Stdout)
	}
	if strings.Contains(res.Stdout, "extra-should-lose-to-secret") {
		t.Fatalf("expected secret Env to override ExtraEnv on collision, got stdout=%q", res.Stdout)
	}
	if strings.Contains(res.Stdout, secretCollision) || strings.Contains(res.Stdout, secretOnly) {
		t.Fatalf("secret leaked in stdout: %q", res.Stdout)
	}
	if strings.Count(res.Stdout, scrub.RedactedPlaceholder) < 2 {
		t.Fatalf("expected both secret values redacted in stdout, got %q", res.Stdout)
	}
}

func TestBuildRunEnv_AutoWSLENVAndPrecedence(t *testing.T) {
	base := []string{
		"PATH=C:\\Windows\\System32",
		"WSLENV=EXISTING_DIR/p:API_KEY/l",
		"OP_SERVICE_ACCOUNT_TOKEN=ops_strip_me",
	}
	extra := map[string]string{
		"ANSIBLE_CONFIG": "/etc/ansible/ansible.cfg",
		"WSLENV":         "EXISTING_DIR/p:API_KEY/l:CUSTOM_PATH/p",
		"SHARED_KEY":     "from-extra",
	}
	secrets := map[string]string{
		"API_KEY":    "secret-api-key",
		"SHARED_KEY": "from-secret",
		"DB_PASS":    "secret-db-pass",
	}

	envToMap := func(env []string) map[string]string {
		m := make(map[string]string, len(env))
		for _, kv := range env {
			if k, v, ok := strings.Cut(kv, "="); ok {
				m[strings.ToUpper(k)] = v
			}
		}
		return m
	}

	// 1. Windows + wsl.exe merges <KEY>/u for Env & ExtraEnv (excluding WSLENV itself),
	// preserving existing WSLENV flags (API_KEY/l NOT clobbered!) and deduplicating case-insensitively!
	winWSL := envToMap(buildRunEnv(base, extra, secrets, `C:\Windows\System32\wsl.exe`, "windows"))
	if _, leaked := winWSL["OP_SERVICE_ACCOUNT_TOKEN"]; leaked {
		t.Fatalf("OP_SERVICE_ACCOUNT_TOKEN leaked")
	}
	if winWSL["SHARED_KEY"] != "from-secret" {
		t.Fatalf("expected secret override on SHARED_KEY, got %q", winWSL["SHARED_KEY"])
	}
	wantWSLENV := "EXISTING_DIR/p:API_KEY/l:CUSTOM_PATH/p:ANSIBLE_CONFIG/u:DB_PASS/u:SHARED_KEY/u"
	if winWSL["WSLENV"] != wantWSLENV {
		t.Fatalf("WSLENV = %q, want %q", winWSL["WSLENV"], wantWSLENV)
	}

	// 2. Windows + non-wsl command does NOT modify WSLENV.
	winGo := envToMap(buildRunEnv([]string{"PATH=C:\\Go\\bin"}, map[string]string{"FOO": "1"}, map[string]string{"BAR": "2"}, "go.exe", "windows"))
	if _, exists := winGo["WSLENV"]; exists {
		t.Fatalf("non-wsl Windows command should not set WSLENV, got %q", winGo["WSLENV"])
	}

	// 3. Linux + wsl command does NOT set WSLENV.
	linuxWSL := envToMap(buildRunEnv([]string{"PATH=/usr/bin"}, map[string]string{"FOO": "1"}, map[string]string{"BAR": "2"}, "wsl", "linux"))
	if _, exists := linuxWSL["WSLENV"]; exists {
		t.Fatalf("non-Windows OS should not set WSLENV, got %q", linuxWSL["WSLENV"])
	}
}
