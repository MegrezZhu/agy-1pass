package opclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/1password/onepassword-sdk-go"

	"agy-1pass/internal/scrub"
)

const (
	// DefaultMCPDetectTimeout gives the user enough time to complete the
	// 1Password Desktop GUI account chooser prompt during authenticate.
	DefaultMCPDetectTimeout = 120 * time.Second

	// DefaultOPCLITimeout bounds `op account list --format json`.
	DefaultOPCLITimeout = 30 * time.Second

	mcpProtocolVersion = "2025-03-26"
)

var (
	// ErrMCPNotFound is returned when `1password-mcp` is not installed on PATH.
	ErrMCPNotFound = errors.New("1password-mcp not found on PATH")
	// ErrOPCLINotFound is returned when `op` CLI is not installed on PATH.
	ErrOPCLINotFound = errors.New("1Password CLI (op) not found on PATH")

	reAccountIDKV = regexp.MustCompile(`(?i)(?:account[_\s-]?id|account[_\s-]?uuid)\s*[:=]\s*["']?([A-Za-z0-9_-]{10,64})["']?`)
)

// DetectedAccount holds non-secret account metadata returned by 1password-mcp or `op account list`.
type DetectedAccount struct {
	AccountID   string `json:"account_id,omitempty"`
	AccountName string `json:"account_name,omitempty"`
	URL         string `json:"url,omitempty"`
	Email       string `json:"email,omitempty"`
	Source      string `json:"source,omitempty"`
}

// ValidateFunc verifies that a 1Password Desktop account identifier (UUID or display name)
// is accepted by onepassword.WithDesktopAppIntegration.
type ValidateFunc func(ctx context.Context, account string) error

// ValidateOptions configures desktop account validation and retry behavior.
type ValidateOptions struct {
	// ValidateFunc is invoked for the initial account candidate.
	// Defaults to ValidateDesktopAccount when nil.
	ValidateFunc ValidateFunc
	// RetryValidateFunc is invoked for subsequent retry candidates (e.g. curly apostrophe
	// or display-name fallback). Because onepassword-sdk-go v0.5.0 caches coreLib.accountName
	// in a process-wide singleton on first DesktopAuth call, CLI callers should provide a
	// fresh-subprocess verifier here so retries are never poisoned by the first attempt.
	// Falls back to ValidateFunc when nil.
	RetryValidateFunc ValidateFunc
}

// IsAccountNotFoundError reports whether err indicates that 1Password Desktop did not
// recognize the configured account name or UUID.
func IsAccountNotFoundError(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "account not found") ||
		strings.Contains(lower, "no account found") ||
		strings.Contains(lower, "could not find account")
}

// FormatAccountNotFoundHint wraps an Account not found error with actionable recovery guidance.
func FormatAccountNotFoundHint(account string, err error) error {
	return fmt.Errorf(
		"1Password Desktop account %q was not found: %w\n"+
			"Hints:\n"+
			"  1. Run `agy-1pass policy set-account` (with no arguments) to auto-detect your 1Password Account ID via 1Password Desktop.\n"+
			"  2. Ensure 1Password Desktop > Settings > Developer > Integrate with other apps is enabled and 1Password is unlocked.\n"+
			"  3. Check exact punctuation (such as curly apostrophe ’ vs ASCII ') or use your 1Password Account ID.",
		account, err,
	)
}

// AlternateApostrophe swaps ASCII apostrophe (', U+0027) to Unicode right single
// quotation mark (’, U+2019), or vice versa if only curly apostrophe is present.
func AlternateApostrophe(s string) (string, bool) {
	if strings.ContainsRune(s, '\'') {
		alt := strings.ReplaceAll(s, "'", "\u2019")
		if alt != s {
			return alt, true
		}
	}
	if strings.ContainsRune(s, '\u2019') {
		alt := strings.ReplaceAll(s, "\u2019", "'")
		if alt != s {
			return alt, true
		}
	}
	return "", false
}

// ValidateServiceAccountTokenFormat validates basic syntax of a 1Password Service Account token.
func ValidateServiceAccountTokenFormat(token string) (string, error) {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return "", errors.New("service account token must not be empty")
	}
	if !strings.HasPrefix(tok, "ops_") {
		return "", errors.New("invalid 1Password Service Account token format: expected token starting with \"ops_\"")
	}
	return tok, nil
}

// ValidateServiceAccountToken verifies a Service Account token live via onepassword.WithServiceAccountToken
// and a lightweight Vaults().List(ctx) call. Scrubs the token from any returned error.
func ValidateServiceAccountToken(ctx context.Context, token string) error {
	tok, err := ValidateServiceAccountTokenFormat(token)
	if err != nil {
		return err
	}
	scrubber := scrub.New([]string{tok})
	client, err := onepassword.NewClient(ctx,
		onepassword.WithServiceAccountToken(tok),
		onepassword.WithIntegrationInfo(DefaultIntegrationName, DefaultIntegrationVersion),
	)
	if err != nil {
		return errors.New(scrubber.Scrub(fmt.Sprintf("1Password Service Account verification failed: %v", err)))
	}
	if _, err := client.Vaults().List(ctx); err != nil {
		return errors.New(scrubber.Scrub(fmt.Sprintf("1Password Service Account token check failed: %v", err)))
	}
	return nil
}

// ValidateDesktopAccount verifies that account (display name or Account UUID) is accepted
// by 1Password Desktop via onepassword.WithDesktopAppIntegration.
func ValidateDesktopAccount(ctx context.Context, account string) error {
	acct := strings.TrimSpace(account)
	if acct == "" {
		return errors.New("1Password account name or ID must not be empty")
	}
	_, err := onepassword.NewClient(ctx,
		onepassword.WithDesktopAppIntegration(acct),
		onepassword.WithIntegrationInfo(DefaultIntegrationName, DefaultIntegrationVersion),
	)
	if err != nil {
		return fmt.Errorf("1Password Desktop verification failed for %q: %w", acct, err)
	}
	return nil
}

// ValidateDesktopAccountWithRetry validates account against 1Password Desktop.
// If verification fails with Account not found and account contains ASCII ' or
// Unicode curly apostrophe ’, it automatically retries with the alternate apostrophe.
func ValidateDesktopAccountWithRetry(ctx context.Context, account string, opts ValidateOptions) (resolved string, usedAlternate bool, err error) {
	acct := strings.TrimSpace(account)
	if acct == "" {
		return "", false, errors.New("1Password account name or ID must not be empty")
	}
	validate := opts.ValidateFunc
	if validate == nil {
		validate = ValidateDesktopAccount
	}
	retryValidate := opts.RetryValidateFunc
	if retryValidate == nil {
		retryValidate = validate
	}

	firstErr := validate(ctx, acct)
	if firstErr == nil {
		return acct, false, nil
	}

	if IsAccountNotFoundError(firstErr) {
		if alt, ok := AlternateApostrophe(acct); ok {
			if retryErr := retryValidate(ctx, alt); retryErr == nil {
				return alt, true, nil
			}
		}
		return "", false, FormatAccountNotFoundHint(acct, firstErr)
	}

	return "", false, firstErr
}

// SelectAndValidateDetectedAccount validates candidates from a DetectedAccount in priority
// order (AccountID first, then AccountName, then apostrophe-swapped AccountName) and returns
// the first value accepted by 1Password Desktop.
func SelectAndValidateDetectedAccount(ctx context.Context, detected *DetectedAccount, opts ValidateOptions) (string, error) {
	if detected == nil {
		return "", errors.New("detected account is nil")
	}
	var candidates []string
	addCandidate := func(c string) {
		c = strings.TrimSpace(c)
		if c == "" {
			return
		}
		for _, existing := range candidates {
			if existing == c {
				return
			}
		}
		candidates = append(candidates, c)
	}

	addCandidate(detected.AccountID)
	addCandidate(detected.AccountName)
	if alt, ok := AlternateApostrophe(detected.AccountName); ok {
		addCandidate(alt)
	}
	if len(candidates) == 0 {
		return "", errors.New("detected account contained neither an account_id nor an account_name")
	}

	validate := opts.ValidateFunc
	if validate == nil {
		validate = ValidateDesktopAccount
	}
	retryValidate := opts.RetryValidateFunc
	if retryValidate == nil {
		retryValidate = validate
	}

	var lastErr error
	for i, candidate := range candidates {
		fn := validate
		if i > 0 {
			fn = retryValidate
		}
		err := fn(ctx, candidate)
		if err == nil {
			return candidate, nil
		}
		lastErr = err
		// If the error is NOT Account not found (e.g. IPC disabled or user cancelled biometric),
		// don't prompt repeatedly with fallback names.
		if !IsAccountNotFoundError(err) {
			return "", err
		}
	}

	if IsAccountNotFoundError(lastErr) {
		return "", FormatAccountNotFoundHint(candidates[0], lastErr)
	}
	return "", lastErr
}

// DetectAccountViaMCP spawns `1password-mcp` over stdio, performs the MCP JSON-RPC
// initialize -> notifications/initialized -> tools/call(authenticate) handshake,
// parses the returned account_id / account_name, and cleanly terminates the child process.
func DetectAccountViaMCP(ctx context.Context) (*DetectedAccount, error) {
	binPath, err := exec.LookPath("1password-mcp")
	if err != nil {
		return nil, ErrMCPNotFound
	}
	return DetectAccountViaMCPWithCmd(ctx, binPath)
}

// DetectAccountViaMCPWithCmd runs the MCP authenticate handshake against a custom binary/args
// (used directly by unit tests and DetectAccountViaMCP).
func DetectAccountViaMCPWithCmd(ctx context.Context, command string, args ...string) (*DetectedAccount, error) {
	runCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		runCtx, cancel = context.WithTimeout(ctx, DefaultMCPDetectTimeout)
		defer cancel()
	}

	cmd := exec.Command(command, args...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("create stdin pipe for 1password-mcp: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("create stdout pipe for 1password-mcp: %w", err)
	}
	stderrLim := &limitedBuffer{limit: 8192}
	cmd.Stderr = stderrLim

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %q: %w", command, err)
	}

	closeStdin := sync.OnceFunc(func() {
		_ = stdin.Close()
	})

	// Ensure context cancellation immediately unblocks stdout reads and terminates the child.
	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-runCtx.Done():
			closeStdin()
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
		case <-stopWatch:
		}
	}()

	// Note: cmd.Wait() must only run after all reads from stdout pipe complete.
	cleanup := func() {
		close(stopWatch)
		<-watchDone
		closeStdin()
		waitDone := make(chan error, 1)
		go func() {
			waitDone <- cmd.Wait()
		}()
		select {
		case <-waitDone:
			return
		case <-time.After(1 * time.Second):
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-waitDone
		}
	}
	defer cleanup()

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	send := func(msg any) error {
		b, err := json.Marshal(msg)
		if err != nil {
			return err
		}
		b = append(b, '\n')
		_, err = stdin.Write(b)
		return err
	}

	readResponse := func(wantID int64) (*rpcResponse, error) {
		for scanner.Scan() {
			line := bytes.TrimSpace(scanner.Bytes())
			if len(line) == 0 {
				continue
			}
			var resp rpcResponse
			if err := json.Unmarshal(line, &resp); err != nil {
				continue
			}
			if resp.ID == nil || *resp.ID != wantID {
				// Ignore JSON-RPC notifications or unrelated messages.
				continue
			}
			return &resp, nil
		}
		if runCtx.Err() != nil {
			return nil, fmt.Errorf("1password-mcp timed out or was cancelled: %w", runCtx.Err())
		}
		if err := scanner.Err(); err != nil {
			return nil, fmt.Errorf("read 1password-mcp stdout: %w", err)
		}
		errMsg := strings.TrimSpace(stderrLim.String())
		if errMsg != "" {
			return nil, fmt.Errorf("1password-mcp exited before responding: %s", errMsg)
		}
		return nil, errors.New("1password-mcp closed stdout before responding")
	}

	// 1. initialize
	initReq := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": mcpProtocolVersion,
			"capabilities":    map[string]any{},
			"clientInfo": map[string]any{
				"name":    DefaultIntegrationName,
				"version": DefaultIntegrationVersion,
			},
		},
	}
	if err := send(initReq); err != nil {
		return nil, fmt.Errorf("send initialize to 1password-mcp: %w", err)
	}
	initResp, err := readResponse(1)
	if err != nil {
		return nil, fmt.Errorf("1password-mcp initialize failed: %w", err)
	}
	if initResp.Error != nil {
		return nil, fmt.Errorf("1password-mcp initialize error (%d): %s", initResp.Error.Code, initResp.Error.Message)
	}

	// 2. notifications/initialized
	if err := send(map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	}); err != nil {
		return nil, fmt.Errorf("send notifications/initialized to 1password-mcp: %w", err)
	}

	// 3. tools/call authenticate {}
	callReq := map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "authenticate",
			"arguments": map[string]any{},
		},
	}
	if err := send(callReq); err != nil {
		return nil, fmt.Errorf("send authenticate call to 1password-mcp: %w", err)
	}
	callResp, err := readResponse(2)
	if err != nil {
		return nil, fmt.Errorf("1password-mcp authenticate failed: %w", err)
	}
	if callResp.Error != nil {
		return nil, fmt.Errorf("1password-mcp authenticate error (%d): %s", callResp.Error.Code, callResp.Error.Message)
	}

	detected, err := parseAuthenticateToolResult(callResp.Result)
	if err != nil {
		return nil, err
	}
	detected.Source = "1password-mcp"
	return detected, nil
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int64          `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpCallToolResult struct {
	Content           []mcpContentBlock `json:"content,omitempty"`
	StructuredContent json.RawMessage   `json:"structuredContent,omitempty"`
	IsError           bool              `json:"isError,omitempty"`
}

type mcpContentBlock struct {
	Type string `json:"type,omitempty"`
	Text string `json:"text,omitempty"`
}

func parseAuthenticateToolResult(raw json.RawMessage) (*DetectedAccount, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("1password-mcp authenticate returned an empty result")
	}

	var toolRes mcpCallToolResult
	if err := json.Unmarshal(raw, &toolRes); err != nil {
		return nil, fmt.Errorf("parse 1password-mcp authenticate result: %w", err)
	}

	if toolRes.IsError {
		var msgs []string
		for _, c := range toolRes.Content {
			if t := strings.TrimSpace(c.Text); t != "" {
				msgs = append(msgs, t)
			}
		}
		if len(msgs) > 0 {
			return nil, fmt.Errorf("1password-mcp authenticate failed: %s", strings.Join(msgs, "; "))
		}
		return nil, errors.New("1password-mcp authenticate returned an error")
	}

	out := &DetectedAccount{}
	if len(bytes.TrimSpace(toolRes.StructuredContent)) > 0 {
		extractAccountFromJSON(toolRes.StructuredContent, out)
	}
	for _, c := range toolRes.Content {
		text := strings.TrimSpace(c.Text)
		if text == "" {
			continue
		}
		extractAccountFromText(text, out)
	}

	if out.AccountID == "" && out.AccountName == "" {
		return nil, errors.New("1password-mcp authenticate succeeded but did not return an account_id or account_name")
	}
	return out, nil
}

func extractAccountFromJSON(raw []byte, dst *DetectedAccount) {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return
	}
	extractAccountFromMap(obj, dst)
}

func extractAccountFromMap(obj map[string]any, dst *DetectedAccount) {
	if obj == nil {
		return
	}
	pickString := func(keys ...string) string {
		for _, want := range keys {
			for k, v := range obj {
				if strings.EqualFold(k, want) {
					if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
			}
		}
		return ""
	}

	if dst.AccountID == "" {
		dst.AccountID = pickString("account_id", "accountId", "account_uuid", "accountUuid", "uuid", "id")
	}
	if dst.AccountName == "" {
		dst.AccountName = pickString("account_name", "accountName", "name", "shorthand")
	}
	if dst.URL == "" {
		dst.URL = pickString("url", "account_url", "sign_in_address")
	}
	if dst.Email == "" {
		dst.Email = pickString("email")
	}

	// Check nested "account" object if present.
	for k, v := range obj {
		if strings.EqualFold(k, "account") {
			if nested, ok := v.(map[string]any); ok {
				extractAccountFromMap(nested, dst)
			}
		}
	}
}

func extractAccountFromText(text string, dst *DetectedAccount) {
	if strings.HasPrefix(text, "{") {
		extractAccountFromJSON([]byte(text), dst)
		if dst.AccountID != "" && dst.AccountName != "" {
			return
		}
	}
	// Try extracting an embedded JSON object if text wraps JSON in prose.
	if start := strings.IndexByte(text, '{'); start >= 0 {
		if end := strings.LastIndexByte(text, '}'); end > start {
			extractAccountFromJSON([]byte(text[start:end+1]), dst)
		}
	}
	// Fallback regex for key=value / key: value plain text output.
	if dst.AccountID == "" {
		if m := reAccountIDKV.FindStringSubmatch(text); len(m) == 2 {
			dst.AccountID = strings.TrimSpace(m[1])
		}
	}
}

// DetectAccountsViaOPCLI invokes `op account list --format json` (read-only metadata;
// never calls `op read` or reveals secrets) as a fallback when `1password-mcp` is unavailable.
func DetectAccountsViaOPCLI(ctx context.Context) ([]DetectedAccount, error) {
	binPath, err := exec.LookPath("op")
	if err != nil {
		return nil, ErrOPCLINotFound
	}
	return DetectAccountsViaOPCLIWithCmd(ctx, binPath, "account", "list", "--format", "json")
}

// DetectAccountsViaOPCLIWithCmd executes a custom command returning `op account list --format json`
// output (used directly by unit tests and DetectAccountsViaOPCLI).
func DetectAccountsViaOPCLIWithCmd(ctx context.Context, command string, args ...string) ([]DetectedAccount, error) {
	runCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		runCtx, cancel = context.WithTimeout(ctx, DefaultOPCLITimeout)
		defer cancel()
	}

	cmd := exec.CommandContext(runCtx, command, args...)
	stdoutLim := &limitedBuffer{limit: 256 * 1024}
	stderrLim := &limitedBuffer{limit: 8192}
	cmd.Stdout = stdoutLim
	cmd.Stderr = stderrLim

	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderrLim.String())
		if errMsg != "" {
			return nil, fmt.Errorf("op account list failed: %s (%w)", errMsg, err)
		}
		return nil, fmt.Errorf("op account list failed: %w", err)
	}

	var entries []struct {
		URL         string `json:"url"`
		Email       string `json:"email"`
		UserUUID    string `json:"user_uuid"`
		AccountUUID string `json:"account_uuid"`
		Shorthand   string `json:"shorthand"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdoutLim.Bytes()), &entries); err != nil {
		return nil, fmt.Errorf("parse `op account list --format json` output: %w", err)
	}

	out := make([]DetectedAccount, 0, len(entries))
	for _, e := range entries {
		acctID := strings.TrimSpace(e.AccountUUID)
		name := strings.TrimSpace(e.Shorthand)
		if acctID == "" && name == "" {
			continue
		}
		out = append(out, DetectedAccount{
			AccountID:   acctID,
			AccountName: name,
			URL:         strings.TrimSpace(e.URL),
			Email:       strings.TrimSpace(e.Email),
			Source:      "op-cli",
		})
	}
	return out, nil
}

type limitedBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	origLen := len(p)
	rem := l.limit - l.buf.Len()
	if rem <= 0 {
		return origLen, nil
	}
	if len(p) > rem {
		p = p[:rem]
	}
	if _, err := l.buf.Write(p); err != nil {
		return 0, err
	}
	return origLen, nil
}

func (l *limitedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func (l *limitedBuffer) Bytes() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.buf.Bytes()...)
}
