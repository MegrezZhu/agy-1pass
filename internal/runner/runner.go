package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"agy-1pass/internal/scrub"
)

const (
	// MaxOutputBytes caps captured stdout and stderr independently (256 KiB each).
	MaxOutputBytes = 256 * 1024

	// DefaultTimeoutSeconds is applied when RunRequest.TimeoutSeconds <= 0.
	DefaultTimeoutSeconds = 60

	// MaxTimeoutSeconds caps RunRequest.TimeoutSeconds.
	MaxTimeoutSeconds = 300
)

// RunRequest configures a secretless direct subprocess execution.
type RunRequest struct {
	Command        []string
	Dir            string
	Env            map[string]string
	ExtraEnv       map[string]string
	TimeoutSeconds int
}

// RunResult contains the scrubbed result of a subprocess execution.
type RunResult struct {
	ExitCode  int
	Stdout    string
	Stderr    string
	TimedOut  bool
	Truncated bool
}

var (
	blockedEnvCommands = map[string]bool{
		"env":      true,
		"printenv": true,
		"set":      true,
		"export":   true,
		"declare":  true,
		"compgen":  true,
		"typeset":  true,
	}

	shellWrappers = map[string]bool{
		"sh":         true,
		"bash":       true,
		"zsh":        true,
		"fish":       true,
		"dash":       true,
		"ksh":        true,
		"cmd":        true,
		"powershell": true,
		"pwsh":       true,
	}

	opFlagsWithArg = map[string]bool{
		"--account":    true,
		"--config":     true,
		"--encoding":   true,
		"--format":     true,
		"--session":    true,
		"--vault":      true,
		"--env-file":   true,
		"--out-file":   true,
		"--in-file":    true,
		"-i":           true,
		"-o":           true,
		"--fields":     true,
		"--categories": true,
		"--tags":       true,
	}

	shellBlockPatterns = []struct {
		name string
		re   *regexp.Regexp
	}{
		{name: "printenv", re: regexp.MustCompile(`(?i)\bprintenv\b`)},
		{name: "env", re: regexp.MustCompile(`(?i)\benv\b`)},
		{name: "powershell Env: drive listing", re: regexp.MustCompile(`(?i)\b(?:Get-ChildItem|gci|ls|dir|Get-Item|gi)\s+Env:`)},
		{name: "powershell $env: access", re: regexp.MustCompile(`(?i)\$env:`)},
		{name: "cmd %VAR% expansion", re: regexp.MustCompile(`(?i)%[A-Z0-9_]+%`)},
		{name: "export -p", re: regexp.MustCompile(`(?i)\bexport\s+-p\b`)},
		{name: "bare export", re: regexp.MustCompile(`(?i)(?:^|[;&|]\s*)export\s*(?:$|[;&|])`)},
		{name: "bare set", re: regexp.MustCompile(`(?i)(?:^|[;&|]\s*)set\s*(?:$|[;&|])`)},
		{name: "declare/typeset/compgen", re: regexp.MustCompile(`(?i)\b(?:(?:declare|typeset)\s+-(?:[a-z]*p[a-z]*|x)|compgen)\b`)},
		{name: ".NET GetEnvironmentVariable", re: regexp.MustCompile(`(?i)\bGetEnvironmentVariables?\b`)},
		{name: "1Password unmask/reveal flag", re: regexp.MustCompile(`(?i)(?:^|\s)--(?:reveal|no-masking)(?:$|\s|=)`)},
		{name: "OP_RUN_NO_MASKING", re: regexp.MustCompile(`(?i)\bOP_RUN_NO_MASKING\b`)},
		{name: "1Password raw extraction", re: regexp.MustCompile(`(?i)\bop(?:\.exe)?\b.*\b(?:read|item\s+get)\b`)},
	}

	reCmdSetPrefix = regexp.MustCompile(`(?i)(?:^|[;&|]\s*)set\s+[^=\s;&|/-][^\s;&|=]*\s*(?:$|[;&|])`)
)

// ValidateCommand checks that the requested argv does not attempt direct
// environment dumping or raw 1Password secret extraction.
func ValidateCommand(command []string) error {
	if len(command) == 0 || strings.TrimSpace(command[0]) == "" {
		return errors.New("command must not be empty")
	}

	exe := normalizeExecutable(command[0])
	if exe == "" {
		return errors.New("command executable name must not be empty")
	}

	if blockedEnvCommands[exe] {
		return fmt.Errorf("command %q is blocked: direct environment inspection is not permitted in run_with_secrets", exe)
	}

	args := command[1:]

	if exe == "op" {
		if err := validateOpArgs(args); err != nil {
			return err
		}
	}

	if shellWrappers[exe] {
		if err := validateShellWrapperArgs(exe, args); err != nil {
			return err
		}
	}

	return nil
}

func validateOpArgs(args []string) error {
	for _, arg := range args {
		low := strings.ToLower(strings.TrimSpace(arg))
		if low == "--reveal" || strings.HasPrefix(low, "--reveal=") {
			return errors.New("op '--reveal' flag is blocked in run_with_secrets")
		}
		if low == "--no-masking" || strings.HasPrefix(low, "--no-masking=") {
			return errors.New("op '--no-masking' flag is blocked in run_with_secrets")
		}
	}

	positionals := make([]string, 0, len(args))
	var afterDashDash []string
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			if i+1 < len(args) {
				afterDashDash = args[i+1:]
			}
			break
		}
		if strings.HasPrefix(tok, "-") {
			low := strings.ToLower(tok)
			if !strings.Contains(low, "=") && opFlagsWithArg[low] && i+1 < len(args) {
				i++
			}
			continue
		}
		positionals = append(positionals, strings.ToLower(tok))
	}

	if len(positionals) > 0 && positionals[0] == "read" {
		return errors.New("command 'op read' is blocked in run_with_secrets")
	}
	if len(positionals) >= 2 && positionals[0] == "item" && positionals[1] == "get" {
		return errors.New("command 'op item get' is blocked in run_with_secrets")
	}
	if len(afterDashDash) > 0 {
		if err := ValidateCommand(afterDashDash); err != nil {
			return fmt.Errorf("wrapped command after 'op --': %w", err)
		}
	}
	return nil
}

func validateShellWrapperArgs(exe string, args []string) error {
	joined := strings.Join(args, " ")
	candidates := make([]string, 0, len(args)+1)
	candidates = append(candidates, joined)
	candidates = append(candidates, args...)

	for _, text := range candidates {
		for _, pat := range shellBlockPatterns {
			if pat.re.MatchString(text) {
				return fmt.Errorf("shell command %q blocked: matches prohibited secret/environment inspection pattern (%s)", exe, pat.name)
			}
		}
		if exe == "cmd" && reCmdSetPrefix.MatchString(text) {
			return fmt.Errorf("shell command %q blocked: 'set <prefix>' environment inspection is not permitted", exe)
		}
	}
	return nil
}

func normalizeExecutable(raw string) string {
	p := strings.TrimSpace(raw)
	p = strings.Trim(p, `"'`)
	p = strings.ReplaceAll(p, `\`, `/`)
	p = strings.TrimRight(p, `/`)
	if idx := strings.LastIndexByte(p, '/'); idx >= 0 {
		p = p[idx+1:]
	}
	p = strings.ToLower(p)
	for _, ext := range []string{".exe", ".cmd", ".bat"} {
		if strings.HasSuffix(p, ext) {
			p = strings.TrimSuffix(p, ext)
			break
		}
	}
	return p
}

// Run executes req.Command directly (without a shell wrapper), injects req.Env,
// bounds stdout/stderr to MaxOutputBytes each, and scrubs all injected secret
// values from stdout, stderr, and non-ExitError errors.
func Run(ctx context.Context, req RunRequest) (*RunResult, error) {
	if err := ValidateCommand(req.Command); err != nil {
		return nil, err
	}
	if err := validateEnvKeys(req.Env); err != nil {
		return nil, err
	}
	if err := ValidateExtraEnv(req.ExtraEnv); err != nil {
		return nil, err
	}

	// Scrub ONLY secret values from req.Env so non-secret ExtraEnv values are never mangled.
	scrubber := scrub.New(secretValuesFrom(req.Env))

	if ctx == nil {
		ctx = context.Background()
	}
	timeoutSec := req.TimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = DefaultTimeoutSeconds
	}
	if timeoutSec > MaxTimeoutSeconds {
		timeoutSec = MaxTimeoutSeconds
	}

	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	cmd := exec.CommandContext(runCtx, req.Command[0], req.Command[1:]...)
	cmd.WaitDelay = time.Second
	if req.Dir != "" {
		cmd.Dir = req.Dir
	}
	cmd.Env = buildRunEnv(os.Environ(), req.ExtraEnv, req.Env, req.Command[0], runtime.GOOS)

	stdoutBuf := &limitedBuffer{limit: MaxOutputBytes}
	stderrBuf := &limitedBuffer{limit: MaxOutputBytes}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	err := cmd.Run()

	stdoutRaw, stdoutTrunc := stdoutBuf.snapshot()
	stderrRaw, stderrTrunc := stderrBuf.snapshot()

	res := &RunResult{
		Stdout:    scrubber.Scrub(stdoutRaw),
		Stderr:    scrubber.Scrub(stderrRaw),
		Truncated: stdoutTrunc || stderrTrunc,
	}

	if err != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			res.TimedOut = true
			res.ExitCode = -1
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) && exitErr.ExitCode() != 0 {
				res.ExitCode = exitErr.ExitCode()
			}
			return res, nil
		}
		if errors.Is(runCtx.Err(), context.Canceled) {
			return nil, runCtx.Err()
		}

		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
			return res, nil
		}

		return nil, scrubError(scrubber, err)
	}

	return res, nil
}

func validateEnvKeys(env map[string]string) error {
	for k := range env {
		if k == "" {
			return errors.New("environment variable name must not be empty")
		}
		if strings.ContainsAny(k, "=\x00") {
			return fmt.Errorf("invalid environment variable name %q", k)
		}
	}
	return nil
}

// ValidateExtraEnv validates non-secret environment variables passed via RunRequest.ExtraEnv,
// rejecting empty/malformed names and blocking sensitive 1Password broker auth/unmasking keys.
func ValidateExtraEnv(env map[string]string) error {
	if err := validateEnvKeys(env); err != nil {
		return err
	}
	for k := range env {
		if isStrippedParentEnvKey(k) {
			return fmt.Errorf("environment variable %q is blocked in env: 1Password authentication/unmasking variables are not permitted", k)
		}
	}
	return nil
}

func buildRunEnv(base []string, extraEnv, secretEnv map[string]string, command0, goos string) []string {
	caseInsensitive := goos == "windows"
	// Apply non-secret ExtraEnv first, then secret Env on top so secrets ALWAYS win on collision.
	env := mergeEnv(base, extraEnv, caseInsensitive)
	env = mergeEnv(env, secretEnv, caseInsensitive)

	if goos == "windows" && normalizeExecutable(command0) == "wsl" {
		keys := make([]string, 0, len(extraEnv)+len(secretEnv))
		for k := range extraEnv {
			keys = append(keys, k)
		}
		for k := range secretEnv {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		env = appendWSLENV(env, keys)
	}
	return env
}

// appendWSLENV merges `<KEY>/u` entries into WSLENV for every key in keys (excluding
// WSLENV itself), preserving existing WSLENV entries and flags while deduplicating
// case-insensitively by variable name.
func appendWSLENV(baseEnv []string, keys []string) []string {
	if len(keys) == 0 {
		return baseEnv
	}

	result := append([]string(nil), baseEnv...)
	wslIdx := -1
	var existingVal string
	for i, entry := range result {
		k, v, ok := strings.Cut(entry, "=")
		if ok && strings.EqualFold(k, "WSLENV") {
			wslIdx = i
			existingVal = v
		}
	}

	seen := make(map[string]bool)
	tokens := make([]string, 0, len(keys)+4)
	if existingVal != "" {
		for _, tok := range strings.Split(existingVal, ":") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			varName, _, _ := strings.Cut(tok, "/")
			varName = strings.TrimSpace(varName)
			if varName == "" {
				continue
			}
			upper := strings.ToUpper(varName)
			if seen[upper] {
				continue
			}
			seen[upper] = true
			tokens = append(tokens, tok)
		}
	}

	added := 0
	for _, k := range keys {
		k = strings.TrimSpace(k)
		if k == "" || strings.EqualFold(k, "WSLENV") {
			continue
		}
		upper := strings.ToUpper(k)
		if seen[upper] {
			continue
		}
		seen[upper] = true
		tokens = append(tokens, k+"/u")
		added++
	}

	if added == 0 {
		return result
	}

	entry := "WSLENV=" + strings.Join(tokens, ":")
	if wslIdx >= 0 {
		result[wslIdx] = entry
	} else {
		result = append(result, entry)
	}
	return result
}

func secretValuesFrom(env map[string]string) []string {
	if len(env) == 0 {
		return nil
	}
	vals := make([]string, 0, len(env))
	for _, v := range env {
		if v != "" {
			vals = append(vals, v)
		}
	}
	return vals
}

func isStrippedParentEnvKey(k string) bool {
	upper := strings.ToUpper(k)
	switch upper {
	case "OP_SERVICE_ACCOUNT_TOKEN", "OP_CONNECT_TOKEN", "OP_CONNECT_HOST", "OP_RUN_NO_MASKING":
		return true
	}
	return strings.HasPrefix(upper, "OP_SESSION_")
}

func mergeEnv(base []string, overrides map[string]string, caseInsensitive bool) []string {
	normalize := func(k string) string {
		if caseInsensitive {
			return strings.ToUpper(k)
		}
		return k
	}

	result := make([]string, 0, len(base)+len(overrides))
	idxByKey := make(map[string]int, len(base)+len(overrides))

	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if !ok || k == "" {
			// Preserve special Windows drive-letter entries like "=C:=C:\..." verbatim.
			result = append(result, entry)
			continue
		}
		if isStrippedParentEnvKey(k) {
			continue
		}
		norm := normalize(k)
		if idx, exists := idxByKey[norm]; exists {
			result[idx] = entry
		} else {
			idxByKey[norm] = len(result)
			result = append(result, entry)
		}
	}

	if len(overrides) == 0 {
		return result
	}

	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		entry := k + "=" + overrides[k]
		norm := normalize(k)
		if idx, exists := idxByKey[norm]; exists {
			result[idx] = entry
		} else {
			idxByKey[norm] = len(result)
			result = append(result, entry)
		}
	}

	return result
}

func scrubError(scrubber *scrub.Scrubber, err error) error {
	if err == nil || scrubber == nil {
		return err
	}
	msg := err.Error()
	scrubbed := scrubber.Scrub(msg)
	if scrubbed == msg {
		return err
	}
	return errors.New(scrubbed)
}

type limitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	origLen := len(p)
	rem := b.limit - b.buf.Len()
	if rem <= 0 {
		if origLen > 0 {
			b.truncated = true
		}
		return origLen, nil
	}
	if len(p) > rem {
		b.buf.Write(p[:rem])
		b.truncated = true
		return origLen, nil
	}
	b.buf.Write(p)
	return origLen, nil
}

func (b *limitedBuffer) snapshot() (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String(), b.truncated
}
