package hook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

// PreToolUse decision values matching Antigravity's camelCase protojson schema.
const (
	DecisionAllow    = "allow"
	DecisionDeny     = "deny"
	DecisionAsk      = "ask"
	DecisionForceAsk = "force_ask"
)

const (
	maxStdinBytes = 4 * 1024 * 1024
	maxParseDepth = 4
)

// ToolCall represents the tool invocation inside a PreToolUse hook payload.
type ToolCall struct {
	ID   string         `json:"id,omitempty"`
	Name string         `json:"name,omitempty"`
	Args map[string]any `json:"args,omitempty"`
}

// Input represents the PreToolUse stdin JSON payload (camelCase protojson).
type Input struct {
	ToolCall              *ToolCall `json:"toolCall,omitempty"`
	StepIdx               int       `json:"stepIdx,omitempty"`
	ConversationID        string    `json:"conversationId,omitempty"`
	WorkspacePaths        []string  `json:"workspacePaths,omitempty"`
	TranscriptPath        string    `json:"transcriptPath,omitempty"`
	ArtifactDirectoryPath string    `json:"artifactDirectoryPath,omitempty"`
	ModelName             string    `json:"modelName,omitempty"`
	LastUserInput         string    `json:"lastUserInput,omitempty"`
	HookEventName         string    `json:"hookEventName,omitempty"`
	Cwd                   string    `json:"cwd,omitempty"`
}

// Output represents the PreToolUse stdout JSON payload (strict camelCase protojson).
// Decision is required by Antigravity's PreToolUse contract ("allow", "deny", "ask", or "force_ask").
type Output struct {
	Decision            string         `json:"decision"`
	Reason              string         `json:"reason,omitempty"`
	PermissionOverrides []string       `json:"permissionOverrides,omitempty"`
	Overwrite           map[string]any `json:"overwrite,omitempty"`
}

var (
	safeEnvTemplates = map[string]bool{
		".env.example":  true,
		".env.sample":   true,
		".env.template": true,
		".env.op":       true,
		".env.dist":     true,
	}

	deniedExtensions = []string{
		".pem",
		".key",
		".p12",
		".pfx",
	}

	deniedExactNames = map[string]bool{
		"id_rsa":           true,
		"id_ed25519":       true,
		"id_ecdsa":         true,
		".git-credentials": true,
		".netrc":           true,
		"_netrc":           true,
		".npmrc":           true,
		".pypirc":             true,
		"credentials.json":    true,
		"service-account.enc": true,
	}

	pathArgKeys = map[string]bool{
		"path":          true,
		"absolutepath":  true,
		"absolute_path": true,
		"filepath":      true,
		"file_path":     true,
		"targetfile":    true,
		"target_file":   true,
	}

	commandArgKeys = map[string]bool{
		"commandline":  true,
		"command_line": true,
		"command":      true,
		"cmd":          true,
	}

	fileReaderCommands = map[string]bool{
		"cat":         true,
		"head":        true,
		"tail":        true,
		"type":        true,
		"get-content": true,
		"gc":          true,
		"more":        true,
		"less":        true,
		"bat":         true,
		"tac":         true,
		"nl":          true,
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

	reOpRunNoMasking = regexp.MustCompile(`(?i)\bOP_RUN_NO_MASKING\b`)
)

// Run reads a PreToolUse JSON payload from stdin, evaluates guardrail rules,
// and writes strictly valid camelCase JSON to stdout.
func Run(stdin io.Reader, stdout io.Writer) error {
	if stdout == nil {
		return fmt.Errorf("stdout writer is nil")
	}

	var data []byte
	if stdin != nil {
		var err error
		data, err = io.ReadAll(io.LimitReader(stdin, maxStdinBytes))
		if err != nil {
			return fmt.Errorf("read hook stdin: %w", err)
		}
	}

	out := Output{Decision: DecisionAllow}
	if len(bytes.TrimSpace(data)) > 0 {
		var in Input
		if err := json.Unmarshal(data, &in); err == nil {
			out = Evaluate(in)
		}
	}
	if out.Decision == "" {
		out.Decision = DecisionAllow
	}

	enc := json.NewEncoder(stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(out); err != nil {
		return fmt.Errorf("write hook stdout: %w", err)
	}
	return nil
}

// Evaluate inspects a PreToolUse input and returns the guardrail decision.
// Returns Output{Decision: DecisionAllow} (marshals as `{"decision":"allow"}`)
// when the tool call is permitted.
func Evaluate(input Input) Output {
	if input.ToolCall == nil {
		return Output{Decision: DecisionAllow}
	}

	toolName := strings.ToLower(strings.TrimSpace(input.ToolCall.Name))
	switch toolName {
	case "read_file", "view_file":
		return evaluateFileRead(input.ToolCall.Args)
	case "run_command":
		return evaluateRunCommand(input.ToolCall.Args)
	default:
		return Output{Decision: DecisionAllow}
	}
}

func evaluateFileRead(args map[string]any) Output {
	for _, p := range extractStringArgs(args, pathArgKeys) {
		if kind, base, denied := classifySensitivePath(p); denied {
			return denyPath(kind, base)
		}
	}
	return Output{Decision: DecisionAllow}
}

func evaluateRunCommand(args map[string]any) Output {
	var forceAsk Output
	for _, cmdLine := range extractStringArgs(args, commandArgKeys) {
		out := evaluateCommandLine(cmdLine, 0)
		if out.Decision == DecisionDeny {
			return out
		}
		if out.Decision == DecisionForceAsk && forceAsk.Decision == "" {
			forceAsk = out
		}
	}
	if forceAsk.Decision != "" {
		return forceAsk
	}
	return Output{Decision: DecisionAllow}
}

func evaluateCommandLine(cmdLine string, depth int) Output {
	if depth > maxParseDepth || strings.TrimSpace(cmdLine) == "" {
		return Output{}
	}

	if reOpRunNoMasking.MatchString(cmdLine) {
		return Output{
			Decision: DecisionDeny,
			Reason:   "Blocked command containing OP_RUN_NO_MASKING: disabling 1Password secret masking is prohibited. Use agy-1pass ('authenticated_http' or 'run_with_secrets') or '1password-mcp' instead.",
		}
	}

	segments, subshells := splitCommandSegments(cmdLine)

	var forceAsk Output
	for _, seg := range segments {
		out := evaluateSegment(seg, depth)
		if out.Decision == DecisionDeny {
			return out
		}
		if out.Decision == DecisionForceAsk && forceAsk.Decision == "" {
			forceAsk = out
		}
	}

	for _, sub := range subshells {
		out := evaluateCommandLine(sub, depth+1)
		if out.Decision == DecisionDeny {
			return out
		}
		if out.Decision == DecisionForceAsk && forceAsk.Decision == "" {
			forceAsk = out
		}
	}

	return forceAsk
}

func evaluateSegment(tokens []string, depth int) Output {
	if len(tokens) == 0 {
		return Output{}
	}

	// Check every token in the segment for secret-reveal / unmasking flags first.
	for _, tok := range tokens {
		low := strings.ToLower(tok)
		if low == "--reveal" || strings.HasPrefix(low, "--reveal=") {
			return Output{
				Decision: DecisionDeny,
				Reason:   "Blocked command using '--reveal': revealing raw secrets in terminal output is prohibited. Use agy-1pass ('authenticated_http' or 'run_with_secrets') or '1password-mcp' instead.",
			}
		}
		if low == "--no-masking" || strings.HasPrefix(low, "--no-masking=") {
			return Output{
				Decision: DecisionDeny,
				Reason:   "Blocked command using '--no-masking': disabling 1Password secret masking is prohibited. Use agy-1pass ('authenticated_http' or 'run_with_secrets') or '1password-mcp' instead.",
			}
		}
	}

	tokens = unwrapLeadingPrefixes(tokens)
	if len(tokens) == 0 {
		return Output{}
	}

	exe := normalizeExeName(tokens[0])
	args := tokens[1:]

	// Recursively inspect inline scripts passed to shell wrappers.
	if nested, ok := extractNestedShellCommand(exe, args); ok {
		if out := evaluateCommandLine(nested, depth+1); out.Decision != "" {
			return out
		}
	}

	// Check 1Password CLI ("op" / "op.exe") invocations.
	if exe == "op" {
		return evaluateOpCommand(args, depth)
	}

	// Check shell commands reading .env or sensitive credential files.
	if fileReaderCommands[exe] {
		for _, arg := range args {
			if out := checkShellReaderArg(exe, arg); out.Decision != "" {
				return out
			}
		}
	}

	return Output{}
}

func evaluateOpCommand(args []string, depth int) Output {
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

	if len(positionals) == 0 {
		return Output{}
	}

	var opDecision Output
	switch positionals[0] {
	case "read":
		return Output{
			Decision: DecisionDeny,
			Reason:   "Blocked 'op read': direct raw secret extraction is prohibited. Use agy-1pass ('authenticated_http' or 'run_with_secrets') or '1password-mcp' instead.",
		}
	case "item":
		if len(positionals) >= 2 && positionals[1] == "get" {
			return Output{
				Decision: DecisionDeny,
				Reason:   "Blocked 'op item get': direct item retrieval may expose raw secret fields. Use agy-1pass ('search_secrets', 'authenticated_http', or 'run_with_secrets') or '1password-mcp' instead.",
			}
		}
	case "run":
		opDecision = Output{
			Decision: DecisionForceAsk,
			Reason:   "Running 'op run' injects live 1Password secrets into a subprocess environment and requires explicit approval. Prefer agy-1pass 'run_with_secrets' when possible.",
		}
	case "inject":
		opDecision = Output{
			Decision: DecisionForceAsk,
			Reason:   "Running 'op inject' injects live 1Password secrets into files or stdout and requires explicit approval. Prefer agy-1pass 'run_with_secrets' or 'authenticated_http' when possible.",
		}
	}

	// Inspect any wrapped command after "--" (e.g., "op run -- cat .env") so deny beats force_ask.
	if len(afterDashDash) > 0 && depth < maxParseDepth {
		if childOut := evaluateSegment(afterDashDash, depth+1); childOut.Decision == DecisionDeny {
			return childOut
		}
	}

	return opDecision
}

func checkShellReaderArg(exe, arg string) Output {
	candidates := []string{arg}
	if strings.HasPrefix(arg, "-") {
		if idx := strings.IndexAny(arg, "=:"); idx > 0 && idx+1 < len(arg) {
			candidates = append(candidates, arg[idx+1:])
		}
	}
	for _, cand := range candidates {
		if kind, base, denied := classifySensitivePath(cand); denied {
			return Output{
				Decision: DecisionDeny,
				Reason: fmt.Sprintf(
					"Blocked '%s' reading sensitive %s file %q to prevent plaintext secret exposure. Use agy-1pass ('authenticated_http' or 'run_with_secrets') or '1password-mcp' instead.",
					exe, kindLabel(kind), base,
				),
			}
		}
	}
	return Output{}
}

func denyPath(kind, base string) Output {
	if kind == "env" {
		return Output{
			Decision: DecisionDeny,
			Reason: fmt.Sprintf(
				"Blocked reading environment file %q to prevent plaintext secret exposure. Use agy-1pass ('authenticated_http' or 'run_with_secrets') or '1password-mcp' instead; safe templates (.env.example, .env.sample, .env.template, .env.op, .env.dist) are permitted.",
				base,
			),
		}
	}
	return Output{
		Decision: DecisionDeny,
		Reason: fmt.Sprintf(
			"Blocked reading private key or credential file %q to prevent secret exposure. Use agy-1pass ('authenticated_http' or 'run_with_secrets') or '1password-mcp' instead.",
			base,
		),
	}
}

func kindLabel(kind string) string {
	switch kind {
	case "env":
		return "environment"
	case "key":
		return "private key"
	default:
		return "credential"
	}
}

func classifySensitivePath(rawPath string) (kind string, base string, denied bool) {
	base = extractBaseName(rawPath)
	if base == "" {
		return "", "", false
	}
	lower := strings.ToLower(base)

	if lower == ".env" || strings.HasPrefix(lower, ".env.") || lower == ".env*" || lower == ".env?" {
		if safeEnvTemplates[lower] {
			return "", base, false
		}
		return "env", base, true
	}

	for _, ext := range deniedExtensions {
		if strings.HasSuffix(lower, ext) {
			return "key", base, true
		}
	}

	if deniedExactNames[lower] {
		return "credential", base, true
	}

	if (strings.HasPrefix(lower, "service-account") || strings.HasPrefix(lower, "service_account")) &&
		strings.HasSuffix(lower, ".json") {
		return "credential", base, true
	}

	return "", base, false
}

func extractBaseName(rawPath string) string {
	p := strings.TrimSpace(rawPath)
	p = strings.Trim(p, `"'`)
	p = strings.TrimSpace(p)
	p = strings.ReplaceAll(p, `\`, `/`)
	p = strings.TrimRight(p, `/`)
	if p == "" {
		return ""
	}
	if idx := strings.LastIndexByte(p, '/'); idx >= 0 {
		p = p[idx+1:]
	}
	return p
}

func normalizeExeName(raw string) string {
	base := strings.ToLower(extractBaseName(raw))
	for _, ext := range []string{".exe", ".cmd", ".bat"} {
		if strings.HasSuffix(base, ext) {
			base = strings.TrimSuffix(base, ext)
			break
		}
	}
	return base
}

func unwrapLeadingPrefixes(tokens []string) []string {
	for len(tokens) > 0 {
		first := tokens[0]
		// Skip POSIX-style leading env assignments like FOO=bar.
		if isEnvAssignment(first) && len(tokens) > 1 {
			tokens = tokens[1:]
			continue
		}

		exe := normalizeExeName(first)
		switch exe {
		case "sudo", "command", "exec", "nohup", "time", "call":
			if len(tokens) == 1 {
				return tokens
			}
			i := 1
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				i++
			}
			if i < len(tokens) {
				tokens = tokens[i:]
				continue
			}
			return tokens
		case "env":
			if len(tokens) == 1 {
				return tokens
			}
			i := 1
			for i < len(tokens) {
				if tokens[i] == "-u" && i+1 < len(tokens) {
					i += 2
					continue
				}
				if strings.HasPrefix(tokens[i], "-") || isEnvAssignment(tokens[i]) {
					i++
					continue
				}
				break
			}
			if i < len(tokens) {
				tokens = tokens[i:]
				continue
			}
			return tokens
		default:
			return tokens
		}
	}
	return tokens
}

func isEnvAssignment(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	name := tok[:eq]
	if strings.ContainsAny(name, `/\:`) {
		return false
	}
	for i, r := range name {
		if i == 0 {
			if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_') {
				return false
			}
		} else {
			if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_') {
				return false
			}
		}
	}
	return true
}

func extractNestedShellCommand(exe string, args []string) (string, bool) {
	switch exe {
	case "sh", "bash", "zsh", "dash", "fish", "ksh":
		for i := 0; i < len(args); i++ {
			low := strings.ToLower(args[i])
			if (low == "-c" || low == "-lc" || low == "-ec" || low == "-xc") && i+1 < len(args) {
				return args[i+1], true
			}
		}
	case "cmd":
		for i := 0; i < len(args); i++ {
			low := strings.ToLower(args[i])
			if (low == "/c" || low == "/k") && i+1 < len(args) {
				if i+2 == len(args) {
					return args[i+1], true
				}
				return strings.Join(args[i+1:], " "), true
			}
		}
	case "powershell", "pwsh":
		for i := 0; i < len(args); i++ {
			low := strings.ToLower(args[i])
			if (low == "-c" || low == "-command" || low == "-cmd") && i+1 < len(args) {
				if i+2 == len(args) {
					return args[i+1], true
				}
				return strings.Join(args[i+1:], " "), true
			}
		}
	}
	return "", false
}

func extractStringArgs(args map[string]any, allowedKeys map[string]bool) []string {
	if len(args) == 0 {
		return nil
	}
	keys := make([]string, 0, len(args))
	for k := range args {
		if allowedKeys[strings.ToLower(k)] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)

	values := make([]string, 0, len(keys))
	for _, k := range keys {
		if s, ok := args[k].(string); ok && strings.TrimSpace(s) != "" {
			values = append(values, s)
		}
	}
	return values
}

// splitCommandSegments splits a shell command line into command segments and
// extracts embedded $(...) / `...` subshell expressions for recursive inspection.
func splitCommandSegments(cmdLine string) ([][]string, []string) {
	var segments [][]string
	var curSeg []string
	var curTok strings.Builder
	var subshells []string

	flushToken := func() {
		if curTok.Len() > 0 {
			curSeg = append(curSeg, curTok.String())
			curTok.Reset()
		}
	}
	flushSegment := func() {
		flushToken()
		if len(curSeg) > 0 {
			segments = append(segments, curSeg)
			curSeg = nil
		}
	}

	inSingle := false
	inDouble := false

	for i := 0; i < len(cmdLine); i++ {
		ch := cmdLine[i]

		if inSingle {
			if ch == '\'' {
				inSingle = false
			} else {
				curTok.WriteByte(ch)
			}
			continue
		}

		// Extract $(...) subshell expressions outside single quotes (including inside double quotes).
		if ch == '$' && i+1 < len(cmdLine) && cmdLine[i+1] == '(' {
			if inner, endIdx, ok := extractBalancedParens(cmdLine, i+1); ok {
				if strings.TrimSpace(inner) != "" {
					subshells = append(subshells, inner)
				}
				curTok.WriteString(cmdLine[i : endIdx+1])
				i = endIdx
				continue
			}
		}

		// Extract backtick subshells `...` outside single quotes when paired on the line.
		if ch == '`' {
			if endIdx := strings.IndexByte(cmdLine[i+1:], '`'); endIdx >= 0 {
				inner := cmdLine[i+1 : i+1+endIdx]
				if strings.TrimSpace(inner) != "" {
					subshells = append(subshells, inner)
				}
				curTok.WriteString(cmdLine[i : i+2+endIdx])
				i = i + 1 + endIdx
				continue
			}
		}

		if inDouble {
			if ch == '\\' && i+1 < len(cmdLine) && cmdLine[i+1] == '"' {
				curTok.WriteByte('"')
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			} else {
				curTok.WriteByte(ch)
			}
			continue
		}

		switch ch {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case ' ', '\t':
			flushToken()
		case ';', '\n', '\r', '|', '&', '(', ')':
			flushSegment()
		case '<', '>':
			flushToken()
		default:
			curTok.WriteByte(ch)
		}
	}

	flushSegment()
	return segments, subshells
}

func extractBalancedParens(s string, openIdx int) (string, int, bool) {
	depth := 0
	inSingle := false
	inDouble := false
	for i := openIdx; i < len(s); i++ {
		ch := s[i]
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < len(s) && s[i+1] == '"' {
				i++
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[openIdx+1 : i], i, true
			}
		}
	}
	return "", 0, false
}
