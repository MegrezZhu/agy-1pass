package hook

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestEvaluateFileRead(t *testing.T) {
	tests := []struct {
		name     string
		toolName string
		args     map[string]any
		wantDec  string
	}{
		// Denied .env variants
		{name: "read_file .env", toolName: "read_file", args: map[string]any{"Path": ".env"}, wantDec: DecisionDeny},
		{name: "read_file unix path .env", toolName: "read_file", args: map[string]any{"Path": "/workspace/app/.env"}, wantDec: DecisionDeny},
		{name: "read_file windows path .env.local", toolName: "read_file", args: map[string]any{"Path": `E:\dev\app\.env.local`}, wantDec: DecisionDeny},
		{name: "view_file AbsolutePath .env.production", toolName: "view_file", args: map[string]any{"AbsolutePath": `C:\proj\.env.production`}, wantDec: DecisionDeny},
		{name: "lowercase path .env.development", toolName: "read_file", args: map[string]any{"path": ".env.development"}, wantDec: DecisionDeny},
		{name: "uppercase .ENV", toolName: "read_file", args: map[string]any{"Path": `E:\dev\.ENV`}, wantDec: DecisionDeny},
		{name: "mixed case .Env.Staging", toolName: "view_file", args: map[string]any{"absolutePath": "/app/.Env.Staging"}, wantDec: DecisionDeny},

		// Allowed safe .env templates
		{name: "allow .env.example", toolName: "read_file", args: map[string]any{"Path": `E:\dev\app\.env.example`}, wantDec: DecisionAllow},
		{name: "allow .env.sample", toolName: "read_file", args: map[string]any{"Path": "/app/.env.sample"}, wantDec: DecisionAllow},
		{name: "allow .env.template", toolName: "view_file", args: map[string]any{"AbsolutePath": ".env.template"}, wantDec: DecisionAllow},
		{name: "allow .env.op", toolName: "read_file", args: map[string]any{"Path": `E:\dev\app\.env.op`}, wantDec: DecisionAllow},
		{name: "allow .env.dist", toolName: "read_file", args: map[string]any{"Path": ".env.dist"}, wantDec: DecisionAllow},

		// Denied private keys and credential files
		{name: "deny pem", toolName: "read_file", args: map[string]any{"Path": "/etc/ssl/server.pem"}, wantDec: DecisionDeny},
		{name: "deny key", toolName: "read_file", args: map[string]any{"Path": `C:\certs\private.key`}, wantDec: DecisionDeny},
		{name: "deny p12", toolName: "read_file", args: map[string]any{"Path": "keystore.p12"}, wantDec: DecisionDeny},
		{name: "deny pfx", toolName: "view_file", args: map[string]any{"AbsolutePath": `C:\certs\cert.pfx`}, wantDec: DecisionDeny},
		{name: "deny id_rsa", toolName: "read_file", args: map[string]any{"Path": `C:\Users\alice\.ssh\id_rsa`}, wantDec: DecisionDeny},
		{name: "deny id_ed25519", toolName: "read_file", args: map[string]any{"Path": "/home/alice/.ssh/id_ed25519"}, wantDec: DecisionDeny},
		{name: "deny id_ecdsa", toolName: "read_file", args: map[string]any{"Path": "/home/alice/.ssh/id_ecdsa"}, wantDec: DecisionDeny},
		{name: "deny .git-credentials", toolName: "read_file", args: map[string]any{"Path": `C:\Users\alice\.git-credentials`}, wantDec: DecisionDeny},
		{name: "deny .netrc", toolName: "read_file", args: map[string]any{"Path": "/home/alice/.netrc"}, wantDec: DecisionDeny},
		{name: "deny _netrc", toolName: "read_file", args: map[string]any{"Path": `C:\Users\alice\_netrc`}, wantDec: DecisionDeny},
		{name: "deny .npmrc", toolName: "read_file", args: map[string]any{"Path": `E:\proj\.npmrc`}, wantDec: DecisionDeny},
		{name: "deny .pypirc", toolName: "read_file", args: map[string]any{"Path": "/home/alice/.pypirc"}, wantDec: DecisionDeny},
		{name: "deny credentials.json", toolName: "read_file", args: map[string]any{"Path": `E:\proj\credentials.json`}, wantDec: DecisionDeny},
		{name: "deny service-account.json", toolName: "read_file", args: map[string]any{"Path": "service-account.json"}, wantDec: DecisionDeny},
		{name: "deny service-account-prod.json", toolName: "read_file", args: map[string]any{"Path": "/secrets/service-account-prod.json"}, wantDec: DecisionDeny},
		{name: "deny service-account.enc", toolName: "read_file", args: map[string]any{"Path": `C:\Users\alice\.gemini\antigravity\plugin_data\agy-1pass\service-account.enc`}, wantDec: DecisionDeny},
		{name: "deny view_file service-account.enc", toolName: "view_file", args: map[string]any{"AbsolutePath": "/home/alice/.gemini/antigravity/plugin_data/agy-1pass/service-account.enc"}, wantDec: DecisionDeny},

		// Allowed normal & public key files
		{name: "allow id_rsa.pub", toolName: "read_file", args: map[string]any{"Path": "/home/alice/.ssh/id_rsa.pub"}, wantDec: DecisionAllow},
		{name: "allow id_ed25519.pub", toolName: "read_file", args: map[string]any{"Path": `C:\Users\alice\.ssh\id_ed25519.pub`}, wantDec: DecisionAllow},
		{name: "allow README.md", toolName: "read_file", args: map[string]any{"Path": `E:\dev\agy-1pass\README.md`}, wantDec: DecisionAllow},
		{name: "allow agy-1pass.json", toolName: "read_file", args: map[string]any{"Path": `E:\dev\agy-1pass\agy-1pass.json`}, wantDec: DecisionAllow},
		{name: "allow config.env.go", toolName: "read_file", args: map[string]any{"Path": `E:\dev\agy-1pass\config.env.go`}, wantDec: DecisionAllow},
		{name: "allow with extra non-string args", toolName: "read_file", args: map[string]any{"Path": "main.go", "StartLine": 1, "EndLine": 50}, wantDec: DecisionAllow},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := Evaluate(Input{
				ToolCall: &ToolCall{
					Name: tc.toolName,
					Args: tc.args,
				},
			})
			if out.Decision != tc.wantDec {
				t.Fatalf("Evaluate(%s, %v) decision = %q, want %q (reason: %q)", tc.toolName, tc.args, out.Decision, tc.wantDec, out.Reason)
			}
			if tc.wantDec == DecisionDeny {
				if out.Reason == "" {
					t.Fatalf("expected non-empty reason for deny")
				}
				if !strings.Contains(out.Reason, "agy-1pass") || !strings.Contains(out.Reason, "1password-mcp") {
					t.Fatalf("deny reason should instruct using agy-1pass or 1password-mcp, got: %q", out.Reason)
				}
			}
		})
	}
}

func TestEvaluateRunCommand(t *testing.T) {
	tests := []struct {
		name    string
		argKey  string
		cmdLine string
		wantDec string
	}{
		// Denied 1Password extraction and unmasking
		{name: "op read", argKey: "CommandLine", cmdLine: `op read "op://Dev/OpenAI/credential"`, wantDec: DecisionDeny},
		{name: "op.exe read", argKey: "CommandLine", cmdLine: `op.exe read op://Dev/OpenAI/credential`, wantDec: DecisionDeny},
		{name: "full path op.exe with account flag read", argKey: "CommandLine", cmdLine: `& "C:\Program Files\1Password CLI\op.exe" --account my.1password.com read op://Dev/OpenAI/credential`, wantDec: DecisionDeny},
		{name: "op item get", argKey: "CommandLine", cmdLine: `op item get "OpenAI API Key"`, wantDec: DecisionDeny},
		{name: "op.exe item get with vault", argKey: "CommandLine", cmdLine: `op.exe --account my.1password.com item --vault Dev get Stripe`, wantDec: DecisionDeny},
		{name: "flag --reveal", argKey: "CommandLine", cmdLine: `op item get "API Key" --reveal`, wantDec: DecisionDeny},
		{name: "flag --reveal standalone", argKey: "command", cmdLine: `some-tool --reveal`, wantDec: DecisionDeny},
		{name: "flag --no-masking beats op run", argKey: "CommandLine", cmdLine: `op run --no-masking -- npm test`, wantDec: DecisionDeny},
		{name: "OP_RUN_NO_MASKING unix beats op run", argKey: "CommandLine", cmdLine: `OP_RUN_NO_MASKING=1 op run -- npm test`, wantDec: DecisionDeny},
		{name: "OP_RUN_NO_MASKING powershell", argKey: "CommandLine", cmdLine: `$env:OP_RUN_NO_MASKING = "1"; op.exe run -- go test`, wantDec: DecisionDeny},
		{name: "subshell op read inside double quotes", argKey: "CommandLine", cmdLine: `curl -H "Authorization: Bearer $(op read op://Dev/Key/cred)" https://api.example.com`, wantDec: DecisionDeny},
		{name: "backtick op read", argKey: "CommandLine", cmdLine: "echo `op read op://Dev/Key/cred`", wantDec: DecisionDeny},
		{name: "chained op run then op read denies", argKey: "CommandLine", cmdLine: `op run -- go test && op read op://Dev/Key/cred`, wantDec: DecisionDeny},
		{name: "op run wrapping cat .env denies", argKey: "CommandLine", cmdLine: `op run -- cat .env`, wantDec: DecisionDeny},

		// Denied shell reading of .env and secret files
		{name: "cat .env", argKey: "CommandLine", cmdLine: `cat .env`, wantDec: DecisionDeny},
		{name: "cat ./.env.local", argKey: "CommandLine", cmdLine: `cat ./.env.local`, wantDec: DecisionDeny},
		{name: "cat redirected .env", argKey: "CommandLine", cmdLine: `cat<.env`, wantDec: DecisionDeny},
		{name: "head .env", argKey: "CommandLine", cmdLine: `head -n 20 .env`, wantDec: DecisionDeny},
		{name: "tail .env.production", argKey: "CommandLine", cmdLine: `tail -f .env.production`, wantDec: DecisionDeny},
		{name: "type .env", argKey: "CommandLine", cmdLine: `type .env`, wantDec: DecisionDeny},
		{name: "Get-Content .env", argKey: "CommandLine", cmdLine: `Get-Content .env`, wantDec: DecisionDeny},
		{name: "Get-Content -Path windows .env.local", argKey: "CommandLine", cmdLine: `Get-Content -Path "E:\dev\app\.env.local"`, wantDec: DecisionDeny},
		{name: "Get-Content -Path:.env", argKey: "CommandLine", cmdLine: `Get-Content -Path:.env`, wantDec: DecisionDeny},
		{name: "gc .env", argKey: "CommandLine", cmdLine: `gc .env`, wantDec: DecisionDeny},
		{name: "more .env", argKey: "CommandLine", cmdLine: `more .env`, wantDec: DecisionDeny},
		{name: "less .env", argKey: "CommandLine", cmdLine: `less .env`, wantDec: DecisionDeny},
		{name: "bash -c cat .env", argKey: "CommandLine", cmdLine: `bash -c "cat .env"`, wantDec: DecisionDeny},
		{name: "cmd /c type .env", argKey: "CommandLine", cmdLine: `cmd /c type .env`, wantDec: DecisionDeny},
		{name: "powershell -Command Get-Content .env", argKey: "CommandLine", cmdLine: `powershell -Command "Get-Content .env"`, wantDec: DecisionDeny},
		{name: "cat id_rsa", argKey: "CommandLine", cmdLine: `cat ~/.ssh/id_rsa`, wantDec: DecisionDeny},
		{name: "cat service-account.enc", argKey: "CommandLine", cmdLine: `cat ~/.gemini/antigravity/plugin_data/agy-1pass/service-account.enc`, wantDec: DecisionDeny},
		{name: "Get-Content service-account.enc", argKey: "CommandLine", cmdLine: `Get-Content C:\Users\alice\.gemini\antigravity\plugin_data\agy-1pass\service-account.enc`, wantDec: DecisionDeny},

		// Force ask on op run / op inject
		{name: "op run force_ask", argKey: "CommandLine", cmdLine: `op run -- npm test`, wantDec: DecisionForceAsk},
		{name: "op.exe run with env-file force_ask", argKey: "CommandLine", cmdLine: `op.exe run --env-file=.env.op -- go test ./...`, wantDec: DecisionForceAsk},
		{name: "op --account run force_ask", argKey: "CommandLine", cmdLine: `op --account my.1password.com run -- pytest`, wantDec: DecisionForceAsk},
		{name: "op inject force_ask", argKey: "CommandLine", cmdLine: `op inject -i config.tpl -o config.yml`, wantDec: DecisionForceAsk},
		{name: "op.exe inject force_ask", argKey: "CommandLine", cmdLine: `op.exe inject --in-file config.tpl`, wantDec: DecisionForceAsk},

		// Allowed safe commands and safe .env templates
		{name: "git status", argKey: "CommandLine", cmdLine: `git status`, wantDec: DecisionAllow},
		{name: "go test", argKey: "CommandLine", cmdLine: `go test -v ./...`, wantDec: DecisionAllow},
		{name: "cat .env.example", argKey: "CommandLine", cmdLine: `cat .env.example`, wantDec: DecisionAllow},
		{name: "cat .env.sample", argKey: "CommandLine", cmdLine: `cat .env.sample`, wantDec: DecisionAllow},
		{name: "cat .env.template", argKey: "CommandLine", cmdLine: `cat .env.template`, wantDec: DecisionAllow},
		{name: "cat .env.op", argKey: "CommandLine", cmdLine: `cat .env.op`, wantDec: DecisionAllow},
		{name: "Get-Content .env.example", argKey: "CommandLine", cmdLine: `Get-Content .env.example`, wantDec: DecisionAllow},
		{name: "Get-Content .env.op", argKey: "CommandLine", cmdLine: `Get-Content E:\dev\app\.env.op`, wantDec: DecisionAllow},
		{name: "type .env.dist", argKey: "CommandLine", cmdLine: `type .env.dist`, wantDec: DecisionAllow},
		{name: "git commit mentioning op read", argKey: "CommandLine", cmdLine: `git commit -m "stop reading .env and never pass --reveal"`, wantDec: DecisionAllow},
		{name: "git gc is not PowerShell gc", argKey: "CommandLine", cmdLine: `git gc`, wantDec: DecisionAllow},
		{name: "op version allowed", argKey: "CommandLine", cmdLine: `op --version`, wantDec: DecisionAllow},
		{name: "agy-1pass doctor", argKey: "CommandLine", cmdLine: `agy-1pass doctor`, wantDec: DecisionAllow},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := Evaluate(Input{
				ToolCall: &ToolCall{
					Name: "run_command",
					Args: map[string]any{
						tc.argKey: tc.cmdLine,
					},
				},
			})
			if out.Decision != tc.wantDec {
				t.Fatalf("Evaluate(run_command, %q) decision = %q, want %q (reason: %q)", tc.cmdLine, out.Decision, tc.wantDec, out.Reason)
			}
			if (tc.wantDec == DecisionDeny || tc.wantDec == DecisionForceAsk) && out.Reason == "" {
				t.Fatalf("expected non-empty reason for decision %q", tc.wantDec)
			}
		})
	}
}

func TestEvaluateOtherToolsAndNilToolCall(t *testing.T) {
	if out := Evaluate(Input{}); out.Decision != DecisionAllow {
		t.Fatalf("expected %q decision for nil toolCall, got %+v", DecisionAllow, out)
	}
	if out := Evaluate(Input{
		ToolCall: &ToolCall{
			Name: "authenticated_http",
			Args: map[string]any{"url": "https://api.openai.com/v1/models"},
		},
	}); out.Decision != DecisionAllow {
		t.Fatalf("expected %q decision for unrelated tool, got %+v", DecisionAllow, out)
	}
}

func TestRunProtoJSONContract(t *testing.T) {
	const wantAllowJSON = "{\"decision\":\"allow\"}\n"

	t.Run("empty stdin emits allow decision", func(t *testing.T) {
		var stdout bytes.Buffer
		if err := Run(strings.NewReader(""), &stdout); err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if got := stdout.String(); got != wantAllowJSON {
			t.Fatalf("stdout = %q, want %q", got, wantAllowJSON)
		}
	})

	t.Run("whitespace stdin emits allow decision", func(t *testing.T) {
		var stdout bytes.Buffer
		if err := Run(strings.NewReader("   \r\n\t  "), &stdout); err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if got := stdout.String(); got != wantAllowJSON {
			t.Fatalf("stdout = %q, want %q", got, wantAllowJSON)
		}
	})

	t.Run("malformed stdin fails open with allow decision", func(t *testing.T) {
		var stdout bytes.Buffer
		if err := Run(strings.NewReader("{invalid json"), &stdout); err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if got := stdout.String(); got != wantAllowJSON {
			t.Fatalf("stdout = %q, want %q", got, wantAllowJSON)
		}
	})

	t.Run("full PreToolUse payload deny produces strict camelCase JSON", func(t *testing.T) {
		payload := `{
			"conversationId": "ec33ebf9-0cba-4100-8142-c61503f6c587",
			"workspacePaths": ["E:/dev/agy-1pass"],
			"hookEventName": "PreToolUse",
			"stepIdx": 7,
			"cwd": "E:/dev/agy-1pass",
			"toolCall": {
				"id": "toolu_01",
				"name": "read_file",
				"args": {
					"Path": "E:\\dev\\agy-1pass\\.env.local",
					"StartLine": 1
				}
			}
		}`
		var stdout bytes.Buffer
		if err := Run(strings.NewReader(payload), &stdout); err != nil {
			t.Fatalf("Run failed: %v", err)
		}

		raw := stdout.String()
		if !strings.HasSuffix(raw, "\n") {
			t.Fatalf("expected trailing newline, got %q", raw)
		}

		var obj map[string]any
		if err := json.Unmarshal([]byte(raw), &obj); err != nil {
			t.Fatalf("invalid JSON output %q: %v", raw, err)
		}
		if obj["decision"] != DecisionDeny {
			t.Fatalf("decision = %v, want %q", obj["decision"], DecisionDeny)
		}
		if _, ok := obj["reason"].(string); !ok || obj["reason"] == "" {
			t.Fatalf("expected non-empty string reason, got %v", obj["reason"])
		}
		for k := range obj {
			if k != "decision" && k != "reason" && k != "permissionOverrides" && k != "overwrite" {
				t.Fatalf("unexpected non-schema top-level key %q in %q", k, raw)
			}
		}
	})

	t.Run("safe read_file payload emits allow decision", func(t *testing.T) {
		payload := `{
			"hookEventName": "PreToolUse",
			"stepIdx": 12,
			"toolCall": {
				"id": "toolu_01b",
				"name": "read_file",
				"args": {
					"Path": "E:\\dev\\agy-1pass\\internal\\hook\\hook.go"
				}
			}
		}`
		var stdout bytes.Buffer
		if err := Run(strings.NewReader(payload), &stdout); err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if got := stdout.String(); got != wantAllowJSON {
			t.Fatalf("stdout = %q, want %q", got, wantAllowJSON)
		}
	})

	t.Run("safe run_command payload emits allow decision", func(t *testing.T) {
		payload := `{
			"hookEventName": "PreToolUse",
			"stepIdx": 19,
			"toolCall": {
				"id": "toolu_02",
				"name": "run_command",
				"args": {
					"CommandLine": "go test ./...",
					"WaitMsBeforeAsync": 5000
				}
			}
		}`
		var stdout bytes.Buffer
		if err := Run(strings.NewReader(payload), &stdout); err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if got := stdout.String(); got != wantAllowJSON {
			t.Fatalf("stdout = %q, want %q", got, wantAllowJSON)
		}
	})

	t.Run("op run payload emits force_ask", func(t *testing.T) {
		payload := `{
			"hookEventName": "PreToolUse",
			"toolCall": {
				"id": "toolu_03",
				"name": "run_command",
				"args": {
					"CommandLine": "op run --env-file=.env.op -- npm test"
				}
			}
		}`
		var stdout bytes.Buffer
		if err := Run(strings.NewReader(payload), &stdout); err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		var out Output
		if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
			t.Fatalf("invalid JSON output: %v", err)
		}
		if out.Decision != DecisionForceAsk {
			t.Fatalf("decision = %q, want %q", out.Decision, DecisionForceAsk)
		}
	})
}
