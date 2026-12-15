package mcpserver

import (
	"context"
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"agy-1pass/internal/opclient"
	"agy-1pass/internal/policy"
	"agy-1pass/internal/sshagent"
	"agy-1pass/internal/tokenstore"
)

const (
	// StatusUIResourceURI is the SEP-1865 MCP App UI resource for setup_status.
	StatusUIResourceURI = "ui://agy-1pass/status.html"
	// StatusUIMIMEType is the required MIME type for Antigravity MCP Apps.
	StatusUIMIMEType = "text/html;profile=mcp-app"
)

//go:embed ui/status.html
var statusAppHTML string

// SetupStatusInput is the input schema for the read-only setup_status tool.
// Every argument is optional so Antigravity global entrypoint launches with `{}`
// render a sensible default view immediately.
type SetupStatusInput struct {
	ProjectDir string `json:"project_dir,omitempty" jsonschema:"Optional workspace directory to inspect effective policy, agy-1pass.json, and SSH public-key cache status."`
}

// SetupStatusCheck represents one read-only diagnostic check item.
type SetupStatusCheck struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Status string `json:"status"` // "pass" | "warn" | "action"
	Detail string `json:"detail"`
}

// SetupStatusOutput holds strictly non-secret local diagnostic metadata for the
// inline setup card and CLI/IDE text fallback.
// SECURITY INVARIANT: Never contains secret values, token values, or token prefixes.
type SetupStatusOutput struct {
	Version                  string             `json:"version"`
	OSArch                   string             `json:"os_arch"`
	PolicyPath               string             `json:"policy_path"`
	PolicySource             string             `json:"policy_source"`
	PolicyExists             bool               `json:"policy_exists"`
	OnePasswordMCPFound      bool               `json:"onepassword_mcp_found"`
	SDKIPCFound              bool               `json:"sdk_ipc_found"`
	AuthMode                 string             `json:"auth_mode"`
	EffectiveAuthBackend     string             `json:"effective_auth_backend"`
	ServiceAccountConfigured bool               `json:"service_account_configured"`
	ServiceAccountSource     string             `json:"service_account_source"`
	DesktopAccountSet        bool               `json:"desktop_account_set"`
	ProjectDir               string             `json:"project_dir,omitempty"`
	MatchedWorkspace         string             `json:"matched_workspace,omitempty"`
	GlobalVaultCount         int                `json:"global_vault_count"`
	GlobalEnvCount           int                `json:"global_env_count"`
	GlobalHostRuleCount      int                `json:"global_host_rule_count"`
	EffectiveVaultCount      int                `json:"effective_vault_count"`
	EffectiveEnvCount        int                `json:"effective_env_count"`
	EffectiveHostRuleCount   int                `json:"effective_host_rule_count"`
	ManifestFound            bool               `json:"manifest_found"`
	ManifestSecretCount      int                `json:"manifest_secret_count"`
	SSHCacheExists           bool               `json:"ssh_cache_exists"`
	SSHCachedKeyCount        int                `json:"ssh_cached_key_count"`
	SSHCacheUpdatedAt        string             `json:"ssh_cache_updated_at,omitempty"`
	SSHCacheAge              string             `json:"ssh_cache_age,omitempty"`
	SSHCacheStale            bool               `json:"ssh_cache_stale"`
	SSHCachedKeys            []string           `json:"ssh_cached_keys,omitempty"`
	RecommendedInitCommand   string             `json:"recommended_init_command"`
	Checks                   []SetupStatusCheck `json:"checks"`
}

func (b *Broker) registerStatusApp(s *mcp.Server) {
	// Register the single-file embedded MCP App UI resource.
	s.AddResource(&mcp.Resource{
		URI:         StatusUIResourceURI,
		Name:        "1Password Setup & Status UI",
		Title:       "1Password Setup & Status",
		Description: "Read-only interactive status and setup checklist card for agy-1pass (zero policy-write or secret-returning calls).",
		MIMEType:    StatusUIMIMEType,
		Size:        int64(len(statusAppHTML)),
		Meta: mcp.Meta{
			"ui": map[string]any{
				"prefersBorder": false,
			},
		},
	}, func(_ context.Context, _ *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{
				{
					URI:      StatusUIResourceURI,
					MIMEType: StatusUIMIMEType,
					Text:     statusAppHTML,
					Meta: mcp.Meta{
						"ui": map[string]any{
							"prefersBorder": false,
						},
					},
				},
			},
		}, nil
	})

	// Register read-only setup_status tool pointing at ui://agy-1pass/status.html
	// (renders inline in chat AND openable from the sidebar global entrypoint).
	mcp.AddTool(s, &mcp.Tool{
		Name:        "setup_status",
		Title:       "1Password Setup & Status",
		Description: "Inspect local agy-1pass setup health, policy.json, auth backend readiness, project manifest, and SSH key cache (100% read-only; never mutates policy or returns secrets). Renders an interactive inline status card in Antigravity App.",
		Meta: mcp.Meta{
			"ui": map[string]any{
				"resourceUri": StatusUIResourceURI,
			},
			"com.google.antigravity/ui": map[string]any{
				"entrypoints": []map[string]any{
					{
						"type":  "global",
						"title": "1Password Setup & Status",
					},
				},
			},
		},
		Annotations: &mcp.ToolAnnotations{
			Title:          "1Password Setup & Status",
			ReadOnlyHint:   true,
			IdempotentHint: true,
			OpenWorldHint:  boolPtr(false),
		},
	}, b.handleSetupStatus)
}

func (b *Broker) handleSetupStatus(ctx context.Context, req *mcp.CallToolRequest, input SetupStatusInput) (*mcp.CallToolResult, SetupStatusOutput, error) {
	// Strictly read-only: validate project_dir against host MCP roots if advertised,
	// load base + effective policy, inspect local file/env presence only (zero 1Password SDK calls).
	basePol, err := b.loadPolicy()
	if err != nil {
		return nil, SetupStatusOutput{}, err
	}

	effPol, targetDir, matchedWS, err := b.resolveEffectivePolicy(ctx, req, input.ProjectDir, "")
	if err != nil {
		return nil, SetupStatusOutput{}, err
	}

	policyExists := regularFileExists(b.policyPath)
	_, mcpErr := exec.LookPath("1password-mcp")
	onePasswordMCPFound := mcpErr == nil
	ipcPath, _ := opclient.FindDesktopIPCLibrary()
	sdkIPCFound := ipcPath != ""

	envelopeExists := tokenstore.New(b.policyPath, nil).Exists()
	authStatus := opclient.InspectAuthStatus(basePol, envelopeExists, os.Getenv)

	manifestFound := false
	manifestSecretCount := 0
	manifestErrDetail := ""
	if targetDir != "" {
		manifestFound = regularFileExists(filepath.Join(targetDir, "agy-1pass.json")) ||
			regularFileExists(filepath.Join(targetDir, "agy-1pass.local.json"))
		if manifestFound {
			if manifest, mErr := policy.LoadManifest(targetDir); mErr == nil && manifest != nil {
				manifestSecretCount = len(manifest.Secrets)
			} else if mErr != nil {
				manifestErrDetail = mErr.Error()
			}
		}
	}

	sshCacheExists := false
	sshCachedKeyCount := 0
	sshCacheUpdatedAt := ""
	sshCacheAge := ""
	sshCacheStale := false
	var sshCachedKeys []string
	if info, cErr := sshagent.CacheInfo(b.policyPath, effPol); cErr == nil && info != nil {
		sshCacheExists = info.Exists
		sshCachedKeyCount = len(info.Entries)
		sshCacheStale = info.Stale
		if info.Exists && !info.UpdatedAt.IsZero() {
			sshCacheUpdatedAt = info.UpdatedAt.UTC().Format(time.RFC3339)
			sshCacheAge = sshagent.FormatAge(info.Age)
		}
		if len(info.Entries) > 0 {
			sshCachedKeys = make([]string, 0, len(info.Entries))
			for _, e := range info.Entries {
				title := strings.TrimSpace(e.ItemTitle)
				if title == "" {
					title = e.ItemID
				}
				if vt := strings.TrimSpace(e.VaultTitle); vt != "" {
					sshCachedKeys = append(sshCachedKeys, fmt.Sprintf("%s (%s)", title, vt))
				} else {
					sshCachedKeys = append(sshCachedKeys, title)
				}
			}
		}
	}

	recommendedCmd := "agy-1pass init"
	if targetDir != "" {
		recommendedCmd = fmt.Sprintf("agy-1pass init --workspace %s", quoteShellPath(targetDir))
	}

	checks := make([]SetupStatusCheck, 0, 6)

	// 1. Policy file
	if policyExists {
		checks = append(checks, SetupStatusCheck{
			ID:     "policy",
			Label:  "Local policy.json",
			Status: "pass",
			Detail: fmt.Sprintf("Loaded valid policy at %s", b.policyPath),
		})
	} else {
		checks = append(checks, SetupStatusCheck{
			ID:     "policy",
			Label:  "Local policy.json",
			Status: "action",
			Detail: fmt.Sprintf("Not initialized yet (default-deny). Run `%s` in your terminal.", recommendedCmd),
		})
	}

	// 2. Authentication readiness
	if authStatus.EffectiveBackend == "service-account" || authStatus.EffectiveBackend == "desktop" {
		authDetail := fmt.Sprintf("Effective backend: %s (mode: %s; service-account: %s)", authStatus.EffectiveBackend, authStatus.AuthMode, authStatus.ServiceAccountSource)
		if authStatus.EffectiveBackend == "desktop" && !sdkIPCFound {
			checks = append(checks, SetupStatusCheck{
				ID:     "auth",
				Label:  "1Password authentication",
				Status: "action",
				Detail: authDetail + " — Desktop SDK IPC library not found; enable 1Password Desktop > Settings > Developer > Integrate with other apps.",
			})
		} else {
			checks = append(checks, SetupStatusCheck{
				ID:     "auth",
				Label:  "1Password authentication",
				Status: "pass",
				Detail: authDetail,
			})
		}
	} else {
		checks = append(checks, SetupStatusCheck{
			ID:     "auth",
			Label:  "1Password authentication",
			Status: "action",
			Detail: fmt.Sprintf("Not configured (mode: %s). Run `%s` to configure Desktop App or Service Account auth.", authStatus.AuthMode, recommendedCmd),
		})
	}

	// 3. Allowlisted vaults / Environments
	if len(effPol.AllowedVaults) > 0 || len(effPol.AllowedEnvironments) > 0 {
		scopeLabel := "global"
		if matchedWS != "" {
			scopeLabel = "global + workspace " + matchedWS
		}
		checks = append(checks, SetupStatusCheck{
			ID:     "allowlists",
			Label:  "Vault & Environment allowlists",
			Status: "pass",
			Detail: fmt.Sprintf(
				"%s, %s, %d host rule(s) in policy.json (%s; offline check).",
				formatPolicyRuleSummary(effPol.AllowedVaults, "vault"),
				formatPolicyRuleSummary(effPol.AllowedEnvironments, "Environment"),
				len(effPol.AllowedHosts),
				scopeLabel,
			),
		})
	} else {
		checks = append(checks, SetupStatusCheck{
			ID:     "allowlists",
			Label:  "Vault & Environment allowlists",
			Status: "action",
			Detail: fmt.Sprintf("Zero vaults and zero Environments allowlisted (default-deny). Run `%s` to pick vaults/Environments.", recommendedCmd),
		})
	}

	// 4. Official 1password-mcp (optional for Environments / Desktop auto-detect)
	if onePasswordMCPFound {
		checks = append(checks, SetupStatusCheck{
			ID:     "onepassword_mcp",
			Label:  "1password-mcp CLI",
			Status: "pass",
			Detail: "Found on PATH (ready for 1Password Environments and Desktop account auto-detect).",
		})
	} else {
		checks = append(checks, SetupStatusCheck{
			ID:     "onepassword_mcp",
			Label:  "1password-mcp CLI",
			Status: "warn",
			Detail: "Not found on PATH (optional for Service Account mode; enable 1Password Desktop > Settings > Developer > Integrate with MCP clients).",
		})
	}

	// 5. Project manifest (agy-1pass.json)
	if manifestFound && manifestErrDetail != "" {
		checks = append(checks, SetupStatusCheck{
			ID:     "manifest",
			Label:  "Project manifest (agy-1pass.json)",
			Status: "action",
			Detail: fmt.Sprintf("Found in %s but failed to parse: %s", targetDir, manifestErrDetail),
		})
	} else if manifestFound {
		checks = append(checks, SetupStatusCheck{
			ID:     "manifest",
			Label:  "Project manifest (agy-1pass.json)",
			Status: "pass",
			Detail: fmt.Sprintf("Found in %s with %d secret binding(s).", targetDir, manifestSecretCount),
		})
	} else {
		checks = append(checks, SetupStatusCheck{
			ID:     "manifest",
			Label:  "Project manifest (agy-1pass.json)",
			Status: "warn",
			Detail: "No agy-1pass.json in current workspace yet (optional — create one to map aliases like OPENAI_API_KEY to op:// refs).",
		})
	}

	// 6. Git SSH public-key cache
	if sshCacheExists && sshCachedKeyCount > 0 {
		ageNote := ""
		if sshCacheAge != "" {
			if sshCacheStale {
				ageNote = fmt.Sprintf(" (stale — updated %s)", sshCacheAge)
			} else {
				ageNote = fmt.Sprintf(" (updated %s)", sshCacheAge)
			}
		}
		keySummary := strings.Join(sshCachedKeys, ", ")
		if sshCacheStale {
			checks = append(checks, SetupStatusCheck{
				ID:     "ssh_cache",
				Label:  "Git SSH public-key cache",
				Status: "warn",
				Detail: fmt.Sprintf("%d allowlisted SSH public key(s) cached%s: %s. Auto-refreshes on next git push/commit or run `agy-1pass ssh refresh`.", sshCachedKeyCount, ageNote, keySummary),
			})
		} else {
			checks = append(checks, SetupStatusCheck{
				ID:     "ssh_cache",
				Label:  "Git SSH public-key cache",
				Status: "pass",
				Detail: fmt.Sprintf("%d allowlisted SSH public key(s) cached%s: %s.", sshCachedKeyCount, ageNote, keySummary),
			})
		}
	} else {
		checks = append(checks, SetupStatusCheck{
			ID:     "ssh_cache",
			Label:  "Git SSH public-key cache",
			Status: "warn",
			Detail: "Not cached yet (optional — run `agy-1pass ssh refresh` after allowlisting a vault with SSH keys).",
		})
	}

	out := SetupStatusOutput{
		Version:                  b.version,
		OSArch:                   runtime.GOOS + "/" + runtime.GOARCH,
		PolicyPath:               b.policyPath,
		PolicySource:             b.policySource,
		PolicyExists:             policyExists,
		OnePasswordMCPFound:      onePasswordMCPFound,
		SDKIPCFound:              sdkIPCFound,
		AuthMode:                 authStatus.AuthMode,
		EffectiveAuthBackend:     authStatus.EffectiveBackend,
		ServiceAccountConfigured: authStatus.ServiceAccountConfigured,
		ServiceAccountSource:     authStatus.ServiceAccountSource,
		DesktopAccountSet:        authStatus.DesktopConfigured,
		ProjectDir:               targetDir,
		MatchedWorkspace:         matchedWS,
		GlobalVaultCount:         len(basePol.AllowedVaults),
		GlobalEnvCount:           len(basePol.AllowedEnvironments),
		GlobalHostRuleCount:      len(basePol.AllowedHosts),
		EffectiveVaultCount:      len(effPol.AllowedVaults),
		EffectiveEnvCount:        len(effPol.AllowedEnvironments),
		EffectiveHostRuleCount:   len(effPol.AllowedHosts),
		ManifestFound:            manifestFound,
		ManifestSecretCount:      manifestSecretCount,
		SSHCacheExists:           sshCacheExists,
		SSHCachedKeyCount:        sshCachedKeyCount,
		SSHCacheUpdatedAt:        sshCacheUpdatedAt,
		SSHCacheAge:              sshCacheAge,
		SSHCacheStale:            sshCacheStale,
		SSHCachedKeys:            sshCachedKeys,
		RecommendedInitCommand:   recommendedCmd,
		Checks:                   checks,
	}

	// Provide crisp human-readable text content for CLI/IDE fallback while go-sdk
	// populates structuredContent from out for the inline MCP App card.
	var sb strings.Builder
	fmt.Fprintf(&sb, "agy-1pass %s (%s) — Setup Status (read-only)\n", out.Version, out.OSArch)
	fmt.Fprintf(&sb, "Policy: %s (%s, exists=%v)\n", out.PolicyPath, out.PolicySource, out.PolicyExists)
	fmt.Fprintf(&sb, "Auth: mode=%s, effective=%s, service-account=%s, desktop-set=%v\n",
		out.AuthMode, out.EffectiveAuthBackend, out.ServiceAccountSource, out.DesktopAccountSet)
	if out.MatchedWorkspace != "" {
		fmt.Fprintf(&sb, "Workspace matched: %s\n", out.MatchedWorkspace)
	}
	fmt.Fprintf(&sb, "Effective allowlists: %d vault(s), %d Environment(s), %d host rule(s)\n",
		out.EffectiveVaultCount, out.EffectiveEnvCount, out.EffectiveHostRuleCount)
	for _, c := range out.Checks {
		fmt.Fprintf(&sb, "- [%s] %s: %s\n", strings.ToUpper(c.Status), c.Label, c.Detail)
	}
	fmt.Fprintf(&sb, "Recommended setup command: %s\n", out.RecommendedInitCommand)

	return &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: sb.String()},
		},
	}, out, nil
}

func regularFileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// quoteShellPath wraps a path in double quotes without Go %q backslash doubling
// so Windows paths (E:\dev\agy-1pass) and UNC paths (\\wsl.localhost\...) copy-paste cleanly.
func quoteShellPath(p string) string {
	return `"` + strings.ReplaceAll(p, `"`, `\"`) + `"`
}

func formatPolicyRuleSummary(rules []string, noun string) string {
	if len(rules) == 0 {
		return fmt.Sprintf("0 %s rule(s)", noun)
	}
	return fmt.Sprintf("%d %s rule(s) [%s]", len(rules), noun, strings.Join(rules, ", "))
}
