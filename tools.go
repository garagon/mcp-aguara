package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/garagon/aguara"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const scanTimeout = 30 * time.Second

const maxContentSize = 10 << 20 // 10 MB

// redactedPlaceholder mirrors types.RedactedPlaceholder from aguara core.
// Kept as a local constant so the MCP's defensive Sensitive check has a
// stable replacement value even if a future core release renames it.
const redactedPlaceholder = "[REDACTED]"

var validRuleID = regexp.MustCompile(`^[A-Z][A-Z0-9_-]{1,63}$`)

// RegisterTools registers all aguara tools on the MCP server.
func RegisterTools(s *mcp.Server, debug bool) {
	s.AddTool(scanContentTool(), handleScanContent(debug))
	s.AddTool(checkMCPConfigTool(), handleCheckMCPConfig(debug))
	s.AddTool(listRulesTool(), handleListRules())
	s.AddTool(explainRuleTool(), handleExplainRule())
	s.AddTool(discoverMCPTool(), handleDiscoverMCP(debug))
}

// --- Tool definitions ---

func boolPtr(b bool) *bool { return &b }

func prop(typ, desc string) map[string]any {
	return map[string]any{"type": typ, "description": desc}
}

// Argument descriptions shared by scan_content and check_mcp_config.
const (
	scanProfileDesc = "Verdict profile: strict (default; HIGH or CRITICAL findings block), content-aware, " +
		"or minimal (both flag HIGH or CRITICAL findings instead of blocking, so nothing blocks). " +
		"No profile returns clean while a HIGH or CRITICAL finding remains, and findings are " +
		"reported under every profile. False-positive reduction for known tools comes from tool_name."
	minSeverityDesc   = "Minimum severity to report: INFO, LOW, MEDIUM, HIGH, or CRITICAL"
	disabledRulesDesc = "List of rule IDs to disable (e.g., [\"PROMPT_INJECTION_001\"]). IDs are " +
		"case-insensitive. An ID that is not in the catalog fails the call with an error that lists " +
		"it; use list_rules to look up valid IDs."
)

func scanContentTool() *mcp.Tool {
	return &mcp.Tool{
		Name: "scan_content",
		Description: "Scan text for security threats before acting on it. Works on agent skills, " +
			"READMEs, tool definitions, MCP server descriptions, prompts, package manifest content " +
			"(package.json), GitHub Actions workflow YAML when filename contains " +
			"`.github/workflows/`, Claude Code settings when filename is `.claude/settings.json` " +
			"or `.claude/settings.local.json`, agent instruction files (`AGENTS.md`, `CLAUDE.md`, " +
			"`GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.rules`, `.goosehints`, " +
			"Cursor `.mdc` rules, and files in instruction directories such as " +
			"`.github/copilot-instructions.md`, `.github/instructions/`, `.cursor/rules/` or " +
			"`.claude/commands/`; pass the path so the directory is kept), npm " +
			"install-trust policy when filename is `.npmrc` or `package.json`, and pnpm " +
			"policy when filename is `pnpm-workspace.yaml`. Detects prompt injection (pattern + " +
			"NLP), credential leaks, data exfiltration, command execution, supply-chain patterns, " +
			"MCP attacks, package metadata risks, JavaScript / TypeScript / Python / Rust install-time " +
			"payload shapes, GitHub Actions trust chains, risky agent host configuration, weakened npm / " +
			"pnpm supply-chain settings, and Unicode / encoding evasion, including encoded payloads " +
			"matched with the rules of the file they are in. Findings are categorized by " +
			"severity with remediation hints; rules merged into a finding on the same line are listed " +
			"in also_matched. Sensitive matches are redacted before output. " +
			"Supports context-aware false-positive reduction via tool_name. A scan that could not " +
			"evaluate everything (an analyzer input budget exceeded, or the time limit reached) is " +
			"returned as an error result with complete=false, the failed operations, and the findings " +
			"from what was evaluated: it is never a pass.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"content": prop("string", "The text content to scan (e.g., skill description, README, tool definition)"),
				"filename": prop("string", "File name or path of the content; it selects the analyzers and rules. "+
					"Default: skill.md, scanned as a skill definition (fenced commands keep their full severity). "+
					"Directories are dropped except recognized locations: `.github/workflows/`, "+
					"`.claude/settings.json`, and agent instruction locations such as "+
					"`.github/copilot-instructions.md`, `.cursor/rules/` or `.claude/commands/`"),
				"tool_name":      prop("string", "Tool that generated the content (e.g., Bash, Edit, WebFetch). Enables context-aware false-positive reduction"),
				"scan_profile":   prop("string", scanProfileDesc),
				"min_severity":   prop("string", minSeverityDesc),
				"disabled_rules": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": disabledRulesDesc},
			},
			"required": []string{"content"},
		},
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			OpenWorldHint:   boolPtr(false),
		},
	}
}

func checkMCPConfigTool() *mcp.Tool {
	return &mcp.Tool{
		Name: "check_mcp_config",
		Description: "Check an MCP server configuration (JSON) for security issues before adding " +
			"it to a client. Detects dangerous command shapes in `command`/`args`, credential " +
			"exposure in `env`, unsafe argument injection, and tool-poisoning patterns. Use on " +
			"any MCP server config block (`mcpServers` entries from Claude Desktop, Cursor, VS " +
			"Code, etc.) before installing or enabling it. Sensitive matches are redacted in " +
			"the response. Returns the same result shape as scan_content, including the " +
			"complete=false error result for a check that could not evaluate everything.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"config":         prop("string", "The MCP configuration as a JSON string"),
				"scan_profile":   prop("string", scanProfileDesc),
				"min_severity":   prop("string", minSeverityDesc),
				"disabled_rules": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": disabledRulesDesc},
			},
			"required": []string{"config"},
		},
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			OpenWorldHint:   boolPtr(false),
		},
	}
}

func listRulesTool() *mcp.Tool {
	return &mcp.Tool{
		Name: "list_rules",
		Description: "List the security rules cataloged by the embedded Aguara engine, including " +
			"pattern and analyzer-emitted rules. Catalog availability does not mean every rule " +
			"runs on a single content scan: bundle and stateful checks require other entry points. " +
			"Optionally filter by category " +
			"(e.g. `prompt-injection`, `exfiltration`, `credential-leak`, `supply-chain`, " +
			"`mcp-attack`, `toxic-flow`, `agent-trust`).",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"category": prop("string", "Filter rules by category (e.g., prompt-injection, exfiltration, credential-leak)"),
			},
		},
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			OpenWorldHint:   boolPtr(false),
		},
	}
}

func explainRuleTool() *mcp.Tool {
	return &mcp.Tool{
		Name: "explain_rule",
		Description: "Get detailed information about a specific security rule by ID. Resolves " +
			"both YAML rules (returns patterns plus true/false-positive examples) and " +
			"analyzer-emitted rules from ci-trust, pkgmeta, jsrisk, pyrisk, rsbuild, " +
			"npm-policy, pnpm-policy, agent-policy, skill-policy, skill-chain, script-risk, " +
			"mcp-capability, kube-policy, NLP, toxic-flow, and rug-pull (returns severity, " +
			"category, analyzer name, description, and remediation; analyzer rules have no " +
			"inline patterns or examples). Rules with a CWE mapping list it in `cwe`.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"rule_id": prop("string", "The rule ID to explain (e.g., PROMPT_INJECTION_001)"),
			},
			"required": []string{"rule_id"},
		},
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			OpenWorldHint:   boolPtr(false),
		},
	}
}

func discoverMCPTool() *mcp.Tool {
	return &mcp.Tool{
		Name: "discover_mcp",
		Description: "Discover MCP server configurations on the local machine by reading known " +
			"MCP client config files (Claude Desktop, Cursor, VS Code, Windsurf, and others). " +
			"Returns a redacted inventory of clients and server counts, not server definitions " +
			"or a security assessment. Per server it reports whether a command is present, the " +
			"argument, environment and header counts, the transport (stdio, sse, http, " +
			"streamable-http, remote, or other) and whether a URL is set. Commands, arguments, " +
			"URLs, header and environment keys and values, server names, and local paths are " +
			"withheld. Each config reports how many entries were not in the expected shape " +
			"(warning_count), and configs that exist but could not be read are listed under " +
			"unreadable: their servers are unknown. Discovery is best-effort; missing or " +
			"unsupported configs are not listed. Never executes commands or connects to servers. This " +
			"inventory cannot be used as input to check_mcp_config; that tool needs original JSON.",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		Annotations: &mcp.ToolAnnotations{
			ReadOnlyHint:    true,
			DestructiveHint: boolPtr(false),
			OpenWorldHint:   boolPtr(false),
		},
	}
}

// --- Argument helpers ---

func getString(raw json.RawMessage, key, defaultVal string) string {
	if len(raw) == 0 {
		return defaultVal
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return defaultVal
	}
	v, ok := m[key]
	if !ok {
		return defaultVal
	}
	s, ok := v.(string)
	if !ok {
		return defaultVal
	}
	return s
}

func getStringSlice(raw json.RawMessage, key string) []string {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	v, ok := m[key]
	if !ok {
		return nil
	}
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var result []string
	for _, item := range arr {
		if s, ok := item.(string); ok {
			result = append(result, s)
		}
	}
	return result
}

var severityMap = map[string]aguara.Severity{
	"INFO":     aguara.SeverityInfo,
	"LOW":      aguara.SeverityLow,
	"MEDIUM":   aguara.SeverityMedium,
	"HIGH":     aguara.SeverityHigh,
	"CRITICAL": aguara.SeverityCritical,
}

var profileMap = map[string]aguara.ScanProfile{
	"STRICT":        aguara.ProfileStrict,
	"CONTENT-AWARE": aguara.ProfileContentAware,
	"CONTENT_AWARE": aguara.ProfileContentAware,
	"MINIMAL":       aguara.ProfileMinimal,
}

func buildScanOpts(args json.RawMessage) []aguara.Option {
	var opts []aguara.Option
	if sev := getString(args, "min_severity", ""); sev != "" {
		if s, ok := severityMap[strings.ToUpper(sev)]; ok {
			opts = append(opts, aguara.WithMinSeverity(s))
		}
	}
	if disabled := getStringSlice(args, "disabled_rules"); len(disabled) > 0 {
		opts = append(opts, aguara.WithDisabledRules(disabled...))
	}
	if profile := getString(args, "scan_profile", ""); profile != "" {
		if p, ok := profileMap[strings.ToUpper(profile)]; ok {
			opts = append(opts, aguara.WithScanProfile(p))
		}
	}
	return opts
}

func newToolResultText(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: text}},
	}
}

func newToolResultError(msg string) *mcp.CallToolResult {
	var r mcp.CallToolResult
	r.SetError(fmt.Errorf("%s", msg))
	return &r
}

// --- Tool handlers ---

func handleScanContent(debug bool) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		content := getString(req.Params.Arguments, "content", "")
		if content == "" {
			return newToolResultError("content parameter is required"), nil
		}
		if len(content) > maxContentSize {
			return newToolResultError(fmt.Sprintf("content too large: %d bytes (max %d)", len(content), maxContentSize)), nil
		}

		filename := getString(req.Params.Arguments, "filename", "skill.md")
		filename = sanitizeFilename(filename)
		toolName := getString(req.Params.Arguments, "tool_name", "")

		if debug {
			fmt.Fprintf(os.Stderr, "[DEBUG] scan_content: file=%s len=%d tool=%s\n", filename, len(content), toolName)
		}

		if _, ok := ctx.Deadline(); !ok {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, scanTimeout)
			defer cancel()
		}

		opts := buildScanOpts(req.Params.Arguments)

		var result *aguara.ScanResult
		var err error
		if toolName != "" {
			result, err = aguara.ScanContentAs(ctx, content, filename, toolName, opts...)
		} else {
			result, err = aguara.ScanContent(ctx, content, filename, opts...)
		}
		if err != nil {
			if debug {
				fmt.Fprintf(os.Stderr, "[DEBUG] scan_content error: %v\n", err)
			}
			return scanErrorResult(err), nil
		}

		if debug {
			fmt.Fprintf(os.Stderr, "[DEBUG] scan result: %d findings\n", len(result.Findings))
		}

		return newToolResultText(formatScanResult(result)), nil
	}
}

func handleCheckMCPConfig(debug bool) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		config := getString(req.Params.Arguments, "config", "")
		if config == "" {
			return newToolResultError("config parameter is required"), nil
		}
		if len(config) > maxContentSize {
			return newToolResultError(fmt.Sprintf("config too large: %d bytes (max %d)", len(config), maxContentSize)), nil
		}

		// Validate it's valid JSON.
		if !json.Valid([]byte(config)) {
			return newToolResultError("config is not valid JSON"), nil
		}
		var envelope struct {
			Kind string `json:"kind"`
		}
		if json.Unmarshal([]byte(config), &envelope) == nil && envelope.Kind == "aguara.discovery-inventory" {
			return newToolResultError("discovery inventory is redacted and cannot be scanned as an MCP config; provide the original configuration JSON"), nil
		}

		if debug {
			fmt.Fprintf(os.Stderr, "[DEBUG] check_mcp_config: len=%d\n", len(config))
		}

		if _, ok := ctx.Deadline(); !ok {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, scanTimeout)
			defer cancel()
		}

		opts := buildScanOpts(req.Params.Arguments)
		result, err := aguara.ScanContent(ctx, config, "config.json", opts...)
		if err != nil {
			if debug {
				fmt.Fprintf(os.Stderr, "[DEBUG] check_mcp_config error: %v\n", err)
			}
			return scanErrorResult(err), nil
		}

		if debug {
			fmt.Fprintf(os.Stderr, "[DEBUG] scan result: %d findings\n", len(result.Findings))
		}

		return newToolResultText(formatScanResult(result)), nil
	}
}

func handleListRules() mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		category := getString(req.Params.Arguments, "category", "")

		var opts []aguara.Option
		if category != "" {
			opts = append(opts, aguara.WithCategory(category))
		}

		rules, err := aguara.ListRulesE(opts...)
		if err != nil {
			return newToolResultError("failed to load the rule catalog"), nil
		}

		out, err := json.MarshalIndent(rules, "", "  ")
		if err != nil {
			return newToolResultError("failed to format rules"), nil
		}

		return newToolResultText(string(out)), nil
	}
}

func handleExplainRule() mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		ruleID := getString(req.Params.Arguments, "rule_id", "")
		if ruleID == "" {
			return newToolResultError("rule_id parameter is required"), nil
		}
		if !validRuleID.MatchString(ruleID) {
			return newToolResultError("invalid rule_id format: must match [A-Z][A-Z0-9_-]{1,63} (e.g., PROMPT_INJECTION_001 or SC-EX-007)"), nil
		}

		detail, err := aguara.ExplainRule(ruleID)
		if err != nil {
			if errors.Is(err, aguara.ErrRuleNotFound) {
				return newToolResultError(fmt.Sprintf("rule %s not found", ruleID)), nil
			}
			return newToolResultError("failed to load the rule catalog"), nil
		}

		out, err := json.MarshalIndent(detail, "", "  ")
		if err != nil {
			return newToolResultError("failed to format rule info"), nil
		}

		return newToolResultText(string(out)), nil
	}
}

func handleDiscoverMCP(debug bool) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if debug {
			fmt.Fprintf(os.Stderr, "[DEBUG] discover_mcp: scanning local configs\n")
		}

		result, err := aguara.Discover()
		if err != nil {
			if debug {
				fmt.Fprintln(os.Stderr, "[DEBUG] discover_mcp: discovery failed")
			}
			return newToolResultError("discovery failed"), nil
		}

		if debug {
			fmt.Fprintf(os.Stderr, "[DEBUG] discover_mcp: found %d servers across %d clients\n",
				result.TotalServers(), result.TotalClients())
		}

		// The inventory projects only counts and closed values, so no
		// configuration string can reach it; projecting from the redacted
		// copy keeps that true if a field is ever passed through.
		out, err := json.MarshalIndent(discoveryInventory(result.Redacted()), "", "  ")
		if err != nil {
			return newToolResultError("failed to format discovery results"), nil
		}

		return newToolResultText(string(out)), nil
	}
}

// --- Error results ---

// maxConfigProblemsListed bounds the problems an invalid-options error
// lists; the count of the rest is still given.
const maxConfigProblemsListed = 20

// scanErrorResult maps a scan error to a tool result. An incomplete scan
// is reported with the findings from what was evaluated and complete=false,
// flagged as an error so no client can read it as a pass. Invalid options
// list each problem. Any other error stays generic: error text from the
// engine is not echoed because it can carry details of the input.
func scanErrorResult(err error) *mcp.CallToolResult {
	var incomplete *aguara.IncompleteError
	if errors.As(err, &incomplete) && incomplete.Result != nil {
		partial := *incomplete.Result
		partial.Incomplete = true
		if len(partial.Errors) == 0 {
			partial.Errors = incomplete.Failures
		}
		return &mcp.CallToolResult{
			IsError: true,
			Content: []mcp.Content{&mcp.TextContent{Text: formatScanResult(&partial)}},
		}
	}
	var configErr *aguara.ConfigError
	if errors.As(err, &configErr) {
		return newToolResultError(formatConfigError(configErr))
	}
	if errors.Is(err, aguara.ErrIncompleteScan) {
		return newToolResultError("scan incomplete, not a pass: the content could not be fully evaluated and no findings are available; do not treat it as clean")
	}
	return newToolResultError("scan failed")
}

// formatConfigError lists the problems in the caller's scan options. The
// only rule configuration this server passes is disabled_rules, so the
// engine's option name is translated to that argument.
func formatConfigError(configErr *aguara.ConfigError) string {
	var b strings.Builder
	n := len(configErr.Problems)
	switch n {
	case 0:
		b.WriteString("invalid scan options; the scan did not run")
	case 1:
		b.WriteString("invalid scan options; the scan did not run (1 problem):")
	default:
		fmt.Fprintf(&b, "invalid scan options; the scan did not run (%d problems):", n)
	}
	for i, p := range configErr.Problems {
		if i == maxConfigProblemsListed {
			fmt.Fprintf(&b, "\n- and %d more", n-i)
			break
		}
		fmt.Fprintf(&b, "\n- %s: %s (%s)", configOptionName(p.Source), boundText(p.Message, 200), p.Kind)
	}
	b.WriteString("\nRule IDs are case-insensitive; use list_rules to look up valid IDs.")
	return b.String()
}

func configOptionName(source string) string {
	if source == "WithDisabledRules" {
		return "disabled_rules"
	}
	return "options"
}

func boundText(s string, limit int) string {
	if len(s) > limit {
		return s[:limit] + "..."
	}
	return s
}

// --- Formatting helpers ---

type mergedFindingOut struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Category string `json:"category"`
}

type findingOut struct {
	Severity    string  `json:"severity"`
	RuleID      string  `json:"rule_id"`
	Category    string  `json:"category"`
	RuleName    string  `json:"rule_name"`
	Description string  `json:"description"`
	Remediation string  `json:"remediation,omitempty"`
	Line        int     `json:"line"`
	Column      int     `json:"column,omitempty"`
	MatchedText string  `json:"matched_text"`
	InCodeBlock bool    `json:"in_code_block"`
	Score       float64 `json:"score"`
	Confidence  float64 `json:"confidence,omitempty"`
	Analyzer    string  `json:"analyzer,omitempty"`
	// AlsoMatched lists the rules deduplication merged into this finding
	// on the same line, by rule ID, severity and category only.
	AlsoMatched []mergedFindingOut `json:"also_matched,omitempty"`
}

// scanFailureOut is one operation an incomplete scan could not complete.
// Path is the sanitized filename the content was scanned as; it is empty
// for a cancellation that is not tied to the content.
type scanFailureOut struct {
	Path     string `json:"path"`
	Stage    string `json:"stage"`
	Analyzer string `json:"analyzer,omitempty"`
	Reason   string `json:"reason"`
}

type skippedOut struct {
	Path     string `json:"path"`
	Kind     string `json:"kind"`
	Resolves string `json:"resolves,omitempty"`
}

type statsOut struct {
	FilesScanned int `json:"files_scanned"`
	RulesLoaded  int `json:"rules_loaded"`
}

type scanResponse struct {
	Summary string `json:"summary"`
	Verdict string `json:"verdict"`
	// Complete is false when the scan could not evaluate everything; such
	// a response is an error result and is never a pass.
	Complete bool         `json:"complete"`
	Findings []findingOut `json:"findings"`
	// Errors lists the failed operations (at most 100);
	// FailedOperations counts all of them.
	Errors           []scanFailureOut `json:"errors"`
	FailedOperations int              `json:"failed_operations"`
	// Skipped lists entries the scan did not read. Inline content has
	// none; the field keeps the engine's contract visible.
	Skipped []skippedOut `json:"skipped"`
	// Suppressed counts matches that were not reported on their own:
	// merged into another finding on the same line, below min_severity,
	// disabled, or exempted for tool_name.
	Suppressed *aguara.SuppressionSummary `json:"suppressed,omitempty"`
	Stats      statsOut                   `json:"stats"`
}

// formatScanResult produces a structured JSON response for scan results,
// complete or partial (result.Incomplete, from an *aguara.IncompleteError).
func formatScanResult(result *aguara.ScanResult) string {
	findings := make([]findingOut, 0, len(result.Findings))
	counts := make(map[string]int)

	for _, f := range result.Findings {
		sevName := f.Severity.String()
		counts[sevName]++
		// Defense in depth: aguara core already scrubs MatchedText in
		// place via types.RedactSensitiveFindings, which fires on both
		// the Sensitive=true flag (cred+exfil combos, NLP combos,
		// toxic-flow cred reads) AND the legacy credential-leak
		// category (the built-in CRED_* rules predate the Sensitive
		// flag and rely on category-based redaction). The MCP keeps
		// its own guard mirroring that exact predicate so a future
		// core regression or a bypass cannot leak the raw secret
		// through this formatter. Idempotent when core has already run.
		matchedText := f.MatchedText
		if matchedText != "" && (f.Sensitive || f.Category == "credential-leak") {
			matchedText = redactedPlaceholder
		}
		var also []mergedFindingOut
		for _, m := range f.AlsoMatched {
			also = append(also, mergedFindingOut{RuleID: m.RuleID, Severity: m.Severity.String(), Category: m.Category})
		}
		findings = append(findings, findingOut{
			Severity:    sevName,
			RuleID:      f.RuleID,
			Category:    f.Category,
			RuleName:    f.RuleName,
			Description: f.Description,
			Remediation: f.Remediation,
			Line:        f.Line,
			Column:      f.Column,
			MatchedText: matchedText,
			InCodeBlock: f.InCodeBlock,
			Score:       f.Score,
			Confidence:  f.Confidence,
			Analyzer:    f.Analyzer,
			AlsoMatched: also,
		})
	}

	failures := make([]scanFailureOut, 0, len(result.Errors))
	for _, e := range result.Errors {
		failures = append(failures, scanFailureOut{Path: e.Path, Stage: e.Stage, Analyzer: e.Analyzer, Reason: e.Reason})
	}
	failed := result.FailedOperations
	if failed < len(failures) {
		failed = len(failures)
	}
	complete := !result.Incomplete && failed == 0

	skipped := make([]skippedOut, 0, len(result.Skipped))
	hidden := 0
	for _, s := range result.Skipped {
		skipped = append(skipped, skippedOut{Path: s.Path, Kind: s.Kind, Resolves: s.Resolves})
		if s.HidesContent() {
			hidden++
		}
	}

	summary := formatSummary(len(result.Findings), counts)
	switch {
	case !complete:
		summary = formatIncompleteSummary(result.Errors, failed, len(result.Findings), counts)
	case result.FilesScanned == 0:
		summary = "Nothing was scanned; this is not a clean result."
	case hidden > 0:
		summary += fmt.Sprintf(" Skipped entries were not evaluated (%d); this is not a clean result for them.", hidden)
	}

	verdict := result.Verdict
	if !complete && verdict == aguara.VerdictClean {
		// The engine never reports clean for a partial result; keep that
		// true here whatever produced the result.
		verdict = aguara.VerdictFlag
	}

	resp := scanResponse{
		Summary:          summary,
		Verdict:          verdict.String(),
		Complete:         complete,
		Findings:         findings,
		Errors:           failures,
		FailedOperations: failed,
		Skipped:          skipped,
		Suppressed:       result.Suppressed,
		Stats: statsOut{
			FilesScanned: result.FilesScanned,
			RulesLoaded:  result.RulesLoaded,
		},
	}

	out, _ := json.MarshalIndent(resp, "", "  ")
	return string(out)
}

// formatIncompleteSummary states first that the scan is incomplete and is
// not a pass, then what failed and what the evaluated part found. It names
// analyzers and reasons from the engine's fixed vocabulary, never the
// content or its file name.
func formatIncompleteSummary(failures []aguara.ScanFailure, failed, total int, counts map[string]int) string {
	var b strings.Builder
	b.WriteString("Scan incomplete, not a pass: ")
	if len(failures) > 0 {
		b.WriteString(describeFailure(failures[0]))
	} else {
		b.WriteString("part of the content could not be evaluated")
	}
	if failed > 1 {
		fmt.Fprintf(&b, " (and %d more failed operations)", failed-1)
	}
	b.WriteString(". Content that was not evaluated may hide threats. ")
	if total == 0 {
		b.WriteString("No issues found in the part that was evaluated.")
	} else {
		found := formatSummary(total, counts) // "Found N issues: ..."
		fmt.Fprintf(&b, "In the part that was evaluated, %s%s.", strings.ToLower(found[:1]), found[1:])
	}
	return b.String()
}

func describeFailure(f aguara.ScanFailure) string {
	switch f.Reason {
	case aguara.FailureReasonCanceled:
		return "the scan was canceled or reached its time limit"
	case aguara.FailureReasonBudget:
		if f.Analyzer != "" {
			return fmt.Sprintf("the %s analyzer exceeded its input budget", f.Analyzer)
		}
		return "an input budget was exceeded"
	case aguara.FailureReasonTooLarge:
		return "the content is over the size limit"
	}
	if f.Analyzer != "" {
		return fmt.Sprintf("the %s analyzer failed (%s)", f.Analyzer, f.Reason)
	}
	return fmt.Sprintf("the %s stage failed (%s)", f.Stage, f.Reason)
}

// formatSummary creates a human-readable summary like "Found 3 issues: 1 critical, 2 high".
func formatSummary(total int, counts map[string]int) string {
	if total == 0 {
		return "No security issues found."
	}

	var parts []string
	for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"} {
		if n, ok := counts[sev]; ok && n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, strings.ToLower(sev)))
		}
	}

	issue := "issue"
	if total != 1 {
		issue = "issues"
	}

	return fmt.Sprintf("Found %d %s: %s", total, issue, strings.Join(parts, ", "))
}

var safeFilenameChars = regexp.MustCompile(`[^a-zA-Z0-9._-]`)

// ghaWorkflowPrefix is preserved by sanitizeFilename so the v0.17 ci-trust
// analyzer can fire on workflow YAML passed through scan_content. The
// analyzer keys off the path component and would silently no-op if the
// filename were stripped to bare basename.
const ghaWorkflowPrefix = ".github/workflows/"

// claudeSettingsPrefix is preserved by sanitizeFilename so the v0.24
// agent-policy analyzer can fire on Claude Code settings passed through
// scan_content. The analyzer matches the exact path suffixes
// `.claude/settings.json` and `.claude/settings.local.json`; a bare
// `settings.json` basename would silently miss every AGENTCFG_* rule.
const claudeSettingsPrefix = ".claude/"

// claudeSettingsBasenames are the only files the agent-policy analyzer
// reads under `.claude/`. The prefix exception is restricted to these
// exact names so arbitrary `.claude/<file>` paths still get the default
// basename strip.
var claudeSettingsBasenames = map[string]bool{
	"settings.json":       true,
	"settings.local.json": true,
}

// preservedDotfiles are extensionless dotfiles that an aguara analyzer
// matches by exact basename, leading dot included. Stripping the dot
// (the default sanitizeBasename behavior) would silently drop the file
// out of the analyzer's reach:
//   - `.cursorrules` / `.windsurfrules` / `.clinerules`: agent
//     instruction files aguara v0.24 routes through the prompt-injection
//     analyzer with high-trust weighting.
//   - `.rules` (Zed), `.roorules` (Roo Code) and `.goosehints` (Goose):
//     instruction files aguara v0.30 adds. Instruction files are scanned
//     with the Markdown rules and their fenced commands keep full
//     severity. `.roorules-<mode>` is handled in sanitizeBasename.
//   - `.npmrc`: project npm config the npm-policy analyzer (aguara
//     v0.25) reads for install-trust weakenings such as
//     `dangerously-allow-all-scripts`.
var preservedDotfiles = map[string]bool{
	".cursorrules":   true,
	".windsurfrules": true,
	".clinerules":    true,
	".rules":         true,
	".roorules":      true,
	".goosehints":    true,
	".npmrc":         true,
}

// rooModeRulesPrefix is Roo Code's mode-specific rules file,
// `.roorules-<mode>`, which aguara v0.30 matches by prefix.
const rooModeRulesPrefix = ".roorules-"

// sanitizeFilename strips path components, restricts to safe characters, and caps length.
// Exceptions, each scoped to what an aguara analyzer keys on:
//   - `.github/workflows/` anywhere in the path: the canonical prefix plus a
//     sanitized basename is preserved so the ci-trust analyzer can match.
//   - a path ending in `.claude/settings.json` or
//     `.claude/settings.local.json` at a segment boundary: the canonical
//     suffix is preserved so the agent-policy analyzer can match.
//   - a path to an agent instruction file that aguara recognizes by its
//     directory (`.github/copilot-instructions.md`, `.cursor/rules/*.md`,
//     `.claude/commands/*.md`, ...): the path from the tool directory is
//     preserved so the file is scanned as an instruction file (see
//     instructionLocation). Other files in those directories keep the
//     default basename strip.
//
// Windows separators are normalized first so paths like
// `C:\repo\.github\workflows\ci.yml` and relative paths like
// `repo/.claude/settings.json` reach the analyzer with the segment intact.
// Anything after a preserved segment that contains a further path separator
// (traversal or nested subdirs) falls back to the default basename strip;
// an instruction location also falls back on a `.` or `..` segment.
func sanitizeFilename(name string) string {
	normalized := strings.ReplaceAll(name, `\`, `/`)
	if idx := strings.Index(normalized, ghaWorkflowPrefix); idx >= 0 {
		rest := normalized[idx+len(ghaWorkflowPrefix):]
		if rest != "" && !strings.Contains(rest, "/") {
			base := sanitizeBasename(rest)
			if base != "skill.md" {
				return ghaWorkflowPrefix + base
			}
		}
	}
	// The agent-policy analyzer matches by path suffix, so mirror that:
	// the path must END with `.claude/<settings file>` at a segment
	// boundary. This accepts `/tmp/repo/.claude/settings.json` while
	// rejecting `not.claude/settings.json` and traversal shapes like
	// `.claude/../settings.json`.
	for base := range claudeSettingsBasenames {
		suffix := claudeSettingsPrefix + base
		if normalized == suffix || strings.HasSuffix(normalized, "/"+suffix) {
			return suffix
		}
	}
	if kept, ok := instructionLocation(normalized); ok {
		return kept
	}
	return sanitizeBasename(name)
}

// sanitizeBasename is the shared core of sanitizeFilename: strip directory
// components, drop leading dots, restrict to the allowlist, fall back to
// skill.md when nothing safe remains, and cap length. Known
// analyzer-matched dotfiles keep their leading dot (see preservedDotfiles).
func sanitizeBasename(name string) string {
	i := strings.LastIndexAny(name, `/\`)
	if i >= 0 {
		name = name[i+1:]
	}
	if preservedDotfiles[strings.ToLower(name)] {
		return strings.ToLower(name)
	}
	if lower := strings.ToLower(name); strings.HasPrefix(lower, rooModeRulesPrefix) {
		if mode := safeFilenameChars.ReplaceAllString(lower[len(rooModeRulesPrefix):], ""); mode != "" {
			if len(mode) > 54 {
				mode = mode[:54]
			}
			return rooModeRulesPrefix + mode
		}
	}
	name = strings.TrimLeft(name, ".")
	name = safeFilenameChars.ReplaceAllString(name, "")
	if name == "" {
		return "skill.md"
	}
	if len(name) > 64 {
		name = name[:64]
	}
	return name
}
