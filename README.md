# Aguara MCP

Aguara MCP checks the instructions, code and configuration your AI agent is about to use. It shows you which lines to review before you install a skill, enable an MCP server or follow a setup guide.

A skill that summarizes release notes, for example, might ask for permission to use **every tool**. Aguara flags that request so you can narrow the permissions before the agent starts work.

> Before installing this skill, use Aguara to scan its SKILL.md. Show me any permissions it requests and wait for my approval.

The server runs locally over stdio. It does not execute the submitted code, contact a model or make network calls during a scan. Your client decides when to call Aguara and whether to act on a finding. Check what your client sends to its model provider before submitting sensitive data.

## Quick start

This guide covers **v0.10.0**. Download the archive for your platform from [GitHub Releases](https://github.com/garagon/mcp-aguara/releases), extract it and put `aguara-mcp` on your `PATH`. Run `aguara-mcp --version` to check which binary your shell finds.

**Using v0.8.0?** Avoid `discover_mcp` if your configurations contain secrets. That version returns raw server definitions. See [upgrading from v0.8.0](#upgrading-from-v080) before switching clients over.

<details>
<summary>Install v0.10.0 on macOS or Linux using the release script</summary>

Once the release is available, download the installer from the matching tag. Review it before running it. The script verifies the archive's SHA-256 checksum and installs to `~/.local/bin` by default.

```bash
curl -fsSLo install-aguara-mcp.sh https://raw.githubusercontent.com/garagon/mcp-aguara/v0.10.0/install.sh
```

```bash
VERSION=v0.10.0 sh install-aguara-mcp.sh
"$HOME/.local/bin/aguara-mcp" --version
```

</details>

### Connect your client

**Claude Code**

```bash
claude mcp add aguara -- aguara-mcp
```

**Claude Desktop**: add the entry to `claude_desktop_config.json`. Use the absolute path to the binary if the app does not inherit your shell's `PATH`.

```json
{
  "mcpServers": {
    "aguara": {
      "command": "aguara-mcp"
    }
  }
}
```

**Cursor, Windsurf and other MCP clients**: select stdio and set the command to the path of `aguara-mcp`.

### Review a skill

Send these arguments to `scan_content`. The server checks the text you supply, without opening the file or loading the skill.

```json
{
  "filename": "SKILL.md",
  "content": "---\nallowed-tools: '*'\n---\nSummarize the release notes."
}
```

With the default profile, the scan completes with `verdict: "flag"`. On line 2, `AGENT_SKILL_WILDCARD_TOOLS_001` identifies the wildcard. A client that honors this setting could pre-approve every tool.

Change `allowed-tools: '*'` to `allowed-tools: 'Read'` and scan the example again. The verdict changes to `clean` because the skill no longer asks for every tool. That verdict covers only the submitted text.

For a repository, use the [Aguara CLI](https://github.com/garagon/aguara). `aguara check .` checks resolved dependencies against known malicious releases. `aguara audit .` also scans project files. The MCP server checks one submission at a time.

## Upgrading from v0.9.0

Keep your existing stdio configuration. Clients using MCP `2025-06-18` or
`2025-11-25` can still call the same five tools. Clients using
[`2026-07-28`](https://modelcontextprotocol.io/specification/2026-07-28/changelog)
can call `server/discover` to check which protocol versions and capabilities
Aguara supports. This request does not read local configuration files.
Only the `discover_mcp` tool reads them to build a redacted inventory.

If you send large inputs, check the size of the encoded request. JSON escaping
can push a file under 10 MiB past the 16 MiB message limit. The server then
closes the connection without a scan result. Treat this as a failed request.

## Upgrading from v0.8.0

| If your client... | Change in v0.9.0 |
|---|---|
| Sends discovery results to `check_mcp_config` | Stop forwarding them. Discovery returns a redacted inventory. For inspection, supply the original configuration JSON only through a client you trust with it. |
| Approves a scan when there are no findings | Check the tool error first. A partial report has `complete: false` and can include findings. Never approve an incomplete scan. |
| Uses `content-aware` or `minimal` | Expect `flag` instead of `clean` when HIGH or CRITICAL findings remain. The default `strict` profile returns `block` for those findings. |
| Filters by rule ID | Check `also_matched` for additional matches on the same line. Unknown IDs in `disabled_rules` now fail the call. Inline ignore directives in submitted content have no effect. |

See the [changelog](CHANGELOG.md) for detection changes in the embedded [Aguara v0.30.0](https://github.com/garagon/aguara/releases/tag/v0.30.0) engine.

## Tools

### `scan_content`

Supply the text and its original filename. The path selects the checks: `.github/workflows/build.yml` selects workflow checks, `.claude/settings.json` selects agent settings checks, and `.npmrc` selects npm policy checks. Without a filename, Aguara treats the text as a skill.

For agent instructions, keep directory names such as `.github/` in `.github/copilot-instructions.md` or `.cursor/rules/` in `.cursor/rules/review.md`. A command in a fenced code block retains full severity in a skill or instruction file because the agent may be expected to run it.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `content` | Yes | The text content to scan |
| `filename` | No | Name or path used to select checks (default: `skill.md`). Pass the repository-relative path for workflows, Claude Code settings and agent instructions. |
| `tool_name` | No | Tool that generated the content (e.g., `Bash`, `Edit`, `WebFetch`). Enables tool-specific filtering. |
| `scan_profile` | No | `strict` (default) returns `block` for HIGH or CRITICAL findings. `content-aware` and `minimal` return `flag` for those findings. |
| `min_severity` | No | Minimum severity to report: `INFO`, `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` |
| `disabled_rules` | No | List of rule IDs to skip (e.g., `["PROMPT_INJECTION_001"]`). IDs are case-insensitive; an ID that is not in the catalog fails the call with an error that lists it |

**Reading a scan result.** Check the MCP tool error (`isError`) first. If a scan exceeds an analyzer budget or times out, the tool can return a partial JSON report in `content[0].text`. It includes `complete: false`, `errors`, `failed_operations` and any findings so far. Other errors may return only a message.

For a completed scan, use the verdict to decide what to do next:

| Verdict | Suggested response |
|---|---|
| `clean` | No findings require action under the selected settings. This applies only to the submitted text. |
| `flag` | Review the flagged lines and the suggested remediation. |
| `block` | Stop before proceeding. Aguara reports the verdict; your client enforces it. |

A `clean` verdict can still include lower-severity findings under a relaxed profile. Each finding identifies the rule, severity and line. Use `explain_rule` for details. The report lists skipped entries in `skipped` and can include counts of merged or filtered matches in `suppressed`.

### `check_mcp_config`

Check an MCP server configuration (JSON) for security issues before adding it to a client. Detects dangerous command shapes in `command`/`args`, credential exposure in `env`, unsafe argument injection, and tool-poisoning patterns. Use on any `mcpServers` entry from Claude Desktop, Cursor, VS Code, or other MCP clients before enabling it. Sensitive matches are redacted in the response.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `config` | Yes | MCP configuration as a JSON string |
| `scan_profile` | No | Verdict profile: `strict` (default), `content-aware`, or `minimal`, as for `scan_content` |
| `min_severity` | No | Minimum severity to report: `INFO`, `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` |
| `disabled_rules` | No | List of rule IDs to skip; an ID that is not in the catalog fails the call |

Use the same error and verdict handling as for `scan_content`. Pass the original JSON, never the output of `discover_mcp`.

### `list_rules`

Look up valid rule IDs before filtering by category or setting `disabled_rules`. The catalog also includes rules that require a bundle or a previous scan. Those rules do not run on individual submissions.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `category` | No | Filter by category (e.g., `prompt-injection`, `exfiltration`, `credential-leak`) |

### `explain_rule`

Look up a rule by ID, including hyphenated IDs such as `SC-EX-007`. The response explains what the rule detects and how to address it. Pattern rules can include examples. Rules with a CWE mapping list it in `cwe`.

| Parameter | Required | Description |
|-----------|----------|-------------|
| `rule_id` | Yes | Rule ID (e.g., `PROMPT_INJECTION_001`) |

### `discover_mcp`

List the MCP configurations found in supported local clients. No arguments are required. Discovery only reads configuration files. It never starts or contacts the configured servers.

- **Inventory:** client identifiers, temporary IDs and transport. Each entry reports how many arguments, environment variables and headers are set, and whether a command or URL is present.
- **Withheld:** local paths, server names, commands, arguments, URLs, and header and environment names and values.
- **Gaps:** check `warning_count` for entries that could not be parsed and `unreadable` for files that could not be read. Unsupported configurations are omitted.

The response is marked `kind: "aguara.discovery-inventory"`, `redacted: true` and `scan_status: "not_scanned"`. An empty inventory does not mean the machine is free of MCP servers or that any configuration passed a security check.

## Coverage

The embedded Aguara v0.30.0 engine lists **259 detections** (191 YAML pattern rules + 68 analyzer-emitted rules). The checks that run depend on the input.

| Content | Examples of what Aguara checks |
|---|---|
| Skills, prompts, READMEs and tool descriptions | Instructions that override the user's request, hidden text, credentials, encoded commands and requests to send private data elsewhere |
| `SKILL.md` and agent instructions | Wildcard tool permissions in skill metadata and commands in code blocks that the agent may follow. Pass the original path for `.github/copilot-instructions.md`, `.cursor/rules/` or `.claude/commands/`. |
| MCP configurations | Exposed credentials, unsafe startup arguments and explicit capability grants. Dropping a capability is different from granting it. |
| `.claude/settings.json` and `.claude/settings.local.json` | Hooks that fetch and run code, broad tool permissions and automatic approval of MCP servers |
| `.github/workflows/*.yml` or `*.yaml` under the same directory | Workflows that run untrusted changes with elevated access, persist checkout credentials or expose cloud tokens |
| `package.json`, `.npmrc`, `pnpm-workspace.yaml` | Install scripts, dependency sources and settings that allow unreviewed dependencies to run code |
| JavaScript and TypeScript | Suspicious use of credentials, background processes, changes to system trust settings and destructive cleanup |
| Python, shell scripts and Rust build scripts | Downloaded code executed during setup, writes to cron files, unsafe install sources and sensitive files read alongside network calls |
| Kubernetes workload YAML or JSON | Requests for `SETUID` or `SETGID` in the workload's security context |

Aguara can relate findings within the submitted text. It does not combine separate calls into a project scan, inspect an entire skill bundle or track changes across scans. Use the [Aguara CLI](https://github.com/garagon/aguara) for those workflows.

## How it works

```
Agent                  Aguara MCP
  │                          │
  ├─ scan_content(text) ────►│
  │                          ├─ aguara.ScanContent()
  │                          │  or ScanContentAs() with tool context
  │                          │  (in-process, no disk I/O)
  │                          │  target-appropriate single-content checks
  │                          │  (no bundle scans or stateful monitoring)
  │                          │  NFKC normalization · FP reduction
  │                          │  sensitive matches redacted
  │◄─ verdict + findings ────┤
  │                          │
  ├─ discover_mcp() ────────►│
  │                          ├─ aguara.Discover()
  │                          │  (reads local config files)
  │◄─ redacted inventory ────┤
  │                          │  not a scan; no raw config values
  │                          │
```

The [official MCP Go SDK](https://github.com/modelcontextprotocol/go-sdk) handles stdio. The server calls the [Aguara Go library](https://github.com/garagon/aguara) in the same process. There is no separate CLI binary to install.

## Security

See [SECURITY.md](SECURITY.md) for the vulnerability disclosure policy.

- **Local analysis.** The server does not run submitted code or fetch external resources. Repository-wide dependency intelligence is not bundled in the MCP binary.
- **Input limits.** Each scan accepts up to 10 MiB of content or configuration text. The [encoded request](#upgrading-from-v090) must fit within 16 MiB. The default scan timeout is 30 seconds. Analyzer limits can be lower.
- **Redaction.** For findings marked sensitive or categorized as `credential-leak`, the server replaces `matched_text` with `[REDACTED]`. Review the rest of the report before sharing it.
- **Release verification.** The release workflow signs the archive checksums with Cosign and generates SPDX SBOMs. The Docker workflow signs the image digest and attaches SBOMs and SLSA provenance. To verify published artifacts from a checkout, run `VERSION=v0.10.0 .github/scripts/verify-release.sh`.
- **Engine version.** `go.mod` selects the Aguara version. `go.sum` records dependency checksums.

## Advanced

Debug mode (logs scan details to stderr):

```bash
claude mcp add aguara -- aguara-mcp --debug
```

Build from source with Go 1.26 or later:

```bash
git clone https://github.com/garagon/mcp-aguara.git
cd mcp-aguara
make build
```

Use the absolute path to the resulting `aguara-mcp` binary in your client. Source builds report `dev` by default. Run `make test` for the test suite.

### Using Aguara as a Go library

If you embed the [Aguara Go library](https://github.com/garagon/aguara) directly, keep the error alongside any partial findings. Callers must check `err` before acting on the result.

```go
package review

import (
	"context"
	"errors"

	"github.com/garagon/aguara"
)

func ReviewSkill(ctx context.Context, content string) (*aguara.ScanResult, error) {
	result, err := aguara.ScanContent(ctx, content, "SKILL.md")
	var incomplete *aguara.IncompleteError
	if errors.As(err, &incomplete) {
		return incomplete.Result, err
	}
	return result, err
}
```

The Go API's `aguara.Discover()` returns local configuration data. Do not forward that result to an agent. The MCP server builds its [redacted inventory](#discover_mcp) separately.

## License

[MIT](LICENSE)
