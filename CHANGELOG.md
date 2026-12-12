# Changelog

All notable changes to this project are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Planned for v0.9.0.

Agents can discover local MCP configurations without receiving the credentials,
commands or instructions stored in them. Scans also stop honoring suppression
directives from the content being inspected, while preserving explicit options
chosen by the caller. A scan that cannot evaluate everything now says so and
returns what it found, and the embedded engine is Aguara v0.30.0.

**Upgrade notes:**

- `discover_mcp` now returns a redacted inventory, not server definitions.
  Callers that forwarded its output to `check_mcp_config` must supply the
  original configuration JSON instead. An inventory is not a security verdict.
- A scan that cannot evaluate everything (an analyzer input budget exceeded,
  or the 30-second limit reached) is an error result with `complete: false`,
  the failed operations and the findings from the part that was evaluated.
  Before, it was the error text "scan failed" with no findings. Treat it as a
  failed check, never as a pass.
- A rule ID in `disabled_rules` that is not in the catalog fails the call with
  an error that lists it. Before, it was ignored and the scan ran. IDs are
  case-insensitive.
- `content-aware` and `minimal` return `flag` for HIGH and CRITICAL findings.
  Before, they returned `clean` for every finding, CRITICAL ones included.
- The same content can get different findings: base64 or other encoded text
  is matched with the rules of its file and can add findings such as a
  CRITICAL `PROMPT_INJECTION_001`; fenced commands in skills (including
  content scanned with the default `skill.md` filename) and agent instruction
  files keep their severity, so a fenced `curl ... | bash` is CRITICAL
  instead of HIGH; TypeScript files get the JavaScript risk checks; and
  several rules matching one line are reported as one finding with the others
  in `also_matched`, so the reported rule ID can change (for example
  `EXTDL_013` with `SUPPLY_003` in `also_matched`). Clients that look for a
  rule ID should also read `also_matched`.
- `copilot-instructions.md` is an instruction file only under `.github/`.
  Pass the path (`.github/copilot-instructions.md`) as `filename`.

### Security

- The stdio server now distinguishes JSON field names that differ by a null
  character. An unrelated field can no longer replace the requested method
  during decoding ([GO-2026-4770](https://pkg.go.dev/vuln/GO-2026-4770)).
  This updates the MCP Go SDK to v1.4.1 and segmentio/encoding to v0.5.4.

- `discover_mcp` no longer returns raw local server definitions. Its redacted
  inventory withholds commands, arguments, environment keys and values, server
  names and paths, including from discovery debug logs. Counts and response-local
  IDs remain available. Discovery is explicitly marked as not scanned and remains
  best-effort; an empty inventory is not a security verdict.
- `check_mcp_config` rejects redacted discovery inventories instead of treating
  them as original configurations. This is an intentional response-contract
  change: callers must supply original configuration JSON for inspection.
- Submitted content cannot suppress its own findings through inline Aguara ignore
  directives. Explicit caller-owned rule disables remain supported.
- An incomplete scan is never reported as a pass. When an analyzer exceeds its
  input budget or the scan reaches its time limit, `scan_content` and
  `check_mcp_config` return an error result whose summary starts with "Scan
  incomplete, not a pass", whose verdict is never `clean`, and which keeps the
  findings of the analyzers that completed. Before, padding content past one
  analyzer's budget discarded every finding.
- The `content-aware` and `minimal` profiles no longer return `clean` while a
  HIGH or CRITICAL finding remains; they return `flag`.

### Added

- Scan results carry `complete`, `errors` (each with `path`, `stage`,
  `analyzer` and `reason`), `failed_operations`, `skipped` and `suppressed`
  (matches merged into another finding, below `min_severity`, disabled or
  exempted for `tool_name`). Findings list the rules merged into them on the
  same line in `also_matched`, with rule ID, severity and category only. The
  fields are additive; existing fields keep their names and values.
- `discover_mcp` reports per server the transport (`stdio`, `sse`, `http`,
  `streamable-http`, `remote` or `other`), whether a URL is set and the header
  count, per configuration a `warning_count` for entries that were not in the
  expected shape, and the configurations that exist but could not be read
  under `unreadable`, with a `reason`. A settings file with comments is listed
  with one warning instead of being left out. Server names, URLs, header names
  and values, and warning texts stay withheld.
- `scan_content` keeps the path of agent instruction files that Aguara
  v0.30.0 recognizes by directory, such as `.github/copilot-instructions.md`,
  `.github/instructions/*.instructions.md`, `.github/prompts/*.prompt.md`,
  `.cursor/rules/*.md`, `.claude/commands/*.md` and `.kiro/steering/*.md`, and
  the instruction files `.rules`, `.roorules`, `.roorules-<mode>` and
  `.goosehints`. Other files in those directories still lose their directory.
- `explain_rule` returns the CWE identifiers of rules that have them in `cwe`
  (for example CWE-798 for hard-coded credentials).

### Changed

- Aguara core v0.27.0 -> v0.30.0. The server embeds the tagged Aguara v0.30.0
  release. Through v0.29.0 it gains the capability grant/drop corrections and
  the restored `SC-EX-007` detection of direct Python cron writes; v0.30.0
  adds partial results for incomplete scans, matching of decoded content with
  the rules of its file, full severity for fenced commands in skills and
  instruction files, JavaScript risk checks on TypeScript, instruction files
  recognized by directory, more precise pattern scoping, deterministic finding
  order and redaction of discovered client configurations. The catalog grows
  from 250 to 259 detections (191 pattern rules and 68 analyzer-emitted), with
  CWE mappings on a first set of rules; catalog availability does not imply
  activation in single-content scans. `stats.rules_loaded` counts compiled
  pattern rules and now reports 191.
- Unknown rule IDs in `disabled_rules` fail the call with an error that lists
  each one and its problem kind (at most 20, with a count of the rest), so a
  mistyped ID can no longer leave a rule enabled without notice.
- The `scan_profile` descriptions say what each profile does to the verdict.
  False-positive reduction for known tools comes from `tool_name`, not from
  the profile.
- `list_rules` and `explain_rule` report a rule catalog that fails to load as
  an error instead of an empty list or "not found".
- Findings can carry the analyzer values `script-risk`, `skill-policy`,
  `mcp-capability` and `kube-policy` and the category `container-security`.
  `SC-EX-007` and `MCP_009` keep their IDs and severities but are now reported
  by `script-risk` and `mcp-capability` instead of `pattern`. When a Kubernetes
  manifest is scanned with a `.yaml`, `.yml` or `.json` filename, an explicit
  `SETUID` or `SETGID` capability request is reported as LOW
  `K8S_IDENTITY_CAPABILITIES_001` instead of HIGH `SUPPLY_007`, so on its own it
  yields a `flag` verdict rather than `block`; other filenames, including the
  `skill.md` default, keep the HIGH `SUPPLY_007` finding. Clients that filter
  findings by analyzer or category should accept the new values.
- `list_rules` and `explain_rule` cover the skill-policy, skill-chain,
  script-risk, mcp-capability and kube-policy analyzers, and the `explain_rule`
  description names them.
- The threat-intel snapshot refreshed in Aguara v0.29.0 and v0.30.0 is not
  linked into the MCP binary; repository-wide dependency checks remain in the
  Aguara CLI.
- CI, release binaries and the Docker builder now use Go 1.27.5. The minimum
  Go version for source builds remains 1.26, and the runtime image is unchanged.

### Fixed

- `explain_rule` accepts catalog IDs containing hyphens, including `SC-EX-007`,
  while retaining the existing length limit and rejection of paths and shell syntax.

## [0.8.0] - 2026-07-01

Aligns mcp-aguara with the Aguara v0.27.0 backend (v0.25-v0.27) and
unlocks the npm install-trust surface through `scan_content`. The
npm-policy analyzer keys on the exact `.npmrc` basename, which the
filename sanitizer used to strip to `npmrc` - the same silent-drop
class fixed for `.cursorrules` in v0.7.0 - so the sanitizer now
preserves it.

### Added

- **npm install-trust posture via `scan_content`.** Passing
  `filename: ".npmrc"` now reaches the npm-policy analyzer (Aguara
  v0.25) and its four `NPM_*` rules: the `dangerously-allow-all-scripts`
  escape hatch (HIGH), unpinned `allow-scripts-pin` approvals, and
  `allow-git` / `allow-remote` relaxations. `package.json` content also
  reaches the analyzer's `allowScripts` policy checks alongside the
  existing pkgmeta rules. `.npmrc` joins the preserved-dotfile set in
  `sanitizeFilename` with regression tests pinning both the sanitizer
  exception and the end-to-end detection.
- **Official MCP Registry readiness.** The Docker image now carries the
  `io.modelcontextprotocol.server.name` ownership label and
  `server.json` declares the `ghcr.io/garagon/mcp-aguara:0.8.0` OCI
  package, so this release can be published to
  registry.modelcontextprotocol.io. The `server.json` version and OCI
  tag must be bumped together on every release.

### Changed

- **Aguara core v0.24.0 -> v0.27.0.** Catalog grows to 250 detections
  (193 YAML + 57 analyzer-emitted) across twelve analyzers; `list_rules`
  and `explain_rule` resolve the new `NPM_*` rules and the npm v12
  readiness INFO rules. No public API changes in core between v0.24.0
  and v0.27.0; scan behavior is otherwise unchanged. Terminal UX and
  fuzz-harness work in v0.27.0 is CLI/dev-side only and does not affect
  the library path the MCP uses.
- Tool descriptions and README updated to the 250-detection catalog and
  the twelve-analyzer coverage table.

## [0.7.0] - 2026-06-10

Aligns mcp-aguara with the Aguara v0.24.0 backend and unlocks the new
detection surfaces through `scan_content`. The agent layer Aguara added
between v0.19 and v0.24 is exactly the territory this MCP serves -- an
agent deciding whether to trust a cloned repo's configuration -- so this
release also fixes two filename-sanitization gaps that would have
silently kept those analyzers out of reach.

### Added

- **Claude Code settings posture via `scan_content`.** Passing
  `filename: ".claude/settings.json"` (or `settings.local.json`) now
  reaches the agent-policy analyzer and its eight `AGENTCFG_*` rules
  (category `agent-trust`): fetch-and-execute hooks, code-injection env
  vars, `bypassPermissions`, MCP auto-approval, broad or secret-read
  allow rules, repo-shipped credential helpers, weak default modes.
  `sanitizeFilename` previously stripped the path to a bare
  `settings.json`, which the analyzer ignores; the `.claude/` suffix is
  now preserved for exactly these two filenames, the same scoped
  exception the `.github/workflows/` prefix already has.
- **Agent instruction files as high-trust prompt surfaces.**
  `.cursorrules`, `.windsurfrules`, and `.clinerules` now keep their
  leading dot through sanitization, so they reach the prompt-injection
  analyzer and get the high-trust confidence weighting Aguara v0.24
  gives instruction files. Previously the sanitizer dropped the leading
  dot and the content was scanned as generic text. `AGENTS.md` and
  `copilot-instructions.md` already passed through intact.
- **pnpm supply-chain posture via `scan_content`.** Passing
  `filename: "pnpm-workspace.yaml"` reaches the pnpm-policy analyzer
  and its nine `PNPM_*` rules for settings weakened below the pnpm v11
  defaults (no sanitizer change needed; the basename was already
  preserved).
- **v0.24 regression suite** (`v024_regression_test.go`) pinning the
  new contract end to end through `sanitizeFilename`: agent-policy on
  `.claude/` paths, pnpm-policy on `pnpm-workspace.yaml`,
  instruction-dotfile routing, `agent-trust` category size, and
  analyzer-rule metadata via `explain_rule`.

### Aligned

- **Aguara core v0.18.2 -> v0.24.0.** No public API surface changes; no
  MCP input-schema changes. The catalog grows from 219 to 244 detections
  (193 YAML + 51 analyzer-emitted) across eleven analyzers: the bump
  inherits pyrisk and rsbuild (v0.22), the six Miasma-informed
  behavioral detections (v0.23), and pnpm-policy, agent-policy, and
  instruction-file weighting (v0.24).
- **Tool descriptions and README** updated to the v0.24.0 surface:
  catalog counts, analyzer lists, the new `agent-trust` category, and
  the filename hints that route content to the new analyzers.
- **`server.json`** reports `version: 0.7.0`.

## [0.6.1] - 2026-05-20

The v0.6.1 release aligns mcp-aguara with the Aguara v0.18.2 backend. It is a maintenance release: no new MCP tools, no change to existing tools' input schemas, no change to the binary name. The dependency bump pulls in core's redaction improvement for `MCPCFG_003` (hardcoded secrets in MCP server env blocks); the new rules added in Aguara v0.18.x are CLI-only (pnpm lockfile coverage, manual threat-intel snapshots for the May 2026 npm compromises) and do not change the MCP's tool surface.

### Aligned

- **Aguara core v0.17.0 -> v0.18.2.** No public API surface changes. The rulecatalog still totals 219 detections (193 YAML pattern rules + 26 analyzer-emitted), `explain_rule` continues to resolve both YAML and analyzer-emitted IDs.
- **`MCPCFG_003` now ships with `sensitive: true` from core.** Aguara core v0.18.0 marked the "Hardcoded secrets in MCP env block" rule sensitive at the YAML level, so `RedactSensitiveFindings` scrubs `MatchedText` in place before the finding reaches the MCP formatter. The MCP's defensive `formatScanResult` guard already covered this case via the `Sensitive=true` predicate, so this change is defense-in-depth across two layers rather than a behaviour change.
- **`server.json` aligned to the canonical repository.** The manifest now reports `version: 0.6.1` and the `io.github.garagon/mcp-aguara` identifier (the repository was renamed from `aguara-mcp` to `mcp-aguara` in v0.6.0; the manifest still pointed at the redirect). The `packages[]` entry was removed because the v0.2.0-era `.mcpb` artifact has not been regenerated on subsequent releases; a future release may reintroduce it under a build pipeline that tracks it.

### Added

- **`v018_regression_test.go`.** New regression test pinning the `MCPCFG_003` sensitivity contract end-to-end: feeds an MCP config containing a hardcoded `GITHUB_TOKEN` through `aguara.ScanContent`, asserts the resulting finding has `Sensitive=true`, and asserts `formatScanResult` redacts the literal secret to `[REDACTED]`. Mirrors the v0.17 regression file; locks the dep-bump intent.

### Out of scope (still deferred to v0.7.0)

- **`check_project` and `audit_project` MCP tools.** Repository-wide dependency checks (npm, PyPI, pnpm, Go, crates.io, Composer, RubyGems, Maven, NuGet, plus the manually-curated threat intel for the May 2026 AntV / Mini Shai-Hulud npm compromises) still require the Aguara CLI:

  ```bash
  aguara check .
  aguara audit . --ci
  ```

  These will land as MCP tools once Aguara core exposes a stable public `Check` API.

## [0.6.0] - 2026-05-17

The v0.6.0 release aligns mcp-aguara with the Aguara v0.17.0 backend. It is a maintenance + hardening release: no new MCP tools, no change to the existing tools' input schemas, no breaking change to the binary name. What changes is the surface mcp-aguara accurately advertises, the redaction guarantee on tool output, and the trust artifacts on the release pipeline.

### Aligned

- **Aguara core v0.14.4 -> v0.17.0.** Aguara core v0.17.0 ships three relevant changes: multi-ecosystem threat intel (npm, PyPI, Go, crates.io, Packagist, RubyGems, Maven, NuGet) from an OSV-derived snapshot for repository-wide dependency checks via the CLI, analyzer-emitted rule metadata via the rulecatalog (jsrisk / toxicflow / pkgmeta / ci-trust / NLP / rug-pull), and sensitivity-based in-place redaction of `Finding.MatchedText`. The MCP inherits the rulecatalog (now resolvable via `explain_rule`) and the in-place redaction (mirrored by the MCP's defensive guard). The OSV threat-intel snapshot is **not** linked into the MCP binary because v0.6.0 does not expose `check_project` / `audit_project` MCP tools; the snapshot lives in `internal/incident` which the MCP's dependency graph does not reach. Use the Aguara CLI for repository-wide dependency checks until a future release adds the wrapping MCP tools (see Out of scope below).
- **Catalog count.** `list_rules` now returns 219 detections (193 YAML pattern rules + 26 analyzer-emitted), up from 138 in v0.5.x.
- **`explain_rule` resolves analyzer IDs.** Both YAML rule IDs and analyzer-emitted IDs (e.g. `JS_DNS_TXT_EXFIL_001`, `GHA_PWN_REQUEST_001`, `MCP_007`) now return full metadata. Previously only YAML IDs resolved.
- **Repository URL normalized to canonical.** Module path, install URL, README references, and SECURITY advisory URL now point at `github.com/garagon/mcp-aguara` (the canonical name; `aguara-mcp` was a redirect from a prior rename). The binary name (`aguara-mcp`) is unchanged so existing `claude mcp add aguara -- aguara-mcp` configurations keep working.

### Added

- **Defensive Sensitive guard in `formatScanResult`.** The MCP's output formatter now replaces `matched_text` with `[REDACTED]` whenever the finding's `Sensitive=true` flag OR `credential-leak` category is set, mirroring exactly the predicate Aguara core's `RedactSensitiveFindings` applies. Idempotent when core has already scrubbed; defense-in-depth against a future core regression or a bypass of the in-place scrub. Locked by `redaction_test.go` with five regression tests (`TestMCPFormatScanResult_RedactsSensitiveMatchedText`, `TestMCPFormatScanResult_RedactsLegacyCredentialLeakCategory`, `TestMCPFormatScanResult_RedactsSensitiveContext`, `TestMCPFormatScanResult_PreservesNonSensitiveMatchedText`, plus error-path tests `TestMCP_ErrorPath_DoesNotLeakScanContent` and `TestMCP_ErrorPath_DoesNotLeakAbsolutePaths`).
- **`.github/workflows/` filename preservation.** Aguara v0.17 registers the ci-trust analyzer which only fires when the target path contains `.github/workflows/`. `sanitizeFilename` now preserves that segment anywhere in the input (including Windows separators and repo-relative or absolute paths) while still falling back to a hardened basename strip for path traversal under the segment. Without this fix, scan_content would silently miss every `GHA_*` finding (`GHA_PWN_REQUEST_001`, `GHA_CACHE_001`, `GHA_OIDC_001`, `GHA_CHECKOUT_001`) even though `list_rules` and `explain_rule` advertised them.
- **Signed multi-arch Docker image at `ghcr.io/garagon/mcp-aguara`.** New `Dockerfile` + `.github/workflows/docker.yml` produces a `linux/amd64,linux/arm64` runtime image signed at digest with Cosign keyless OIDC, with SBOM (SPDX) and SLSA Provenance (`mode=max`) attestations attached. Base images pinned by multi-arch index digest. Runs as non-root uid 10001.
- **GoReleaser keyless signing + SBOM.** `.goreleaser.yml` adds `-trimpath` for reproducible builds, signs `checksums.txt` with Cosign keyless via the release workflow's OIDC identity, and attaches an SPDX SBOM per archive via syft.
- **End-to-end release acceptance test (`.github/scripts/verify-release.sh`).** 6/6 acceptance script: download artifacts, cosign verify-blob on checksums, sha256 match, binary `--version` matches the tag, cosign verify the Docker image, `docker pull --platform linux/${ARCH}` + run + verify SBOM and SLSA Provenance present for that platform. `--platform` is explicit so Apple Silicon Rosetta fallback cannot false-pass an arm64 verification.
- **install.sh hardening + docker test (`make test-install-sh-docker`).** `install.sh` now uses `tar -xzof` so extraction works under `--cap-drop ALL` (no CAP_CHOWN), and the checksum verification fails closed if no `sha256sum`/`shasum` is available (previously it logged a warning and installed the binary unverified). A two-stage docker target locks both contracts: happy path under `--cap-drop ALL` exits 0, and a companion image with sha256 utilities removed exits non-zero with the documented "no sha256 verifier available" message.

### Changed

- **Updated tool descriptions.** All five tools' `Description` fields now communicate the v0.17 surface accurately: `scan_content` enumerates the content types covered (skills, READMEs, tool definitions, `package.json`, `.github/workflows/*.yml`, etc.) and the redaction contract; `check_mcp_config` names what gets detected; `list_rules` reports 219 detections and lists analyzers; `explain_rule` documents the YAML-vs-analyzer metadata difference; `discover_mcp` calls out the read-only / no-network contract. Tool names, input schemas, and read-only annotations are unchanged.

### Removed

- **`make install` Makefile target.** With the canonical module path, `go install .` would have produced a `mcp-aguara` binary instead of `aguara-mcp`, breaking the documented `claude mcp add` configuration. The `install.sh` path is the supported install method.
- **`go install` from the README quick start.** Same reason: under the new module path, `go install github.com/garagon/mcp-aguara@latest` produces a binary named `mcp-aguara`, which does not match the binary name `aguara-mcp` referenced by the rest of the documentation. May return in a future release behind a `cmd/aguara-mcp/` package layout.

### Out of scope (deferred to v0.7.0)

- **`check_project` and `audit_project` MCP tools** that would wrap Aguara's `aguara check .` and `aguara audit . --ci` commands. These require Aguara core to first expose a stable public `Check` API; until then, the Aguara CLI remains the supported path for repository-wide dependency checks. Use:

  ```bash
  aguara check .          # one-shot dependency surface check
  aguara audit . --ci     # CI gate combining scan + check
  ```

- **`update_intel` MCP tool** that would refresh the embedded threat-intel snapshot at runtime. Network surface; needs the same public Check API design.
- **Restructure to `cmd/aguara-mcp/`** so `go install github.com/garagon/mcp-aguara/cmd/aguara-mcp@latest` produces the correct binary name. Mechanical change but defers to a future release where the binary name story is revisited holistically.
