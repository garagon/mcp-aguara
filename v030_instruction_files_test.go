package main

import (
	"strings"
	"testing"
)

// Aguara v0.30 recognizes agent instruction files by directory. These tests
// pin which paths the filename sanitizer keeps and check each kept location
// against the embedded engine.

func TestV030_SanitizeFilename_InstructionLocations(t *testing.T) {
	cases := []struct{ in, want string }{
		{".github/copilot-instructions.md", ".github/copilot-instructions.md"},
		{"/tmp/repo/.github/copilot-instructions.md", ".github/copilot-instructions.md"},
		{`C:\repo\.cursor\rules\setup.md`, ".cursor/rules/setup.md"},
		{"repo/.claude/commands/deploy.md", ".claude/commands/deploy.md"},
		{"repo/.claude/commands/team/deploy.md", ".claude/commands/team/deploy.md"},
		{".CLAUDE/Agents/reviewer.md", ".claude/agents/reviewer.md"},
		{".github/instructions/my rules.instructions.md", ".github/instructions/myrules.instructions.md"},
		{".github/prompts/review.prompt.md", ".github/prompts/review.prompt.md"},
		{".roo/rules-code/style.md", ".roo/rules-code/style.md"},
		{".clinerules/01-general", ".clinerules/01-general"},
		{"repo/.rules", ".rules"},
		{".goosehints", ".goosehints"},
		{".roorules", ".roorules"},
		{".roorules-Code", ".roorules-code"},
		// Bare names the engine recognizes on their own.
		{"docs/AGENTS.md", "AGENTS.md"},
		{"x/.cursor/rules/setup.mdc", "setup.mdc"},
		// Not an instruction location: the basename strip applies.
		{".github/ISSUE_TEMPLATE/bug.md", "bug.md"},
		{".github/prompts/notes.md", "notes.md"},
		{".cursor/rules/sub/setup.md", "setup.md"},
		{".claude/commands/a/b/c/d/deep.md", "deep.md"},
		// Traversal inside an instruction location falls back.
		{".claude/commands/../../etc/passwd.md", "passwd.md"},
		{".clinerules/../x.md", "x.md"},
	}
	for _, c := range cases {
		if got := sanitizeFilename(c.in); got != c.want {
			t.Errorf("sanitizeFilename(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// Every instruction location the sanitizer keeps must be one the engine
// treats as an instruction file: a fenced command keeps its full severity
// there, while ordinary documentation lowers it one level. A location the
// engine stops recognizing fails here.
func TestV030_InstructionLocationsAreRecognizedByEngine(t *testing.T) {
	if got := v030Findings(t, map[string]any{"content": fencedInstall, "filename": "README.md"})["EXTDL_013"]; got != "HIGH/pattern" {
		t.Fatalf("control: fenced install in README.md = %q, want HIGH/pattern", got)
	}
	// copilot-instructions.md alone is not an instruction file in v0.30,
	// which is why the sanitizer keeps its directory.
	if got := v030Findings(t, map[string]any{"content": fencedInstall, "filename": "copilot-instructions.md"})["EXTDL_013"]; got != "HIGH/pattern" {
		t.Fatalf("control: bare copilot-instructions.md = %q, want HIGH/pattern", got)
	}
	var paths []string
	for _, loc := range instructionDirs {
		dir := append([]string(nil), loc.dir...)
		if loc.prefix {
			dir[len(dir)-1] += "code"
		}
		name := "setup"
		if len(loc.names) > 0 {
			name = loc.names[0]
		} else if loc.suffixes[0] != "" {
			name += loc.suffixes[0]
		}
		paths = append(paths, strings.Join(append(dir, name), "/"))
	}
	paths = append(paths, ".rules", ".goosehints", ".roorules", ".roorules-code", ".cursorrules")
	for _, p := range paths {
		t.Run(p, func(t *testing.T) {
			if got := sanitizeFilename("repo/" + p); got != p {
				t.Fatalf("sanitizeFilename kept %q, want %q", got, p)
			}
			if got := v030Findings(t, map[string]any{"content": fencedInstall, "filename": p})["EXTDL_013"]; got != "CRITICAL/pattern" {
				t.Errorf("EXTDL_013 = %q, want CRITICAL/pattern: the engine does not treat %s as an instruction file", got, p)
			}
		})
	}
}
