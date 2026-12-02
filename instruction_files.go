package main

import "strings"

// Agent instruction files that aguara (v0.30) recognizes by their
// directory. Instruction files are scanned with the Markdown rules, their
// fenced commands keep full severity because the agent is told to run
// them, and the prompt-injection analyzer weights them as high-trust
// surfaces. Files recognized by name alone (AGENTS.md, CLAUDE.md,
// GEMINI.md, .cursorrules, .rules, any .mdc file, ...) survive the basename
// strip and need no entry here; since aguara v0.30 `copilot-instructions.md`
// counts only under `.github/`, so it does.
//
// The table mirrors the directory conventions aguara documents for each
// tool. TestV030_InstructionLocationsAreRecognizedByEngine checks every entry
// against the embedded engine, so an entry the engine stops recognizing
// fails the build; a location the engine adds needs a new entry.

// instructionDir is one directory convention: files directly inside dir
// (lowercased directory names, outermost first) whose name ends with one
// of suffixes or equals one of names. With prefix, the last element of dir
// only has to start with it (Roo Code's rules-<mode>). With recursive,
// files in subdirectories count too.
type instructionDir struct {
	dir       []string
	prefix    bool
	recursive bool
	suffixes  []string
	names     []string
}

var (
	instructionMarkdown = []string{".md"}
	// instructionText also accepts an extensionless name such as
	// "01-general" ("" suffix).
	instructionText = []string{".md", ".markdown", ".txt", ""}
)

var instructionDirs = []instructionDir{
	// Cursor project rules (.md; .mdc is recognized by extension) and
	// subagents.
	{dir: []string{".cursor", "rules"}, suffixes: instructionMarkdown},
	{dir: []string{".cursor", "agents"}, suffixes: instructionMarkdown},
	// Windsurf and Devin rules.
	{dir: []string{".windsurf", "rules"}, suffixes: instructionMarkdown},
	{dir: []string{".devin", "rules"}, suffixes: instructionMarkdown},
	{dir: []string{".windsurf"}, names: []string{"global_rules.md"}},
	{dir: []string{".devin"}, names: []string{"global_rules.md"}},
	// Cline rules directories.
	{dir: []string{".clinerules"}, recursive: true, suffixes: instructionText},
	{dir: []string{".cline", "rules"}, recursive: true, suffixes: instructionText},
	// Roo Code workspace and mode-specific rules.
	{dir: []string{".roo", "rules"}, recursive: true, suffixes: instructionText},
	{dir: []string{".roo", "rules-"}, prefix: true, recursive: true, suffixes: instructionText},
	// Kiro steering files and custom agents.
	{dir: []string{".kiro", "steering"}, suffixes: instructionMarkdown},
	{dir: []string{".kiro", "agents"}, suffixes: instructionMarkdown},
	// GitHub Copilot repository instructions, path-specific instructions,
	// prompt files and custom agents.
	{dir: []string{".github"}, names: []string{"copilot-instructions.md"}},
	{dir: []string{".github", "instructions"}, recursive: true, suffixes: []string{".instructions.md"}},
	{dir: []string{".github", "prompts"}, suffixes: []string{".prompt.md"}},
	{dir: []string{".github", "agents"}, suffixes: instructionMarkdown},
	// Claude Code rules, subagents and slash commands.
	{dir: []string{".claude", "rules"}, recursive: true, suffixes: instructionMarkdown},
	{dir: []string{".claude", "agents"}, recursive: true, suffixes: instructionMarkdown},
	{dir: []string{".claude", "commands"}, recursive: true, suffixes: instructionMarkdown},
	// Gemini CLI subagents and system prompt override.
	{dir: []string{".gemini", "agents"}, suffixes: instructionMarkdown},
	{dir: []string{".gemini"}, names: []string{"system.md"}},
	// Continue rules.
	{dir: []string{".continue", "rules"}, suffixes: instructionMarkdown},
	// JetBrains AI Assistant rules and Junie guidelines.
	{dir: []string{".aiassistant", "rules"}, suffixes: instructionMarkdown},
	{dir: []string{".junie"}, names: []string{"guidelines.md", "playbook.md"}},
	{dir: []string{".junie", "guidelines"}, recursive: true, suffixes: instructionMarkdown},
	{dir: []string{".junie", "rules"}, suffixes: instructionMarkdown},
}

// maxInstructionSubdirs bounds how many subdirectories below a recursive
// convention's directory are kept.
const maxInstructionSubdirs = 3

// instructionLocation returns the path from the tool directory to the file
// when normalized (slash-separated) names an instruction file by its
// location, with every kept segment restricted to the filename allowlist.
// A `.` or `..` segment in the kept part, or a path that only qualifies
// before sanitization, is not kept.
func instructionLocation(normalized string) (string, bool) {
	segs := strings.Split(normalized, "/")
	if len(segs) < 2 {
		return "", false
	}
	rawBase := segs[len(segs)-1]
	if strings.Trim(safeFilenameChars.ReplaceAllString(rawBase, ""), ".") == "" {
		return "", false
	}
	base := sanitizeBasename(rawBase)
	dirs := make([]string, len(segs)-1)
	for i, s := range segs[:len(segs)-1] {
		dirs[i] = safeFilenameChars.ReplaceAllString(strings.ToLower(s), "")
	}
	for _, c := range instructionDirs {
		start, ok := c.match(dirs, strings.ToLower(base))
		if !ok {
			continue
		}
		kept := dirs[start:]
		for _, d := range kept {
			if strings.Trim(d, ".") == "" || len(d) > 64 {
				return "", false
			}
		}
		return strings.Join(append(append([]string(nil), kept...), base), "/"), true
	}
	return "", false
}

// match reports where in dirs the convention's directory chain starts, for
// a file named base (lowercased) inside dirs (lowercased).
func (c instructionDir) match(dirs []string, base string) (int, bool) {
	if !c.fileMatches(base) {
		return 0, false
	}
	n := len(c.dir)
	for end := len(dirs); end >= n; end-- {
		if end != len(dirs) && (!c.recursive || len(dirs)-end > maxInstructionSubdirs) {
			return 0, false
		}
		if c.chainAt(dirs, end-n) {
			return end - n, true
		}
	}
	return 0, false
}

func (c instructionDir) chainAt(dirs []string, start int) bool {
	for i, want := range c.dir {
		got := dirs[start+i]
		if c.prefix && i == len(c.dir)-1 {
			if !strings.HasPrefix(got, want) {
				return false
			}
			continue
		}
		if got != want {
			return false
		}
	}
	return true
}

func (c instructionDir) fileMatches(base string) bool {
	if len(c.names) > 0 {
		for _, n := range c.names {
			if base == n {
				return true
			}
		}
		return false
	}
	for _, s := range c.suffixes {
		switch {
		case s == "":
			if !strings.Contains(base, ".") {
				return true
			}
		case strings.HasSuffix(base, s) && len(base) > len(s):
			return true
		}
	}
	return false
}
