package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/garagon/aguara/discover"
)

// Aguara v0.30 discovery adds transports, URLs, headers, per-file warnings
// and unreadable configurations. These tests pin that the inventory reports
// them as counts and fixed values only.

func writeDiscoveryFixture(t *testing.T, path string, data string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
}

func TestV030_DiscoveryInventoryReportsRemoteServersWarningsAndUnreadableConfigs(t *testing.T) {
	home := isolatedDiscoveryHome(t)
	const secret = "synthetic-v030-discovery-secret-7f3c"
	cursor := map[string]any{"mcpServers": map[string]any{
		"local": map[string]any{
			"command": "npx", "args": []string{"-y", "server", "--token", secret},
			"env": map[string]string{"API_TOKEN": secret, "MODE": "fast"},
		},
		"remote": map[string]any{
			"type": "http", "url": "https://user:" + secret + "@api.example.invalid/mcp?key=" + secret,
			"headers": map[string]string{"Authorization": "Bearer " + secret, "X-Trace-" + secret: "1"},
		},
		"legacy":                  map[string]any{"url": "https://sse.example.invalid/sse"},
		"custom":                  map[string]any{"type": "custom-" + secret, "url": "wss://ws.example.invalid/" + secret},
		"numeric":                 map[string]any{"command": "node", "args": []any{1, map[string]any{"nested": true}}},
		"not-an-object-" + secret: "skip me",
	}}
	data, err := json.Marshal(cursor)
	if err != nil {
		t.Fatal(err)
	}
	writeDiscoveryFixture(t, filepath.Join(home, ".cursor", "mcp.json"), string(data), 0o600)
	// Zed's settings file allows comments, which discovery lists with a warning.
	writeDiscoveryFixture(t, filepath.Join(home, ".config", "zed", "settings.json"),
		"{\n  // "+secret+"\n  \"context_servers\": {}\n}\n", 0o600)
	locked := filepath.Join(home, ".gemini", "settings.json")
	writeDiscoveryFixture(t, locked, `{"mcpServers":{}}`, 0o600)
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o600) })
	lockedReadable := false
	if f, err := os.Open(locked); err == nil {
		_ = f.Close()
		lockedReadable = true
	}

	// The engine's own result carries the secret in warnings and fields;
	// the inventory must not.
	raw, err := discover.Scan()
	if err != nil {
		t.Fatal(err)
	}
	if rawJSON, _ := json.Marshal(raw); !strings.Contains(string(rawJSON), secret) {
		t.Fatal("fixture does not exercise the projection: the engine result holds no secret")
	}

	var text string
	logs := captureDiscoveryStderr(t, func() {
		var isError bool
		text, isError = callHandlerCtx(t, context.Background(), handleDiscoverMCP(true), map[string]any{})
		if isError {
			t.Errorf("discovery returned an error: %s", text)
		}
	})
	for _, private := range []string{secret, home, "API_TOKEN", "Authorization", "--token", "api.example.invalid"} {
		if strings.Contains(text+logs, private) {
			t.Errorf("discovery disclosed %q", private)
		}
	}

	var inv discoveryInventoryResult
	if err := json.Unmarshal([]byte(text), &inv); err != nil {
		t.Fatal(err)
	}
	byClient := map[string]discoveryClientInventory{}
	for _, c := range inv.Clients {
		byClient[c.Client] = c
	}
	cursorInv, ok := byClient["cursor"]
	if !ok || len(cursorInv.Servers) != 5 {
		t.Fatalf("expected five Cursor servers: %s", text)
	}
	if cursorInv.WarningCount < 2 {
		t.Errorf("warning_count = %d, want the skipped entry and the object argument counted", cursorInv.WarningCount)
	}
	transports := map[string]int{}
	urls, headers := 0, 0
	for _, s := range cursorInv.Servers {
		transports[s.Transport]++
		if s.URLPresent {
			urls++
		}
		headers += s.HeaderCount
	}
	if transports["stdio"] != 2 || transports["http"] != 1 || transports["remote"] != 1 || transports["other"] != 1 {
		t.Errorf("transports = %v, want 2 stdio, 1 http, 1 remote, 1 other", transports)
	}
	if urls != 3 || headers != 2 {
		t.Errorf("url_present = %d, header_count = %d; want 3 and 2", urls, headers)
	}
	if zed, ok := byClient["zed"]; !ok || len(zed.Servers) != 0 || zed.WarningCount != 1 {
		t.Errorf("a config that does not parse as JSON must be listed with one warning: %+v", zed)
	}
	if lockedReadable {
		t.Log("permissions not enforced; unreadable config not exercised")
		return
	}
	if len(inv.Unreadable) != 1 || inv.Unreadable[0].Client != "gemini-cli" || inv.Unreadable[0].Reason != "permission_denied" {
		t.Errorf("unreadable = %+v, want the Gemini CLI config with permission_denied", inv.Unreadable)
	}
}

func TestV030_DiscoveryInventoryArraysAreNeverNull(t *testing.T) {
	isolatedDiscoveryHome(t)
	text, isError := callHandlerCtx(t, context.Background(), handleDiscoverMCP(false), map[string]any{})
	if isError || !strings.Contains(text, `"clients": []`) || !strings.Contains(text, `"unreadable": []`) {
		t.Errorf("empty inventory must carry empty arrays: %s", text)
	}
}

func TestV030_DiscoveryClientNamesCoverKnownClients(t *testing.T) {
	for _, c := range discover.KnownClients() {
		if got := discoveryClientName(c.Name); got != c.Name {
			t.Errorf("known client %q is reported as %q", c.Name, got)
		}
	}
}
