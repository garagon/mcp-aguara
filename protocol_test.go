package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Exercise the same stream codec as stdio without letting an SDK client
// automatically pick a protocol version.
type wireClient struct {
	t       *testing.T
	enc     *json.Encoder
	dec     *json.Decoder
	version string
	id      int
	private []string
}

func newWireClient(t *testing.T, version string, private ...string) *wireClient {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	server := mcp.NewServer(&mcp.Implementation{Name: "aguara", Version: "test"}, nil)
	RegisterTools(server, false)
	client, peer := net.Pipe()
	deadline, _ := ctx.Deadline()
	if err := client.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Run(ctx, &mcp.IOTransport{Reader: peer, Writer: peer}) }()
	t.Cleanup(func() {
		_ = client.Close()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("server exit: %v", err)
			}
		case <-ctx.Done():
			t.Error("server did not exit on EOF")
		}
	})
	return &wireClient{t: t, enc: json.NewEncoder(client), dec: json.NewDecoder(client), version: version, private: private}
}

func (c *wireClient) request(method string, params map[string]any) json.RawMessage {
	t := c.t
	t.Helper()
	c.id++
	modern := c.version == "2026-07-28"
	if modern {
		params["_meta"] = map[string]any{
			"io.modelcontextprotocol/protocolVersion":    c.version,
			"io.modelcontextprotocol/clientInfo":         map[string]string{"name": "test", "version": "1"},
			"io.modelcontextprotocol/clientCapabilities": map[string]any{},
		}
	}
	if err := c.enc.Encode(map[string]any{"jsonrpc": "2.0", "id": c.id, "method": method, "params": params}); err != nil {
		t.Fatal(err)
	}
	for {
		var raw json.RawMessage
		if err := c.dec.Decode(&raw); err != nil {
			t.Fatal(err)
		}
		for _, private := range c.private {
			if bytes.Contains(raw, []byte(private)) {
				t.Fatalf("private fixture value in %s response", method)
			}
		}
		var msg struct {
			JSONRPC string
			ID      *int
			Method  string
			Result  json.RawMessage
			Error   json.RawMessage
		}
		if err := json.Unmarshal(raw, &msg); err != nil {
			t.Fatal(err)
		}
		if msg.ID == nil && msg.Method == "notifications/tools/list_changed" && !modern {
			continue
		}
		if msg.JSONRPC != "2.0" || msg.ID == nil || *msg.ID != c.id || msg.Error != nil || msg.Result == nil {
			t.Fatalf("unexpected JSON-RPC response to %s", method)
		}
		if modern {
			var r struct{ ResultType string }
			if err := json.Unmarshal(msg.Result, &r); err != nil || r.ResultType != "complete" {
				t.Fatalf("%s did not complete", method)
			}
		}
		return msg.Result
	}
}

func (c *wireClient) start() {
	t := c.t
	t.Helper()
	if c.version == "2026-07-28" {
		var d struct{ SupportedVersions []string }
		if err := json.Unmarshal(c.request("server/discover", map[string]any{}), &d); err != nil || !slices.Contains(d.SupportedVersions, c.version) {
			t.Fatal("protocol missing from discovery")
		}
	} else {
		var init struct{ ProtocolVersion string }
		raw := c.request("initialize", map[string]any{
			"protocolVersion": c.version,
			"clientInfo":      map[string]string{"name": "test", "version": "1"},
			"capabilities":    map[string]any{},
		})
		if err := json.Unmarshal(raw, &init); err != nil || init.ProtocolVersion != c.version {
			t.Fatal("unexpected negotiated protocol")
		}
		if err := c.enc.Encode(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
			t.Fatal(err)
		}
	}
}

func (c *wireClient) call(name string, args map[string]string, wantError bool) string {
	t := c.t
	t.Helper()
	raw := c.request("tools/call", map[string]any{"name": name, "arguments": args})
	var r struct {
		IsError bool
		Content []struct{ Type, Text string }
	}
	if err := json.Unmarshal(raw, &r); err != nil || r.IsError != wantError || len(r.Content) != 1 || r.Content[0].Type != "text" {
		t.Fatalf("unexpected result for %s", name)
	}
	return r.Content[0].Text
}

func TestMCPWireCompatibility(t *testing.T) {
	for _, version := range []string{"2025-06-18", "2025-11-25", "2026-07-28"} {
		t.Run(version, func(t *testing.T) {
			home := isolatedDiscoveryHome(t)
			const marker = "synthetic-config-token-92ab"
			const cfg = `{"mcpServers":{"private-server":{"command":"node","env":{"API_TOKEN":"` + marker + `"}}}}`
			writeDiscoveryFixture(t, filepath.Join(home, ".cursor", "mcp.json"), cfg, 0o600)

			c := newWireClient(t, version, marker, "private-server", home)
			c.start()

			var list struct {
				Tools []struct {
					Name        string
					Annotations mcp.ToolAnnotations
				}
			}
			if err := json.Unmarshal(c.request("tools/list", map[string]any{}), &list); err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, tool := range list.Tools {
				a := tool.Annotations
				if !a.ReadOnlyHint || a.DestructiveHint == nil || *a.DestructiveHint || a.OpenWorldHint == nil || *a.OpenWorldHint {
					t.Fatalf("unexpected access hints for %s", tool.Name)
				}
				names = append(names, tool.Name)
			}
			slices.Sort(names)
			if !slices.Equal(names, []string{"check_mcp_config", "discover_mcp", "explain_rule", "list_rules", "scan_content"}) {
				t.Fatalf("unexpected tools: %v", names)
			}

			inventory := c.call("discover_mcp", map[string]string{}, false)
			var inv discoveryInventoryResult
			if err := json.Unmarshal([]byte(inventory), &inv); err != nil || !inv.Redacted || inv.ScanStatus != "not_scanned" || len(inv.Clients) != 1 || len(inv.Clients[0].Servers) != 1 {
				t.Fatal("invalid discovery inventory")
			}
			c.call("check_mcp_config", map[string]string{"config": inventory}, true)

			result := decodeV030(t, c.call("check_mcp_config", map[string]string{"config": cfg}, false))
			if result.Complete == nil || !*result.Complete || len(result.Findings) != 1 || result.Findings[0].RuleID != "MCPCFG_003" {
				t.Fatal("credential finding missing from redacted result")
			}
			clean := decodeV030(t, c.call("scan_content", map[string]string{"content": "Summarize the release notes."}, false))
			if clean.Complete == nil || !*clean.Complete || clean.Verdict != "clean" {
				t.Fatal("unexpected verdict for clean content")
			}

			type rule struct{ ID string }
			var detail rule
			explanation := c.call("explain_rule", map[string]string{"rule_id": "SC-EX-007"}, false)
			if err := json.Unmarshal([]byte(explanation), &detail); err != nil || detail.ID != "SC-EX-007" {
				t.Fatal("missing rule explanation")
			}
			var rules []rule
			catalog := c.call("list_rules", map[string]string{"category": "supply-chain-exfil"}, false)
			if err := json.Unmarshal([]byte(catalog), &rules); err != nil || !slices.Contains(rules, detail) {
				t.Fatal("explained rule missing from catalog")
			}
		})
	}
}
