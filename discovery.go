package main

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/garagon/aguara/discover"
)

type discoveryServerInventory struct {
	ID               string `json:"id"`
	CommandPresent   bool   `json:"command_present"`
	ArgumentCount    int    `json:"argument_count"`
	EnvironmentCount int    `json:"environment_count"`
	// Transport is one of stdio, sse, http, streamable-http, remote or
	// other; the configured spelling is not passed through.
	Transport   string `json:"transport"`
	URLPresent  bool   `json:"url_present"`
	HeaderCount int    `json:"header_count"`
}

type discoveryClientInventory struct {
	ID      string                     `json:"id"`
	Client  string                     `json:"client"`
	Servers []discoveryServerInventory `json:"servers"`
	// WarningCount counts entries of the config that were not in the
	// expected shape, or a config that could not be parsed at all (then
	// it has no servers). The warnings themselves are withheld because
	// they name servers.
	WarningCount int `json:"warning_count"`
}

// discoveryUnreadableInventory is a client config that exists but could
// not be read; its servers are unknown.
type discoveryUnreadableInventory struct {
	ID     string `json:"id"`
	Client string `json:"client"`
	// Reason is one of not_regular, too_large, permission_denied or
	// unreadable.
	Reason string `json:"reason"`
}

type discoveryInventoryResult struct {
	Kind       string                         `json:"kind"`
	Redacted   bool                           `json:"redacted"`
	ScanStatus string                         `json:"scan_status"`
	Notice     string                         `json:"notice"`
	Clients    []discoveryClientInventory     `json:"clients"`
	Unreadable []discoveryUnreadableInventory `json:"unreadable"`
}

// Project only structural metadata and closed values. Any config string,
// including a name, an environment key, a transport or a warning (which
// names servers), can contain credentials or instructions for the MCP
// client.
func discoveryInventory(result *discover.Result) discoveryInventoryResult {
	out := discoveryInventoryResult{
		Kind: "aguara.discovery-inventory", Redacted: true, ScanStatus: "not_scanned",
		Notice: "Best-effort inventory, not a security scan. Configs listed under unreadable exist but could not be read, so their servers are unknown. " +
			"A config with warnings had entries discovery could not read in the expected shape. Unsupported configs are not listed. " +
			"IDs are response-local. Original configuration is required for scanning.",
		Clients:    make([]discoveryClientInventory, 0, len(result.Clients)),
		Unreadable: make([]discoveryUnreadableInventory, 0, len(result.Unreadable)),
	}
	for i, client := range result.Clients {
		item := discoveryClientInventory{
			ID: fmt.Sprintf("config-%d", i+1), Client: discoveryClientName(client.Client),
			Servers:      make([]discoveryServerInventory, 0, len(client.Servers)),
			WarningCount: len(client.Warnings),
		}
		for j, server := range client.Servers {
			item.Servers = append(item.Servers, discoveryServerInventory{
				ID: fmt.Sprintf("server-%d", j+1), CommandPresent: server.Command != "",
				ArgumentCount: len(server.Args), EnvironmentCount: len(server.Env),
				Transport: discoveryTransport(server), URLPresent: server.URL != "",
				HeaderCount: len(server.Headers),
			})
		}
		out.Clients = append(out.Clients, item)
	}
	for i, u := range result.Unreadable {
		out.Unreadable = append(out.Unreadable, discoveryUnreadableInventory{
			ID: fmt.Sprintf("unreadable-%d", i+1), Client: discoveryClientName(u.Client),
			Reason: discoveryUnreadableReason(u),
		})
	}
	return out
}

func discoveryClientName(name string) string {
	switch name {
	case "claude-desktop", "cursor", "vscode", "cline", "windsurf", "openclaw",
		"opencode", "zed", "amp", "gemini-cli", "copilot-cli", "amazon-q",
		"claude-code", "roo-code", "kilo-code", "boltai", "jetbrains":
		return name
	default:
		return "other"
	}
}

// discoveryTransport maps the configured transport to a closed set. The
// engine leaves it empty for a local (stdio) server and sets "remote" for
// a server that gives only a URL.
func discoveryTransport(server discover.MCPServer) string {
	switch t := strings.ToLower(strings.TrimSpace(server.Transport)); t {
	case "":
		if server.URL != "" {
			return "remote"
		}
		return "stdio"
	case "stdio", "sse", "http", "remote":
		return t
	case "streamable-http", "streamable_http", "streamablehttp":
		return "streamable-http"
	default:
		return "other"
	}
}

// discoveryUnreadableReason classifies why a config could not be read
// without passing through the engine's text, which names the path.
func discoveryUnreadableReason(u discover.UnreadableConfig) string {
	switch {
	case u.Mode != 0:
		return "not_regular"
	case strings.HasPrefix(u.Reason, "exceeds the "):
		return "too_large"
	case errors.Is(u.Err, fs.ErrPermission):
		return "permission_denied"
	default:
		return "unreadable"
	}
}
