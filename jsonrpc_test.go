package main

import (
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
)

// Exercise the SDK decoder used by stdio, before tool handlers receive arguments.
// GO-2026-4770: an unknown field must not override a protocol field.
func TestJSONRPCExactFieldNames(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire string
	}{
		{"ordinary", `{"jsonrpc":"2.0","id":1,"method":"ping"}`},
		{"distinct key", `{"jsonrpc":"2.0","id":1,"method":"ping","method\u0000":"other"}`},
		{"escaped spelling", `{"jsonrpc":"2.0","id":1,"meth\u006fd":"ping"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg, err := jsonrpc.DecodeMessage([]byte(tc.wire))
			if err != nil {
				t.Fatal(err)
			}
			req, ok := msg.(*jsonrpc.Request)
			if !ok || req.Method != "ping" {
				t.Fatalf("expected a ping request, got %#v", msg)
			}
		})
	}
}
