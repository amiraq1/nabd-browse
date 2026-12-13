package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"testing"

	"github.com/amiraq1/nabd-browse/internal/safety"
)

// wrongTypeValue returns a JSON value whose type differs from the declared
// schema type, so strict decoding must reject it.
func wrongTypeValue(schemaType string) any {
	switch schemaType {
	case "string":
		return 12345
	case "integer", "number":
		return "not-a-number"
	case "boolean":
		return "not-a-bool"
	case "array", "object":
		return "not-a-container"
	default:
		return struct{ X int }{1}
	}
}

// validValueFor returns a plausible value of the declared schema type.
func validValueFor(schemaType string) any {
	switch schemaType {
	case "integer", "number":
		return 1
	case "boolean":
		return true
	case "array":
		return []any{}
	case "object":
		return map[string]any{}
	default:
		return "x"
	}
}

func newSchemaTestServer(t *testing.T) *Server {
	t.Helper()
	backend := &fakeMCPBackend{
		sessions: map[string]*fakeMCPSession{},
		store:    safety.NewApprovalStore(safety.ApprovalConfig{}),
	}
	srv, err := NewServer(Config{
		Backend: backend,
		SecretResolver: func(string) (string, error) {
			return "", safety.NewPolicyDenied("SECRET_REF_NOT_FOUND", "not configured")
		},
		Stderr: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func schemaProps(t *testing.T, tool Tool) (props map[string]string, required []string) {
	t.Helper()
	props = map[string]string{}
	raw, _ := tool.InputSchema["properties"].(map[string]any)
	for name, v := range raw {
		def, _ := v.(map[string]any)
		typ, _ := def["type"].(string)
		props[name] = typ
	}
	required, _ = tool.InputSchema["required"].([]string)
	return props, required
}

// TestMCPToolArgumentValidationTable drives every registered tool with
// malformed arguments and requires a JSON-RPC -32602 error each time, so a
// bad call can never reach the backend. Cases are derived from MVPRegistry so a
// new tool is covered automatically.
func TestMCPToolArgumentValidationTable(t *testing.T) {
	srv := newSchemaTestServer(t)
	tools := MVPRegistry()
	if len(tools) != 12 {
		t.Fatalf("MVPRegistry() has %d tools, want 12", len(tools))
	}

	for _, tool := range tools {
		props, required := schemaProps(t, tool)
		names := make([]string, 0, len(props))
		for n := range props {
			names = append(names, n)
		}
		sort.Strings(names)

		base := map[string]any{}
		for _, n := range required {
			base[n] = validValueFor(props[n])
		}

		type tc struct {
			name string
			args json.RawMessage
		}
		var cases []tc
		add := func(name string, m map[string]any) {
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatalf("marshal %s: %v", name, err)
			}
			cases = append(cases, tc{name, b})
		}

		// extra: unknown field on top of a valid base.
		extra := cloneArgs(base)
		extra["definitely_not_a_field"] = true
		add("extra field", extra)

		// wrong type: each declared property in turn.
		for _, n := range names {
			m := cloneArgs(base)
			m[n] = wrongTypeValue(props[n])
			add("wrong type "+n, m)
		}

		// missing: each required property in turn.
		for _, n := range required {
			m := cloneArgs(base)
			delete(m, n)
			add("missing "+n, m)
		}

		// not an object / trailing data.
		cases = append(cases,
			tc{"array instead of object", json.RawMessage(`[]`)},
			tc{"string instead of object", json.RawMessage(`"x"`)},
			tc{"trailing data", json.RawMessage(`{} {}`)},
		)

		for _, c := range cases {
			t.Run(fmt.Sprintf("%s/%s", tool.Name, c.name), func(t *testing.T) {
				res, rpcErr := srv.callTool(context.Background(), tool.Name, c.args)
				if rpcErr == nil {
					t.Fatalf("args %s: want rpc error -32602, got result %v", c.args, res)
				}
				if rpcErr.Code != -32602 {
					t.Fatalf("args %s: rpc code = %d (%s), want -32602", c.args, rpcErr.Code, rpcErr.Message)
				}
			})
		}
	}
}

func cloneArgs(m map[string]any) map[string]any {
	out := make(map[string]any, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	return out
}
