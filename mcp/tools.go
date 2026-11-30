package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// Tool represents an MCP Tool entry returned by tools/list.
type Tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func refProp() map[string]any {
	return map[string]any{
		"type":        "integer",
		"minimum":     1,
		"description": "Explicit numeric element reference from the latest snapshot.",
	}
}

func stringProp(desc string) map[string]any {
	return map[string]any{
		"type":        "string",
		"minLength":   1,
		"description": desc,
	}
}

func optionalStringProp(desc string) map[string]any {
	return map[string]any{
		"type":        "string",
		"description": desc,
	}
}

func toolSchema(props map[string]any, required ...string) map[string]any {
	if required == nil {
		required = []string{}
	}
	return map[string]any{
		"type":                 "object",
		"properties":           props,
		"required":             required,
		"additionalProperties": false,
	}
}

// MVPRegistry returns the 12 approved MVP MCP tools matching docs/design.md §7.3
// and the strict security boundaries (no approve, eval, expand, or resolve_unknown).
func MVPRegistry() []Tool {
	return []Tool{
		{
			Name:        "browser_start",
			Description: "Start a guarded headless browser session and return session_id.",
			InputSchema: toolSchema(map[string]any{
				"mode": map[string]any{
					"type":        "string",
					"enum":        []string{"interactive-approval", "read-only", "custom"},
					"description": "Safety mode (default interactive-approval).",
				},
				"profile": map[string]any{
					"type":        "string",
					"enum":        []string{"ephemeral", "persistent"},
					"description": "Profile lifecycle mode (default ephemeral).",
				},
				"user_data_dir": optionalStringProp("Explicit directory when profile is persistent."),
			}),
		},
		{
			Name:        "browser_close",
			Description: "Close an active browser session and clean up ephemeral state.",
			InputSchema: toolSchema(map[string]any{
				"session_id": stringProp("Target session ID."),
			}, "session_id"),
		},
		{
			Name:        "browser_goto",
			Description: "Navigate the session to a public http/https URL.",
			InputSchema: toolSchema(map[string]any{
				"session_id":  stringProp("Target session ID."),
				"url":         stringProp("Destination http/https URL."),
				"approval_id": optionalStringProp("Opaque out-of-band human approval token when retrying APPROVAL_REQUIRED."),
				"intent":      optionalStringProp("Short summary of agent intent (treated as untrusted metadata)."),
			}, "session_id", "url"),
		},
		{
			Name:        "browser_snapshot",
			Description: "Capture the current sanitized JSON accessibility tree snapshot (untrusted_data: true).",
			InputSchema: toolSchema(map[string]any{
				"session_id": stringProp("Target session ID."),
				"interactive_only": map[string]any{
					"type":        "boolean",
					"description": "When true, return only interactive controls and report omitted reading nodes in filtered_count.",
				},
			}, "session_id"),
		},
		{
			Name:        "browser_extract",
			Description: "Extract sanitized readable content from the accessibility tree without JavaScript evaluation.",
			InputSchema: toolSchema(map[string]any{
				"session_id": stringProp("Target session ID."),
				"format": map[string]any{
					"type":        "string",
					"enum":        []string{"text", "markdown"},
					"description": "Extraction output format: 'text' (default) or 'markdown'.",
				},
			}, "session_id"),
		},
		{
			Name:        "browser_click",
			Description: "Click an element identified by explicit snapshot_id and numeric ref.",
			InputSchema: toolSchema(map[string]any{
				"session_id":  stringProp("Target session ID."),
				"snapshot_id": stringProp("Latest snapshot ID."),
				"ref":         refProp(),
				"approval_id": optionalStringProp("Opaque out-of-band human approval token when retrying APPROVAL_REQUIRED."),
				"intent":      optionalStringProp("Short summary of agent intent."),
			}, "session_id", "snapshot_id", "ref"),
		},
		{
			Name:        "browser_fill",
			Description: "Fill a single input ref. Sensitive fields (password, cc-*, one-time-code) require secret_ref and reject inline value.",
			InputSchema: toolSchema(map[string]any{
				"session_id":  stringProp("Target session ID."),
				"snapshot_id": stringProp("Latest snapshot ID."),
				"ref":         refProp(),
				"value":       optionalStringProp("Non-sensitive literal value (rejected on password/cc-*/one-time-code fields)."),
				"secret_ref":  optionalStringProp("Host-configured secret reference name resolved out-of-band."),
				"approval_id": optionalStringProp("Opaque out-of-band human approval token when retrying APPROVAL_REQUIRED."),
				"intent":      optionalStringProp("Short summary of agent intent."),
			}, "session_id", "snapshot_id", "ref"),
		},
		{
			Name:        "browser_fill_form",
			Description: "Fill multiple form refs on a single snapshot_id sequentially.",
			InputSchema: toolSchema(map[string]any{
				"session_id":  stringProp("Target session ID."),
				"snapshot_id": stringProp("Latest snapshot ID."),
				"fields": map[string]any{
					"type":     "array",
					"minItems": 1,
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"ref":        refProp(),
							"value":      optionalStringProp("Non-sensitive literal value."),
							"secret_ref": optionalStringProp("Host-configured secret reference name."),
						},
						"required":             []string{"ref"},
						"additionalProperties": false,
					},
				},
				"approval_id": optionalStringProp("Opaque out-of-band human approval token when retrying APPROVAL_REQUIRED."),
				"intent":      optionalStringProp("Short summary of agent intent."),
			}, "session_id", "snapshot_id", "fields"),
		},
		{
			Name:        "browser_select",
			Description: "Choose an option on a select/combobox ref.",
			InputSchema: toolSchema(map[string]any{
				"session_id":  stringProp("Target session ID."),
				"snapshot_id": stringProp("Latest snapshot ID."),
				"ref":         refProp(),
				"option":      optionalStringProp("Option value or label to select."),
				"approval_id": optionalStringProp("Opaque out-of-band human approval token when retrying APPROVAL_REQUIRED."),
				"intent":      optionalStringProp("Short summary of agent intent."),
			}, "session_id", "snapshot_id", "ref", "option"),
		},
		{
			Name:        "browser_press",
			Description: "Press a keyboard key on an element ref.",
			InputSchema: toolSchema(map[string]any{
				"session_id":  stringProp("Target session ID."),
				"snapshot_id": stringProp("Latest snapshot ID."),
				"ref":         refProp(),
				"key":         stringProp("Key name (e.g., Enter, Tab, Escape)."),
				"approval_id": optionalStringProp("Opaque out-of-band human approval token when retrying APPROVAL_REQUIRED."),
				"intent":      optionalStringProp("Short summary of agent intent."),
			}, "session_id", "snapshot_id", "ref", "key"),
		},
		{
			Name:        "browser_scroll",
			Description: "Scroll a referenced element (when ref is given) or the entire page (when ref is omitted) under snapshot_id.",
			InputSchema: toolSchema(map[string]any{
				"session_id":  stringProp("Target session ID."),
				"snapshot_id": stringProp("Latest snapshot ID."),
				"ref":         refProp(),
				"direction": map[string]any{
					"type":        "string",
					"enum":        []string{"up", "down", "left", "right"},
					"description": "Scroll direction.",
				},
				"intent": optionalStringProp("Short summary of agent intent."),
			}, "session_id", "snapshot_id", "direction"),
		},
		{
			Name:        "browser_screenshot",
			Description: "Capture a PNG screenshot of the current page (inherits page sensitivity).",
			InputSchema: toolSchema(map[string]any{
				"session_id":  stringProp("Target session ID."),
				"approval_id": optionalStringProp("Opaque out-of-band human approval token when retrying APPROVAL_REQUIRED."),
				"intent":      optionalStringProp("Short summary of agent intent."),
			}, "session_id"),
		},
	}
}

func decodeStrictArgs(raw json.RawMessage, dst any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage(`{}`)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	if dec.More() {
		return fmt.Errorf("invalid arguments: trailing data")
	}
	return nil
}

func requireNonEmpty(field, val string) error {
	if strings.TrimSpace(val) == "" {
		return fmt.Errorf("%s is required", field)
	}
	return nil
}
