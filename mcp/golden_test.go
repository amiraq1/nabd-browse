package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/amiraq1/nabd-browse/internal/agent"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

var updateGoldens = flag.Bool("update", false, "update MCP contract golden files in mcp/testdata")

func assertOrUpdateGolden(t *testing.T, name string, val any) {
	t.Helper()
	got, err := json.MarshalIndent(val, "", "  ")
	if err != nil {
		t.Fatalf("marshal golden %s: %v", name, err)
	}
	got = append(got, '\n')
	path := filepath.Join("testdata", name)
	if *updateGoldens {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v (run with -update in Phase A only if establishing baseline)", path, err)
	}
	wantNorm := strings.ReplaceAll(string(want), "\r\n", "\n")
	if string(got) != wantNorm {
		t.Fatalf("MCP contract golden %s mismatch!\n--- got ---\n%s\n--- want ---\n%s", path, string(got), wantNorm)
	}
}

func TestMCPContractGoldens(t *testing.T) {
	store := safety.NewApprovalStore(safety.ApprovalConfig{})
	backend := &fakeMCPBackend{sessions: map[string]*fakeMCPSession{}, store: store}
	srv, err := NewServer(Config{
		Backend: backend,
		SecretResolver: func(name string) (string, error) {
			if name == "db_pass" {
				return "S3cr3t!Pass", nil
			}
			return "", safety.NewPolicyDenied("SECRET_REF_NOT_FOUND", "referenced secret is not configured in environment")
		},
		Stderr: io.Discard,
	})
	if err != nil {
		t.Fatal(err)
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, inR, outW)
		_ = outW.Close()
	}()
	defer func() {
		_ = inW.Close()
		<-done
	}()

	scan := bufio.NewScanner(outR)
	scan.Buffer(make([]byte, 0, 64*1024), maxRPCMessageBytes)
	sendRaw := func(raw []byte) map[string]any {
		if _, err := inW.Write(append(raw, '\n')); err != nil {
			t.Fatal(err)
		}
		if !scan.Scan() {
			t.Fatalf("read rpc line failed: %v", scan.Err())
		}
		var out map[string]any
		if err := json.Unmarshal(scan.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal rpc response %q: %v", scan.Text(), err)
		}
		return out
	}
	send := func(msg any) map[string]any {
		b, err := json.Marshal(msg)
		if err != nil {
			t.Fatal(err)
		}
		return sendRaw(b)
	}
	callTool := func(id int, name string, args any) map[string]any {
		return send(map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      name,
				"arguments": args,
			},
		})
	}

	// 1. tools/list golden (names, descriptions, exact input schemas).
	listResp := send(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
	assertOrUpdateGolden(t, "tools_list.golden.json", listResp["result"])

	// 2. Representative outputs across initialize, ping, and all 12 tools.
	initResp := send(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": DefaultProtocolVersion},
	})
	pingResp := send(map[string]any{"jsonrpc": "2.0", "id": 3, "method": "ping"})
	startResp := callTool(4, "browser_start", map[string]any{})
	sid := parseToolTextJSONMap(t, startResp)["session_id"].(string)

	gotoResp := callTool(5, "browser_goto", map[string]any{"session_id": sid, "url": "https://example.com/checkout"})
	snapResp := callTool(6, "browser_snapshot", map[string]any{"session_id": sid})
	snapID := parseToolTextJSONMap(t, snapResp)["snapshot_id"].(string)
	snapInterResp := callTool(7, "browser_snapshot", map[string]any{"session_id": sid, "interactive_only": true})
	snapInterID := parseToolTextJSONMap(t, snapInterResp)["snapshot_id"].(string)

	extTextResp := callTool(8, "browser_extract", map[string]any{"session_id": sid})
	extMDResp := callTool(9, "browser_extract", map[string]any{"session_id": sid, "format": "markdown"})

	clickOKResp := callTool(10, "browser_click", map[string]any{"session_id": sid, "snapshot_id": snapInterID, "ref": 1})
	fillValResp := callTool(11, "browser_fill", map[string]any{"session_id": sid, "snapshot_id": snapInterID, "ref": 1, "value": "user@example.com"})
	fillSecResp := callTool(12, "browser_fill", map[string]any{"session_id": sid, "snapshot_id": snapInterID, "ref": 2, "secret_ref": "db_pass"})
	fillFormResp := callTool(13, "browser_fill_form", map[string]any{
		"session_id":  sid,
		"snapshot_id": snapInterID,
		"fields": []map[string]any{
			{"ref": 1, "value": "alice@example.com"},
			{"ref": 2, "secret_ref": "db_pass"},
		},
	})
	selectResp := callTool(14, "browser_select", map[string]any{"session_id": sid, "snapshot_id": snapInterID, "ref": 1, "option": "opt"})
	pressResp := callTool(15, "browser_press", map[string]any{"session_id": sid, "snapshot_id": snapInterID, "ref": 1, "key": "Enter"})
	scrollPageResp := callTool(16, "browser_scroll", map[string]any{"session_id": sid, "snapshot_id": snapInterID, "direction": "down"})
	scrollRefResp := callTool(17, "browser_scroll", map[string]any{"session_id": sid, "snapshot_id": snapInterID, "ref": 1, "direction": "up"})
	screenshotResp := callTool(18, "browser_screenshot", map[string]any{"session_id": sid})
	closeResp := callTool(19, "browser_close", map[string]any{"session_id": sid})

	// 3. Protocol and tool error shapes.
	parseErrResp := sendRaw([]byte(`{bad json`))
	invalidReqResp := send(map[string]any{"jsonrpc": "1.0", "id": 20, "method": "ping"})
	unknownToolResp := callTool(21, "browser_approve", map[string]any{"approval_id": "apr_1"})
	unknownFieldResp := callTool(22, "browser_click", map[string]any{"session_id": sid, "snapshot_id": snapID, "ref": 1, "approved": true})
	badRefResp := callTool(23, "browser_click", map[string]any{"session_id": sid, "snapshot_id": snapID, "ref": 0})
	bothSecretResp := callTool(24, "browser_fill", map[string]any{"session_id": sid, "snapshot_id": snapID, "ref": 2, "value": "x", "secret_ref": "db_pass"})
	badFormatResp := callTool(25, "browser_extract", map[string]any{"session_id": sid, "format": "html"})
	badDirResp := callTool(26, "browser_scroll", map[string]any{"session_id": sid, "snapshot_id": snapID, "direction": "diagonal"})

	// Re-open session for live tool-error shapes (STALE_REF, APPROVAL_REQUIRED, APPROVAL_STALE, POLICY_DENIED, SESSION_NOT_FOUND).
	start2 := callTool(27, "browser_start", map[string]any{})
	sid2 := parseToolTextJSONMap(t, start2)["session_id"].(string)
	snap2 := callTool(28, "browser_snapshot", map[string]any{"session_id": sid2})
	snap2ID := parseToolTextJSONMap(t, snap2)["snapshot_id"].(string)

	staleRefResp := callTool(29, "browser_click", map[string]any{"session_id": sid2, "snapshot_id": "snap_old", "ref": 1})
	appReqResp := callTool(30, "browser_click", map[string]any{"session_id": sid2, "snapshot_id": snap2ID, "ref": 3})
	// Normalize dynamic approval_id & expires_at before storing golden.
	appReqErr := parseToolTextJSONMap(t, appReqResp)["error"].(map[string]any)
	appDetails := appReqErr["details"].(map[string]any)
	aid := appDetails["approval_id"].(string)
	if err := store.Approver().Approve(aid); err != nil {
		t.Fatal(err)
	}
	_ = callTool(31, "browser_click", map[string]any{"session_id": sid2, "snapshot_id": snap2ID, "ref": 3, "approval_id": aid})
	appStaleResp := callTool(32, "browser_click", map[string]any{"session_id": sid2, "snapshot_id": snap2ID, "ref": 3, "approval_id": aid})

	inlineSecretErrResp := callTool(33, "browser_fill", map[string]any{"session_id": sid2, "snapshot_id": snap2ID, "ref": 2, "value": "secret"})
	missingSecretErrResp := callTool(34, "browser_fill", map[string]any{"session_id": sid2, "snapshot_id": snap2ID, "ref": 2, "secret_ref": "missing_secret"})
	unknownSessErrResp := callTool(35, "browser_snapshot", map[string]any{"session_id": "s_missing"})

	// Direct SafetyError / internal error / partial_result helper shapes.
	ssrfErrShape := toolErrorResult(safety.NewSSRFBlocked("NAV_BLOCKED", "navigation blocked by proxy policy"))
	notInteractErrShape := toolErrorResult(safety.NewError(safety.ErrCodeNotInteractable, "NOT_INTERACTABLE", "element is obscured", "scroll or take a new snapshot", true, nil))
	unknownOutErrShape := toolErrorResult(safety.NewError(safety.ErrCodeUnknownOutcome, "UNKNOWN_OUTCOME", "click outcome unknown after dispatch", "inspect with snapshot", false, nil))
	internalErrShape := toolErrorResult(errors.New("open /secret/path: permission denied"))
	partialFillShape := toolErrorWithData(
		safety.NewError(safety.ErrCodeNotInteractable, "NOT_INTERACTABLE", "element is disabled", "take snapshot", true, nil),
		&agent.FillFormResult{OK: false, PartialFailure: true, Generation: 1, Results: []agent.FillFieldResult{{Ref: 1, Status: "filled"}, {Ref: 2, Status: "failed", Error: "NOT_INTERACTABLE"}}},
	)

	// Normalize non-deterministic approval_id and expires_at inside appReqResp text.
	normalizeApprovalResp := func(resp map[string]any) map[string]any {
		cp, _ := json.Marshal(resp)
		var out map[string]any
		_ = json.Unmarshal(cp, &out)
		res := out["result"].(map[string]any)
		content := res["content"].([]any)
		txt := content[0].(map[string]any)["text"].(string)
		var body map[string]any
		_ = json.Unmarshal([]byte(txt), &body)
		errObj := body["error"].(map[string]any)
		det := errObj["details"].(map[string]any)
		det["approval_id"] = "<APPROVAL_ID>"
		if _, hasExp := det["expires_at"]; hasExp {
			det["expires_at"] = "<EXPIRES_AT>"
		}
		if sum, ok := det["summary"].(map[string]any); ok {
			if _, hasExp := sum["expires_at"]; hasExp {
				sum["expires_at"] = "<EXPIRES_AT>"
			}
		}
		normTxt, _ := json.Marshal(body)
		content[0].(map[string]any)["text"] = string(normTxt)
		return out
	}

	bundle := map[string]any{
		"outputs": map[string]any{
			"initialize":                initResp,
			"ping":                      pingResp,
			"browser_start":             startResp,
			"browser_goto":              gotoResp,
			"browser_snapshot":          snapResp,
			"browser_snapshot_inter":    snapInterResp,
			"browser_extract_text":      extTextResp,
			"browser_extract_markdown":  extMDResp,
			"browser_click":             clickOKResp,
			"browser_fill_value":        fillValResp,
			"browser_fill_secret_ref":   fillSecResp,
			"browser_fill_form":         fillFormResp,
			"browser_select":            selectResp,
			"browser_press":             pressResp,
			"browser_scroll_page":       scrollPageResp,
			"browser_scroll_ref":        scrollRefResp,
			"browser_screenshot":        screenshotResp,
			"browser_close":             closeResp,
		},
		"errors": map[string]any{
			"rpc_parse_error":       parseErrResp,
			"rpc_invalid_request":   invalidReqResp,
			"rpc_forbidden_tool":    unknownToolResp,
			"rpc_unknown_param":     unknownFieldResp,
			"rpc_invalid_ref":       badRefResp,
			"rpc_both_val_secret":   bothSecretResp,
			"rpc_bad_extract_fmt":   badFormatResp,
			"rpc_bad_scroll_dir":    badDirResp,
			"tool_stale_ref":        staleRefResp,
			"tool_approval_req":     normalizeApprovalResp(appReqResp),
			"tool_approval_stale":   appStaleResp,
			"tool_inline_password":  inlineSecretErrResp,
			"tool_missing_secret":   missingSecretErrResp,
			"tool_session_notfound": unknownSessErrResp,
			"shape_ssrf_blocked":    ssrfErrShape,
			"shape_not_interact":    notInteractErrShape,
			"shape_unknown_outcome": unknownOutErrShape,
			"shape_internal_err":    internalErrShape,
			"shape_fill_partial":    partialFillShape,
		},
	}
	assertOrUpdateGolden(t, "contract_shapes.golden.json", bundle)
}

func parseToolTextJSONMap(t *testing.T, resp map[string]any) map[string]any {
	t.Helper()
	res, ok := resp["result"].(map[string]any)
	if !ok {
		t.Fatalf("missing result in %+v", resp)
	}
	content := res["content"].([]any)
	text := content[0].(map[string]any)["text"].(string)
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		t.Fatalf("unmarshal text JSON %q: %v", text, err)
	}
	return m
}
