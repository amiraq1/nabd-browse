package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/amiraq1/nabd-browse/internal/agent"
	"github.com/amiraq1/nabd-browse/internal/audit"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

type fakeMCPSession struct {
	id         string
	tid        string
	mode       safety.Mode
	store      *safety.ApprovalStore
	mu         sync.Mutex
	snapSeq    int
	latestSnap string
	url        string
	gen        uint64
	closed     bool
}

func (f *fakeMCPSession) ID() string       { return f.id }
func (f *fakeMCPSession) TargetID() string { return f.tid }
func (f *fakeMCPSession) Mode() string     { return string(f.mode) }
func (f *fakeMCPSession) Close() error {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	return nil
}

func (f *fakeMCPSession) Goto(_ context.Context, in agent.GotoInput) (*agent.GotoResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.url = in.URL
	f.gen++
	return &agent.GotoResult{URL: f.url, Title: "MCP Test", Generation: f.gen, UntrustedData: true}, nil
}

func (f *fakeMCPSession) Snapshot(ctx context.Context) (*agent.Snapshot, error) {
	return f.SnapshotWithOptions(ctx, agent.SnapshotOptions{})
}

func (f *fakeMCPSession) SnapshotWithOptions(_ context.Context, opts agent.SnapshotOptions) (*agent.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.snapSeq++
	if f.gen == 0 {
		f.gen = 1
	}
	f.latestSnap = fmt.Sprintf("snap_%04d", f.snapSeq)
	nodes := []agent.SnapshotNode{
		{Ref: 1, Role: "textbox", Name: "Email", FrameID: "main"},
		{Ref: 2, Role: "textbox", Name: "Password", Redacted: true, FrameID: "main"},
		{Ref: 3, Role: "button", Name: "Pay", FrameID: "main"},
	}
	filtered := 0
	if !opts.InteractiveOnly {
		nodes = append(nodes, agent.SnapshotNode{Ref: 4, Role: "heading", Name: "MCP Test", FrameID: "main"})
	} else {
		filtered = 1
	}
	return &agent.Snapshot{
		SchemaVersion: 1,
		SessionID:     f.id,
		TargetID:      f.tid,
		SnapshotID:    f.latestSnap,
		Generation:    f.gen,
		FrameID:       "main",
		URL:           f.url,
		Title:         "MCP Test",
		UntrustedData: true,
		FilteredCount: filtered,
		Nodes:         nodes,
	}, nil
}

func (f *fakeMCPSession) Extract(ctx context.Context) (*agent.ExtractResult, error) {
	return f.ExtractWithOptions(ctx, agent.ExtractOptions{Format: agent.ExtractFormatText})
}

func (f *fakeMCPSession) ExtractWithOptions(_ context.Context, opts agent.ExtractOptions) (*agent.ExtractResult, error) {
	fmtStr := string(opts.Format)
	if fmtStr == "" {
		fmtStr = string(agent.ExtractFormatText)
	}
	md := ""
	if fmtStr == string(agent.ExtractFormatMarkdown) {
		md = "# MCP Test"
	}
	return &agent.ExtractResult{
		URL:           f.url,
		Title:         "MCP Test",
		Generation:    f.gen,
		UntrustedData: true,
		Format:        fmtStr,
		Markdown:      md,
	}, nil
}

func (f *fakeMCPSession) Click(_ context.Context, in agent.ActionInput) (*agent.ActionResult, error) {
	f.mu.Lock()
	latest := f.latestSnap
	pageURL := f.url
	f.mu.Unlock()
	if in.SnapshotID != latest || in.Ref <= 0 {
		return nil, safety.NewError(safety.ErrCodeStaleRef, "STALE_REF", "stale ref", "take snapshot", true, nil)
	}
	if in.Ref == 3 {
		fp := agent.ComputeFingerprint("button", "Pay", "main", "button", "", "", pageURL, "", false)
		tuple := safety.Tuple{
			SessionID: f.id, TargetID: f.tid, SnapshotID: in.SnapshotID, Action: safety.ActionClick,
			Ref: in.Ref, Fingerprint: fp, URL: pageURL,
		}
		if in.ApprovalID == "" {
			_, sErr := f.store.Gate().Request(tuple, safety.Summary{Action: safety.ActionClick, Origin: pageURL, Role: "button", Name: "Pay"})
			return nil, sErr
		}
		if err := f.store.Gate().Consume(in.ApprovalID, tuple); err != nil {
			return nil, err
		}
	}
	f.mu.Lock()
	f.gen++
	g := f.gen
	f.mu.Unlock()
	return &agent.ActionResult{OK: true, Generation: g, Settled: true}, nil
}

func (f *fakeMCPSession) Fill(_ context.Context, in agent.FillInput) (*agent.ActionResult, error) {
	if in.Ref == 2 && in.InlineValue {
		return nil, safety.NewPolicyDenied("INLINE_SENSITIVE_VALUE_FORBIDDEN", "sensitive field requires secret_ref")
	}
	return &agent.ActionResult{OK: true, Generation: f.gen, Settled: true}, nil
}

func (f *fakeMCPSession) FillForm(_ context.Context, _ agent.FillFormInput) (*agent.FillFormResult, error) {
	return &agent.FillFormResult{OK: true, Generation: f.gen, Settled: true}, nil
}

func (f *fakeMCPSession) Select(_ context.Context, _ agent.SelectInput) (*agent.ActionResult, error) {
	return &agent.ActionResult{OK: true, Generation: f.gen, Settled: true}, nil
}

func (f *fakeMCPSession) PressKey(_ context.Context, _ agent.PressKeyInput) (*agent.ActionResult, error) {
	return &agent.ActionResult{OK: true, Generation: f.gen, Settled: true}, nil
}

func (f *fakeMCPSession) Scroll(_ context.Context, in agent.ScrollInput) (*agent.ActionResult, error) {
	f.mu.Lock()
	latest := f.latestSnap
	f.mu.Unlock()
	if in.SnapshotID != latest {
		return nil, safety.NewError(safety.ErrCodeStaleRef, "STALE_REF", "stale snapshot", "take snapshot", true, nil)
	}
	return &agent.ActionResult{OK: true, Generation: f.gen, Settled: true}, nil
}

func (f *fakeMCPSession) Screenshot(_ context.Context, _ agent.ScreenshotInput) (*agent.ScreenshotResult, error) {
	return &agent.ScreenshotResult{PNG: []byte("PNG"), MimeType: "image/png", UntrustedData: true}, nil
}

type fakeMCPBackend struct {
	mu       sync.Mutex
	sessions map[string]*fakeMCPSession
	store    *safety.ApprovalStore
}

func (b *fakeMCPBackend) StartSession(_ context.Context, in StartInput) (SessionHandle, error) {
	mode := safety.ModeInteractiveApproval
	if in.Mode != "" {
		mode = safety.Mode(in.Mode)
	}
	s := &fakeMCPSession{
		id:    "s_mcp_1",
		tid:   "t_mcp_1",
		mode:  mode,
		store: b.store,
		url:   "https://example.com/",
	}
	b.mu.Lock()
	b.sessions[s.id] = s
	b.mu.Unlock()
	return s, nil
}

func (b *fakeMCPBackend) GetSession(id string) (SessionHandle, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.sessions[id]
	return s, ok
}

func (b *fakeMCPBackend) CloseSession(id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.sessions, id)
	return nil
}

func TestMCPToolsListAcceptanceRules(t *testing.T) {
	store := safety.NewApprovalStore(safety.ApprovalConfig{})
	srv, err := NewServer(Config{Backend: &fakeMCPBackend{sessions: map[string]*fakeMCPSession{}, store: store}})
	if err != nil {
		t.Fatal(err)
	}

	resp := srv.dispatch(context.Background(), rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("1"),
		Method:  "tools/list",
	})
	raw, _ := json.Marshal(resp.Result)
	var listed struct {
		Tools []Tool `json:"tools"`
	}
	if err := json.Unmarshal(raw, &listed); err != nil {
		t.Fatal(err)
	}

	wantTools := map[string]bool{
		"browser_start":      true,
		"browser_close":      true,
		"browser_goto":       true,
		"browser_snapshot":   true,
		"browser_extract":    true,
		"browser_click":      true,
		"browser_fill":       true,
		"browser_fill_form":  true,
		"browser_select":     true,
		"browser_press":      true,
		"browser_scroll":     true,
		"browser_screenshot": true,
	}
	if len(listed.Tools) != len(wantTools) {
		t.Fatalf("got %d tools, want %d", len(listed.Tools), len(wantTools))
	}

	forbiddenTools := map[string]bool{
		"approve":                 true,
		"browser_approve":         true,
		"browse_approve":          true,
		"eval":                    true,
		"browser_eval":            true,
		"browse_eval":             true,
		"expand":                  true,
		"browser_expand":          true,
		"browse_expand":           true,
		"browser_resolve_unknown": true,
		"browse_resolve_unknown":  true,
	}
	forbiddenParams := map[string]bool{
		"approved":      true,
		"confirm":       true,
		"consent":       true,
		"force":         true,
		"skip_approval": true,
		"override":      true,
	}

	var checkSchema func(toolName string, schema map[string]any)
	checkSchema = func(toolName string, schema map[string]any) {
		if ap, ok := schema["additionalProperties"].(bool); !ok || ap {
			t.Fatalf("tool %s schema object must set additionalProperties=false", toolName)
		}
		if props, ok := schema["properties"].(map[string]any); ok {
			for k, v := range props {
				if forbiddenParams[strings.ToLower(k)] {
					t.Fatalf("tool %s contains forbidden approval parameter %q", toolName, k)
				}
				if sub, ok := v.(map[string]any); ok {
					if sub["type"] == "object" {
						checkSchema(toolName+"."+k, sub)
					}
					if items, ok := sub["items"].(map[string]any); ok && items["type"] == "object" {
						checkSchema(toolName+"."+k+"[]", items)
					}
				}
			}
		}
	}

	refTools := map[string]bool{
		"browser_click":     true,
		"browser_fill":      true,
		"browser_fill_form": true,
		"browser_select":    true,
		"browser_press":     true,
		"browser_scroll":    true,
	}

	seen := map[string]bool{}
	for _, tl := range listed.Tools {
		if forbiddenTools[tl.Name] {
			t.Fatalf("forbidden tool %q present in tools/list", tl.Name)
		}
		if !wantTools[tl.Name] {
			t.Fatalf("unexpected tool %q in tools/list", tl.Name)
		}
		seen[tl.Name] = true
		checkSchema(tl.Name, tl.InputSchema)

		reqRaw, _ := tl.InputSchema["required"].([]any)
		reqSet := map[string]bool{}
		for _, r := range reqRaw {
			if rs, ok := r.(string); ok {
				reqSet[rs] = true
			}
		}
		if tl.Name != "browser_start" && !reqSet["session_id"] {
			t.Fatalf("tool %s must require session_id", tl.Name)
		}
		if refTools[tl.Name] {
			if !reqSet["snapshot_id"] {
				t.Fatalf("ref tool %s must require snapshot_id", tl.Name)
			}
			if tl.Name == "browser_scroll" {
				if reqSet["ref"] {
					t.Fatal("browser_scroll must allow omitting ref for full-page scroll")
				}
				if !reqSet["direction"] {
					t.Fatal("browser_scroll must require direction")
				}
			} else if tl.Name != "browser_fill_form" && !reqSet["ref"] {
				t.Fatalf("tool %s must require ref", tl.Name)
			}
		}
	}
	if len(seen) != len(wantTools) {
		t.Fatalf("missing expected tools: %v", seen)
	}
}

func TestMCPStdioPipeLifecycleApprovalAndStaleRef(t *testing.T) {
	store := safety.NewApprovalStore(safety.ApprovalConfig{})
	backend := &fakeMCPBackend{sessions: map[string]*fakeMCPSession{}, store: store}
	var stderrBuf bytes.Buffer
	srv, err := NewServer(Config{
		Backend: backend,
		SecretResolver: func(name string) (string, error) {
			if name == "db_pass" {
				return "S3cr3t!Pass", nil
			}
			return "", safety.NewPolicyDenied("SECRET_REF_NOT_FOUND", "missing secret")
		},
		Stderr: &stderrBuf,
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

	scan := bufio.NewScanner(outR)
	send := func(msg any) rpcResponse {
		b, err := json.Marshal(msg)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := inW.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
		if !scan.Scan() {
			t.Fatalf("failed reading response: %v", scan.Err())
		}
		var r rpcResponse
		if err := json.Unmarshal(scan.Bytes(), &r); err != nil {
			t.Fatalf("bad JSON response %q: %v", scan.Text(), err)
		}
		return r
	}
	notify := func(msg any) {
		b, _ := json.Marshal(msg)
		_, _ = inW.Write(append(b, '\n'))
	}

	// 1. Initialize + notification.
	initResp := send(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{"protocolVersion": "2025-03-26"},
	})
	if initResp.Error != nil {
		t.Fatalf("initialize error: %+v", initResp.Error)
	}
	notify(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})

	// 2. tools/list.
	listResp := send(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	if listResp.Error != nil {
		t.Fatalf("tools/list error: %+v", listResp.Error)
	}

	// 3. Forbidden tool browser_resolve_unknown -> -32601.
	unkResp := send(map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": "browser_resolve_unknown", "arguments": map[string]any{"session_id": "s_mcp_1"}},
	})
	if unkResp.Error == nil || unkResp.Error.Code != -32601 {
		t.Fatalf("expected -32601 for browser_resolve_unknown, got %+v", unkResp)
	}

	// 4. browser_start + browser_goto + browser_snapshot.
	startResp := send(map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{"name": "browser_start", "arguments": map[string]any{}},
	})
	sid := parseToolTextJSON(t, startResp)["session_id"].(string)

	_ = send(map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "tools/call",
		"params": map[string]any{"name": "browser_goto", "arguments": map[string]any{"session_id": sid, "url": "https://example.com/checkout"}},
	})
	snapResp := send(map[string]any{
		"jsonrpc": "2.0", "id": 6, "method": "tools/call",
		"params": map[string]any{"name": "browser_snapshot", "arguments": map[string]any{"session_id": sid}},
	})
	snapID := parseToolTextJSON(t, snapResp)["snapshot_id"].(string)

	// 5. STALE_REF on wrong snapshot_id.
	staleResp := send(map[string]any{
		"jsonrpc": "2.0", "id": 7, "method": "tools/call",
		"params": map[string]any{
			"name":      "browser_click",
			"arguments": map[string]any{"session_id": sid, "snapshot_id": "snap_old", "ref": 3},
		},
	})
	if errCode := parseToolErrorCode(t, staleResp); errCode != "STALE_REF" {
		t.Fatalf("errCode = %q, want STALE_REF", errCode)
	}

	// 6. APPROVAL_REQUIRED -> out-of-band approve -> approved click -> replay APPROVAL_STALE.
	appReqResp := send(map[string]any{
		"jsonrpc": "2.0", "id": 8, "method": "tools/call",
		"params": map[string]any{
			"name":      "browser_click",
			"arguments": map[string]any{"session_id": sid, "snapshot_id": snapID, "ref": 3},
		},
	})
	errObj := parseToolErrorObject(t, appReqResp)
	if errObj["code"] != "APPROVAL_REQUIRED" {
		t.Fatalf("code = %v, want APPROVAL_REQUIRED", errObj["code"])
	}
	approvalID := errObj["details"].(map[string]any)["approval_id"].(string)
	if err := store.Approver().Approve(approvalID); err != nil {
		t.Fatal(err)
	}
	okClickResp := send(map[string]any{
		"jsonrpc": "2.0", "id": 9, "method": "tools/call",
		"params": map[string]any{
			"name":      "browser_click",
			"arguments": map[string]any{"session_id": sid, "snapshot_id": snapID, "ref": 3, "approval_id": approvalID},
		},
	})
	if okClickResp.Result.(map[string]any)["isError"] != false {
		t.Fatalf("expected approved click success, got %+v", okClickResp.Result)
	}
	replayResp := send(map[string]any{
		"jsonrpc": "2.0", "id": 10, "method": "tools/call",
		"params": map[string]any{
			"name":      "browser_click",
			"arguments": map[string]any{"session_id": sid, "snapshot_id": snapID, "ref": 3, "approval_id": approvalID},
		},
	})
	if errCode := parseToolErrorCode(t, replayResp); errCode != "APPROVAL_STALE" {
		t.Fatalf("replay errCode = %q, want APPROVAL_STALE", errCode)
	}

	// 7. Inline sensitive password rejected, secret_ref works without stderr leak.
	inlinePass := send(map[string]any{
		"jsonrpc": "2.0", "id": 11, "method": "tools/call",
		"params": map[string]any{
			"name":      "browser_fill",
			"arguments": map[string]any{"session_id": sid, "snapshot_id": snapID, "ref": 2, "value": "InlineSecret"},
		},
	})
	if errCode := parseToolErrorCode(t, inlinePass); errCode != "POLICY_DENIED" {
		t.Fatalf("inline password errCode = %q, want POLICY_DENIED", errCode)
	}
	secFill := send(map[string]any{
		"jsonrpc": "2.0", "id": 12, "method": "tools/call",
		"params": map[string]any{
			"name":      "browser_fill",
			"arguments": map[string]any{"session_id": sid, "snapshot_id": snapID, "ref": 2, "secret_ref": "db_pass"},
		},
	})
	if secFill.Result.(map[string]any)["isError"] != false {
		t.Fatalf("secret_ref fill failed: %+v", secFill.Result)
	}

	// 8. browser_scroll without ref (page scroll) and browser_close.
	scrResp := send(map[string]any{
		"jsonrpc": "2.0", "id": 13, "method": "tools/call",
		"params": map[string]any{
			"name":      "browser_scroll",
			"arguments": map[string]any{"session_id": sid, "snapshot_id": snapID, "direction": "down"},
		},
	})
	if scrResp.Result.(map[string]any)["isError"] != false {
		t.Fatalf("page scroll failed: %+v", scrResp.Result)
	}
	closeResp := send(map[string]any{
		"jsonrpc": "2.0", "id": 14, "method": "tools/call",
		"params": map[string]any{"name": "browser_close", "arguments": map[string]any{"session_id": sid}},
	})
	if closeResp.Result.(map[string]any)["isError"] != false {
		t.Fatalf("close failed: %+v", closeResp.Result)
	}

	_ = inW.Close()
	if err := <-done; err != nil {
		t.Fatalf("Serve returned error: %v", err)
	}
	if strings.Contains(stderrBuf.String(), "S3cr3t!Pass") || strings.Contains(stderrBuf.String(), "InlineSecret") {
		t.Fatal("secret leaked into MCP stderr")
	}
}

func TestMCPDoesNotImportCDPSessionOrChromedp(t *testing.T) {
	fset := token.NewFileSet()
	for _, file := range []string{"tools.go", "server.go"} {
		f, err := parser.ParseFile(fset, file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(p, "internal/cdp") || strings.Contains(p, "internal/session") || strings.Contains(p, "chromedp") {
				t.Fatalf("%s illegally imports %q", file, p)
			}
		}
	}
}

func parseToolTextJSON(t *testing.T, resp rpcResponse) map[string]any {
	t.Helper()
	res, ok := resp.Result.(map[string]any)
	if !ok {
		t.Fatalf("missing result in %+v", resp)
	}
	content := res["content"].([]any)
	text := content[0].(map[string]any)["text"].(string)
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		t.Fatalf("invalid tool JSON %q: %v", text, err)
	}
	return m
}

func parseToolErrorObject(t *testing.T, resp rpcResponse) map[string]any {
	t.Helper()
	res := resp.Result.(map[string]any)
	if res["isError"] != true {
		t.Fatalf("expected isError=true, got %+v", res)
	}
	m := parseToolTextJSON(t, resp)
	return m["error"].(map[string]any)
}

func parseToolErrorCode(t *testing.T, resp rpcResponse) string {
	t.Helper()
	return parseToolErrorObject(t, resp)["code"].(string)
}

type closableFakeBackend struct {
	*fakeMCPBackend
	closed bool
}

func (c *closableFakeBackend) Close() error {
	c.closed = true
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.sessions {
		_ = s.Close()
	}
	return nil
}

func TestF03AndF04MCPSecretValidationAuditCloseAndSanitizedErrors(t *testing.T) {
	// 1. Secret validation (F-03): reject both value & secret_ref, empty secret_ref,
	// missing both, or ref < 1 in browser_fill and browser_fill_form.
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	var errBuf bytes.Buffer
	baseBackend := &fakeMCPBackend{
		sessions: map[string]*fakeMCPSession{},
		store:    safety.NewApprovalStore(safety.ApprovalConfig{}),
	}
	cb := &closableFakeBackend{fakeMCPBackend: baseBackend}
	srv, err := NewServer(Config{
		Backend: cb,
		SecretResolver: func(name string) (string, error) {
			if name == "otp" {
				return "991122", nil
			}
			return "", errors.New("missing")
		},
		Stderr: &errBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		defer outW.Close()
		done <- srv.Serve(ctx, inR, outW)
	}()

	dec := bufio.NewReader(outR)
	send := func(msg any) rpcResponse {
		b, _ := json.Marshal(msg)
		_, _ = inW.Write(append(b, '\n'))
		line, err := dec.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read rpc response: %v", err)
		}
		var resp rpcResponse
		if err := json.Unmarshal(line, &resp); err != nil {
			t.Fatalf("bad json %q: %v", line, err)
		}
		return resp
	}

	_ = send(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": DefaultProtocolVersion}})
	startResp := send(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{"name": "browser_start", "arguments": map[string]any{}}})
	sid := parseToolTextJSON(t, startResp)["session_id"].(string)
	snapResp := send(map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{"name": "browser_snapshot", "arguments": map[string]any{"session_id": sid}}})
	snapID := parseToolTextJSON(t, snapResp)["snapshot_id"].(string)

	for i, badArgs := range []map[string]any{
		{"session_id": sid, "snapshot_id": snapID, "ref": 2, "value": "x", "secret_ref": "otp"},
		{"session_id": sid, "snapshot_id": snapID, "ref": 2, "secret_ref": "  "},
		{"session_id": sid, "snapshot_id": snapID, "ref": 2},
		{"session_id": sid, "snapshot_id": snapID, "ref": 0, "value": "x"},
	} {
		resp := send(map[string]any{
			"jsonrpc": "2.0", "id": 10 + i, "method": "tools/call",
			"params": map[string]any{"name": "browser_fill", "arguments": badArgs},
		})
		if resp.Error == nil || resp.Error.Code != -32602 {
			t.Fatalf("browser_fill invalid case %d got %+v, want -32602", i, resp)
		}
	}
	for i, badForm := range []map[string]any{
		{"session_id": sid, "snapshot_id": snapID, "fields": []map[string]any{{"ref": 0, "value": "x"}}},
		{"session_id": sid, "snapshot_id": snapID, "fields": []map[string]any{{"ref": 1, "value": "x", "secret_ref": "otp"}}},
		{"session_id": sid, "snapshot_id": snapID, "fields": []map[string]any{{"ref": 1, "secret_ref": ""}}},
	} {
		resp := send(map[string]any{
			"jsonrpc": "2.0", "id": 20 + i, "method": "tools/call",
			"params": map[string]any{"name": "browser_fill_form", "arguments": badForm},
		})
		if resp.Error == nil || resp.Error.Code != -32602 {
			t.Fatalf("browser_fill_form invalid case %d got %+v, want -32602", i, resp)
		}
	}

	// Non-SafetyError message must be sanitized (single-line, no raw filesystem path) in toolErrorResult (F-04).
	rawErrRes := toolErrorResult(errors.New("open /home/alice/.secret/token:\npermission denied"))
	txt := rawErrRes["content"].([]map[string]any)[0]["text"].(string)
	if strings.Contains(txt, "/home/alice") || strings.Contains(txt, "\n") {
		t.Fatalf("toolErrorResult leaked raw path/newline: %q", txt)
	}

	// 2. Canceling ctx closes Server.Serve AND closes backend sessions cleanly (F-04).
	cancel()
	_ = inW.Close()
	if err := <-done; !errors.Is(err, context.Canceled) && err != nil {
		t.Fatalf("Serve error = %v", err)
	}
	if !cb.closed {
		t.Fatal("Server.Serve did not close backend on exit")
	}
	baseBackend.sessions[sid].mu.Lock()
	sessClosed := baseBackend.sessions[sid].closed
	baseBackend.sessions[sid].mu.Unlock()
	if !sessClosed {
		t.Fatal("Server.Serve did not close open sessions on exit")
	}

	// 3. ManagedBackendWithConfig auto-opens 0700 AuditLogger, tracks HostApprover, and closes cleanly (F-04).
	auditDir := filepath.Join(t.TempDir(), "mcp-audit")
	mbStandalone, err := NewManagedBackendWithConfig(ManagedBackendConfig{AuditDir: auditDir})
	if err != nil {
		t.Fatalf("NewManagedBackendWithConfig: %v", err)
	}
	if mbStandalone.HasHostApprover() {
		t.Fatal("standalone ManagedBackend must report HasHostApprover() == false")
	}
	if mbStandalone.audit == nil {
		t.Fatal("ManagedBackendWithConfig did not initialize audit logger")
	}
	if _, err := mbStandalone.audit.Append(audit.Entry{
		SessionID: "s_mcp_audit",
		Action:    "mcp_init",
		Decision:  audit.DecisionAllow,
		Outcome:   audit.OutcomeConfirmed,
	}); err != nil {
		t.Fatal(err)
	}
	if err := mbStandalone.Close(); err != nil {
		t.Fatalf("ManagedBackend.Close: %v", err)
	}
	keys, err := audit.LoadKeys(filepath.Join(auditDir, "keys.json"))
	if err != nil {
		t.Fatalf("audit.LoadKeys: %v", err)
	}
	if _, err := audit.Verify(filepath.Join(auditDir, "logs"), filepath.Join(auditDir, "checkpoint.json"), keys); err != nil {
		t.Fatalf("audit.Verify failed: %v", err)
	}
	mbHosted, err := NewManagedBackendWithConfig(ManagedBackendConfig{
		AuditDir:      filepath.Join(t.TempDir(), "mcp-audit-host"),
		OnSessionOpen: func(string, safety.Approver, func(agent.UnknownResolution) error) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mbHosted.Close()
	if !mbHosted.HasHostApprover() {
		t.Fatal("hosted ManagedBackend must report HasHostApprover() == true")
	}
}

func TestPhase2MCPInteractiveSnapshotAndExtractMarkdown(t *testing.T) {
	store := safety.NewApprovalStore(safety.ApprovalConfig{})
	be := &fakeMCPBackend{sessions: map[string]*fakeMCPSession{}, store: store}
	srv, err := NewServer(Config{Backend: be})
	if err != nil {
		t.Fatal(err)
	}

	// Verify browser_snapshot & browser_extract expose Phase 2 schema fields cleanly.
	listResp := srv.dispatch(context.Background(), rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("1"),
		Method:  "tools/list",
	})
	rawList, _ := json.Marshal(listResp.Result)
	var listed struct {
		Tools []Tool `json:"tools"`
	}
	if err := json.Unmarshal(rawList, &listed); err != nil {
		t.Fatal(err)
	}
	for _, tl := range listed.Tools {
		switch tl.Name {
		case "browser_snapshot":
			props := tl.InputSchema["properties"].(map[string]any)
			if _, ok := props["interactive_only"]; !ok {
				t.Fatal("browser_snapshot missing interactive_only schema property")
			}
		case "browser_extract":
			props := tl.InputSchema["properties"].(map[string]any)
			fmtProp, ok := props["format"].(map[string]any)
			if !ok {
				t.Fatal("browser_extract missing format schema property")
			}
			enumVals, _ := fmtProp["enum"].([]any)
			if len(enumVals) != 2 || enumVals[0] != "text" || enumVals[1] != "markdown" {
				t.Fatalf("browser_extract.format enum = %v, want [text markdown]", enumVals)
			}
		}
	}

	callTool := func(id string, name string, args map[string]any) rpcResponse {
		b, _ := json.Marshal(map[string]any{"name": name, "arguments": args})
		rawResp := srv.dispatch(context.Background(), rpcRequest{
			JSONRPC: "2.0",
			ID:      json.RawMessage(id),
			Method:  "tools/call",
			Params:  b,
		})
		wire, _ := json.Marshal(rawResp)
		var decoded rpcResponse
		_ = json.Unmarshal(wire, &decoded)
		return decoded
	}
	startResp := callTool("2", "browser_start", map[string]any{})
	startData := parseToolTextJSON(t, startResp)
	sid := startData["session_id"].(string)

	snapResp := callTool("3", "browser_snapshot", map[string]any{
		"session_id":       sid,
		"interactive_only": true,
	})
	if snapResp.Error != nil {
		t.Fatalf("browser_snapshot(interactive_only) error: %+v", snapResp.Error)
	}
	snapMap := parseToolTextJSON(t, snapResp)
	if snapMap["filtered_count"] != float64(1) {
		t.Fatalf("expected filtered_count=1 from fakeMCPSession InteractiveOnly, got %+v", snapMap)
	}

	extResp := callTool("4", "browser_extract", map[string]any{
		"session_id": sid,
		"format":     "markdown",
	})
	if extResp.Error != nil {
		t.Fatalf("browser_extract(markdown) error: %+v", extResp.Error)
	}
	extMap := parseToolTextJSON(t, extResp)
	mdVal, _ := extMap["markdown"].(string)
	if extMap["format"] != "markdown" || !strings.Contains(mdVal, "# MCP Test") {
		t.Fatalf("unexpected markdown extract via MCP: %+v", extMap)
	}

	badExtResp := callTool("5", "browser_extract", map[string]any{
		"session_id": sid,
		"format":     "html",
	})
	if badExtResp.Error == nil || badExtResp.Error.Code != -32602 {
		t.Fatalf("invalid browser_extract format resp=%+v, want -32602", badExtResp)
	}
}
