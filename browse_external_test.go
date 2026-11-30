package nabdbrowse_test

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/amiraq1/nabd-browse"
)

type stubHumanResolver struct {
	approve bool
}

func (r stubHumanResolver) ConfirmUnknownOutcome(_ context.Context, _ string, note string) (nabdbrowse.UnknownResolution, error) {
	if !r.approve {
		return nabdbrowse.UnknownResolution{}, errors.New("rejected")
	}
	return nabdbrowse.UnknownResolution{ResolvedBy: "human-verifier", Note: note}, nil
}

func TestExternalPublicAPIUsageAndBoundaries(t *testing.T) {
	ctrl := &nabdbrowse.FakeBackendController{}
	opts := nabdbrowse.Options{
		Mode: nabdbrowse.ModeInteractiveApproval,
	}
	nabdbrowse.WithFakeBackend(ctrl)(&opts)

	sess, human, err := nabdbrowse.OpenWithControl(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()

	// Session must NOT expose Approve/Reject or any internal type.
	sessType := reflect.TypeOf(sess)
	for i := 0; i < sessType.NumMethod(); i++ {
		name := sessType.Method(i).Name
		if strings.Contains(strings.ToLower(name), "approve") || strings.Contains(strings.ToLower(name), "reject") {
			t.Fatalf("Session must not expose approval method %q", name)
		}
		if strings.EqualFold(name, "Eval") || strings.EqualFold(name, "Expand") {
			t.Fatalf("Session must not expose %q in MVP", name)
		}
	}

	if _, err := sess.Goto(context.Background(), "https://example.com/"); err != nil {
		t.Fatal(err)
	}
	snap, err := sess.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !snap.UntrustedData || snap.SnapshotID == "" {
		t.Fatalf("unexpected snapshot envelope: %+v", snap)
	}

	// Sensitive Click requires out-of-band human approval via HumanControl.
	_, err = sess.Click(context.Background(), snap.Ref(3), nabdbrowse.WithIntent("pay order"))
	var pubErr *nabdbrowse.Error
	if !errors.As(err, &pubErr) || pubErr.Code != nabdbrowse.ErrCodeApprovalRequired {
		t.Fatalf("err = %v, want APPROVAL_REQUIRED", err)
	}
	approvalID, _ := pubErr.Details["approval_id"].(string)
	if approvalID == "" {
		t.Fatalf("missing approval_id in Details: %+v", pubErr.Details)
	}
	if err := human.Approve(approvalID); err != nil {
		t.Fatal(err)
	}
	res, err := sess.Click(context.Background(), snap.Ref(3), nabdbrowse.WithApprovalID(approvalID))
	if err != nil || !res.OK {
		t.Fatalf("approved Click failed: %+v %v", res, err)
	}
	// Replay of single-use approvalID must fail with APPROVAL_STALE.
	if _, err := sess.Click(context.Background(), snap.Ref(3), nabdbrowse.WithApprovalID(approvalID)); !errors.As(err, &pubErr) || pubErr.Code != nabdbrowse.ErrCodeApprovalStale {
		t.Fatalf("replay err = %v, want APPROVAL_STALE", err)
	}

	// Fill, FillForm, Select, PressKey, Scroll, Extract, Screenshot.
	snap2, err := sess.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sess.Fill(context.Background(), snap2.Ref(1), "user@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := sess.FillForm(context.Background(), snap2, []nabdbrowse.FillFormField{{Ref: snap2.Ref(1), Value: "a@b.c"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := sess.Select(context.Background(), snap2.Ref(1), "opt"); err != nil {
		t.Fatal(err)
	}
	if _, err := sess.PressKey(context.Background(), snap2.Ref(1), "Enter"); err != nil {
		t.Fatal(err)
	}
	if _, err := sess.Scroll(context.Background(), snap2.Page(), "down"); err != nil {
		t.Fatal(err)
	}
	if ext, err := sess.Extract(context.Background()); err != nil || !ext.UntrustedData {
		t.Fatalf("Extract failed: %+v %v", ext, err)
	}
	if sc, err := sess.Screenshot(context.Background()); err != nil || !sc.UntrustedData {
		t.Fatalf("Screenshot failed: %+v %v", sc, err)
	}

	// UNKNOWN_OUTCOME lock: Session.ResolveUnknownOutcome MUST fail closed without UnknownResolver.
	ctrl.SimulateUnknownOnNextClick.Store(true)
	if _, err := sess.Click(context.Background(), snap2.Ref(4)); !errors.As(err, &pubErr) || pubErr.Code != nabdbrowse.ErrCodeUnknownOutcome {
		t.Fatalf("expected UNKNOWN_OUTCOME, got %v", err)
	}
	if err := sess.ResolveUnknownOutcome(context.Background(), "agent try"); !errors.As(err, &pubErr) || pubErr.Code != nabdbrowse.ErrCodePolicyDenied {
		t.Fatalf("expected POLICY_DENIED when Session lacks human verifier, got %v", err)
	}
	if err := human.ResolveUnknownOutcome(nabdbrowse.UnknownResolution{ResolvedBy: "human", Note: "verified"}); err != nil {
		t.Fatalf("HumanControl.ResolveUnknownOutcome failed: %v", err)
	}

	// With trusted HumanUnknownResolver, Session.ResolveUnknownOutcome succeeds when triggered cleanly.
	opts2 := nabdbrowse.Options{UnknownResolver: stubHumanResolver{approve: true}}
	nabdbrowse.WithFakeBackend(ctrl)(&opts2)
	s2, _, err := nabdbrowse.OpenWithControl(context.Background(), opts2)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	snap3, _ := s2.Snapshot(context.Background())
	ctrl.SimulateUnknownOnNextClick.Store(true)
	_, _ = s2.Click(context.Background(), snap3.Ref(4))
	if err := s2.ResolveUnknownOutcome(context.Background(), "human checked"); err != nil {
		t.Fatalf("Session.ResolveUnknownOutcome with verifier failed: %v", err)
	}
}

func TestSkillMarkdownMatchesFileSingleSource(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("skills", "nabd-browse", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != nabdbrowse.SkillMarkdown() {
		t.Fatal("embedded SkillMarkdown differs from skills/nabd-browse/SKILL.md")
	}
}

func TestLayer4RootDoesNotImportCDPSessionOrChromedp(t *testing.T) {
	fset := token.NewFileSet()
	for _, file := range []string{"browse.go", "skill.go"} {
		f, err := parser.ParseFile(fset, file, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if strings.Contains(path, "internal/cdp") || strings.Contains(path, "internal/session") || strings.Contains(path, "chromedp") {
				t.Fatalf("%s illegally imports %q (violates design §4.2)", file, path)
			}
		}
	}
}

func TestPublicAPIExposesNoInternalTypes(t *testing.T) {
	// 1. AST inspection of all non-test Go files at the root package.
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		internalPkgs := map[string]string{}
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if !strings.Contains(path, "/internal/") {
				continue
			}
			local := filepath.Base(path)
			if imp.Name != nil && imp.Name.Name != "" && imp.Name.Name != "_" && imp.Name.Name != "." {
				local = imp.Name.Name
			}
			internalPkgs[local] = path
		}

		checkTypeExpr := func(contextDesc string, expr ast.Expr) {
			if expr == nil {
				return
			}
			ast.Inspect(expr, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); ok {
					if impPath, isInternal := internalPkgs[id.Name]; isInternal {
						t.Errorf("%s (%s): exported API leaks internal type %s.%s (%s)", name, contextDesc, id.Name, sel.Sel.Name, impPath)
					}
				}
				return true
			})
		}

		recvIsExported := func(fl *ast.FieldList) bool {
			if fl == nil || len(fl.List) == 0 {
				return true
			}
			expr := fl.List[0].Type
			if se, ok := expr.(*ast.StarExpr); ok {
				expr = se.X
			}
			id, ok := expr.(*ast.Ident)
			return ok && ast.IsExported(id.Name)
		}

		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if !d.Name.IsExported() || !recvIsExported(d.Recv) {
					continue
				}
				if d.Recv != nil {
					for _, fld := range d.Recv.List {
						checkTypeExpr("recv "+d.Name.Name, fld.Type)
					}
				}
				if d.Type.Params != nil {
					for _, fld := range d.Type.Params.List {
						checkTypeExpr("param "+d.Name.Name, fld.Type)
					}
				}
				if d.Type.Results != nil {
					for _, fld := range d.Type.Results.List {
						checkTypeExpr("result "+d.Name.Name, fld.Type)
					}
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if !s.Name.IsExported() {
							continue
						}
						if st, ok := s.Type.(*ast.StructType); ok && st.Fields != nil {
							for _, fld := range st.Fields.List {
								exported := len(fld.Names) == 0 // embedded
								for _, fn := range fld.Names {
									if fn.IsExported() {
										exported = true
										if s.Name.Name == "Options" && strings.Contains(strings.ToLower(fn.Name), "test") {
											t.Errorf("%s: Options must not export test-only field %q", name, fn.Name)
										}
									}
								}
								if exported {
									checkTypeExpr(s.Name.Name+" field", fld.Type)
								}
							}
						} else {
							checkTypeExpr("type "+s.Name.Name, s.Type)
						}
					case *ast.ValueSpec:
						hasExported := false
						for _, vn := range s.Names {
							if vn.IsExported() {
								hasExported = true
								break
							}
						}
						if hasExported {
							checkTypeExpr("val", s.Type)
						}
					}
				}
			}
		}
	}

	// 2. Reflection traversal of exported API types and function signatures.
	seen := map[reflect.Type]bool{}
	var checkReflect func(ctx string, rt reflect.Type)
	checkReflect = func(ctx string, rt reflect.Type) {
		if rt == nil || seen[rt] {
			return
		}
		seen[rt] = true
		if strings.Contains(rt.PkgPath(), "/internal/") {
			t.Errorf("%s: exposed reflect type %s from internal package %q", ctx, rt.Name(), rt.PkgPath())
		}
		switch rt.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Chan:
			checkReflect(ctx, rt.Elem())
		case reflect.Map:
			checkReflect(ctx, rt.Key())
			checkReflect(ctx, rt.Elem())
		case reflect.Func:
			for i := 0; i < rt.NumIn(); i++ {
				checkReflect(ctx, rt.In(i))
			}
			for i := 0; i < rt.NumOut(); i++ {
				checkReflect(ctx, rt.Out(i))
			}
		case reflect.Struct:
			for i := 0; i < rt.NumField(); i++ {
				sf := rt.Field(i)
				if sf.IsExported() {
					checkReflect(ctx+"."+sf.Name, sf.Type)
				}
			}
		case reflect.Interface:
			for i := 0; i < rt.NumMethod(); i++ {
				m := rt.Method(i)
				checkReflect(ctx+"."+m.Name, m.Type)
			}
		}
		for i := 0; i < rt.NumMethod(); i++ {
			m := rt.Method(i)
			if m.IsExported() {
				checkReflect(ctx+"."+m.Name, m.Type)
			}
		}
	}

	publicTypes := []reflect.Type{
		reflect.TypeOf(nabdbrowse.Options{}),
		reflect.TypeOf((*nabdbrowse.Session)(nil)),
		reflect.TypeOf((*nabdbrowse.HumanControl)(nil)),
		reflect.TypeOf(nabdbrowse.Snapshot{}),
		reflect.TypeOf(nabdbrowse.SnapshotOptions{}),
		reflect.TypeOf(nabdbrowse.SnapshotNode{}),
		reflect.TypeOf(nabdbrowse.ExtractResult{}),
		reflect.TypeOf(nabdbrowse.ExtractOptions{}),
		reflect.TypeOf(nabdbrowse.ExtractItem{}),
		reflect.TypeOf(nabdbrowse.ExtractFormat("")),
		reflect.TypeOf(nabdbrowse.GotoResult{}),
		reflect.TypeOf(nabdbrowse.ActionResult{}),
		reflect.TypeOf(nabdbrowse.FillFormResult{}),
		reflect.TypeOf(nabdbrowse.FillFieldResult{}),
		reflect.TypeOf(nabdbrowse.FillFormField{}),
		reflect.TypeOf(nabdbrowse.ScreenshotResult{}),
		reflect.TypeOf((*nabdbrowse.Error)(nil)),
		reflect.TypeOf(nabdbrowse.ApprovalSummary{}),
		reflect.TypeOf(nabdbrowse.CustomPolicy{}),
		reflect.TypeOf(nabdbrowse.UnknownResolution{}),
		reflect.TypeOf(nabdbrowse.Ref{}),
		reflect.TypeOf(nabdbrowse.Mode("")),
		reflect.TypeOf(nabdbrowse.ProfileMode("")),
		reflect.TypeOf(nabdbrowse.DecisionLevel("")),
		reflect.TypeOf(nabdbrowse.ErrorCode("")),
		reflect.TypeOf((*nabdbrowse.CallOption)(nil)).Elem(),
		reflect.TypeOf((*nabdbrowse.HumanUnknownResolver)(nil)).Elem(),
		reflect.TypeOf(nabdbrowse.Open),
		reflect.TypeOf(nabdbrowse.OpenWithControl),
		reflect.TypeOf(nabdbrowse.SkillMarkdown),
	}
	for _, rt := range publicTypes {
		checkReflect(rt.String(), rt)
	}
}

func TestPublicAuditConfigValidation(t *testing.T) {
	// Specifying checkpoint/keys without AuditDir must fail closed with POLICY_DENIED.
	_, err := nabdbrowse.Open(context.Background(), nabdbrowse.Options{
		AuditCheckpointPath: filepath.Join(t.TempDir(), "cp"),
	})
	var pubErr *nabdbrowse.Error
	if !errors.As(err, &pubErr) || pubErr.Code != nabdbrowse.ErrCodePolicyDenied {
		t.Fatalf("err = %v, want POLICY_DENIED when AuditCheckpointPath lacks AuditDir", err)
	}

	// Opening with fake backend + valid 0700 AuditDir creates signed logs and closes cleanly.
	stateDir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ctrl := &nabdbrowse.FakeBackendController{}
	opts := nabdbrowse.Options{
		AuditDir: filepath.Join(stateDir, "logs"),
	}
	nabdbrowse.WithFakeBackend(ctrl)(&opts)
	s, _, err := nabdbrowse.OpenWithControl(context.Background(), opts)
	if err != nil {
		t.Fatalf("OpenWithControl with AuditDir failed: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("idempotent Close failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "logs.keys")); err != nil {
		t.Errorf("expected sibling keys file: %v", err)
	}
}

func TestPublicPhase2InteractiveSnapshotAndExtractMarkdown(t *testing.T) {
	ctrl := &nabdbrowse.FakeBackendController{}
	opts := nabdbrowse.Options{
		Mode: nabdbrowse.ModeInteractiveApproval,
	}
	nabdbrowse.WithFakeBackend(ctrl)(&opts)

	sess, err := nabdbrowse.Open(context.Background(), opts)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer sess.Close()
	if _, err := sess.Goto(context.Background(), "https://shop.example/"); err != nil {
		t.Fatalf("Goto failed: %v", err)
	}

	snap, err := sess.SnapshotWithOptions(context.Background(), nabdbrowse.SnapshotOptions{InteractiveOnly: true})
	if err != nil {
		t.Fatalf("SnapshotWithOptions failed: %v", err)
	}
	if snap.FilteredCount != 1 || snap.Truncated || len(snap.Nodes) != 4 {
		t.Fatalf("unexpected SnapshotWithOptions result: %+v", snap)
	}
	rawSnap, err := json.Marshal(snap)
	if err != nil || !strings.Contains(string(rawSnap), `"filtered_count":1`) {
		t.Fatalf("unexpected marshaled snapshot: %s (err=%v)", rawSnap, err)
	}

	txtExt, err := sess.Extract(context.Background())
	if err != nil {
		t.Fatalf("Extract failed: %v", err)
	}
	if txtExt.Format != string(nabdbrowse.ExtractFormatText) || txtExt.Markdown != "" || len(txtExt.Items) == 0 {
		t.Fatalf("unexpected default Extract result: %+v", txtExt)
	}

	ext, err := sess.ExtractWithOptions(context.Background(), nabdbrowse.ExtractOptions{Format: nabdbrowse.ExtractFormatMarkdown})
	if err != nil {
		t.Fatalf("ExtractWithOptions(markdown) failed: %v", err)
	}
	if ext.Format != "markdown" || !strings.Contains(ext.Markdown, "# Test Page") || !ext.UntrustedData {
		t.Fatalf("unexpected ExtractWithOptions(markdown) result: %+v", ext)
	}

	if _, err := sess.ExtractWithOptions(context.Background(), nabdbrowse.ExtractOptions{Format: "bad"}); err == nil {
		t.Fatal("ExtractWithOptions with invalid format must fail")
	} else {
		var pubErr *nabdbrowse.Error
		if !errors.As(err, &pubErr) || pubErr.Code != nabdbrowse.ErrCodePolicyDenied {
			t.Fatalf("invalid format err = %v, want POLICY_DENIED", err)
		}
	}
}
