package nabdbrowse_test

import (
	"context"
	"errors"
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
