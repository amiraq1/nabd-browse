package safety

import (
	"testing"
)

func TestClassifyFailClosedAndDeniedActions(t *testing.T) {
	cases := []struct {
		name string
		in   ActionInput
	}{
		{"unknown mode", ActionInput{Mode: "yolo", Action: ActionSnapshot}},
		{"empty mode", ActionInput{Mode: "", Action: ActionSnapshot}},
		{"unknown action", ActionInput{Mode: ModeInteractiveApproval, Action: "run_shell"}},
		{"empty action", ActionInput{Mode: ModeInteractiveApproval, Action: ""}},
		{"eval excluded", ActionInput{Mode: ModeInteractiveApproval, Action: ActionEval}},
		{"upload denied", ActionInput{Mode: ModeInteractiveApproval, Action: ActionUpload}},
		{"file_chooser denied", ActionInput{Mode: ModeInteractiveApproval, Action: "file_chooser"}},
		{"download denied", ActionInput{Mode: ModeInteractiveApproval, Action: ActionDownload}},
		{"file input denied", ActionInput{Mode: ModeInteractiveApproval, Action: ActionClick, Field: FieldSpec{InputType: "file"}}},
		{"fill_form file input denied", ActionInput{Mode: ModeInteractiveApproval, Action: ActionFillForm, Fields: []FieldSpec{{InputType: "text"}, {InputType: "FILE"}}}},
		{"goto file scheme", ActionInput{Mode: ModeInteractiveApproval, Action: ActionGoto, URL: "file:///etc/passwd"}},
		{"goto chrome scheme", ActionInput{Mode: ModeInteractiveApproval, Action: ActionGoto, URL: "chrome://settings"}},
		{"goto devtools scheme", ActionInput{Mode: ModeInteractiveApproval, Action: ActionGoto, URL: "devtools://devtools"}},
		{"goto blob scheme", ActionInput{Mode: ModeInteractiveApproval, Action: ActionGoto, URL: "blob:https://example.com/1"}},
		{"goto data scheme", ActionInput{Mode: ModeInteractiveApproval, Action: ActionGoto, URL: "data:text/html,hi"}},
		{"goto userinfo credentials", ActionInput{Mode: ModeInteractiveApproval, Action: ActionGoto, URL: "https://user:pass@example.com/"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Classify(tc.in)
			if res.Level != DecisionDeny || res.Code != ErrCodePolicyDenied || err == nil || err.Code != ErrCodePolicyDenied {
				t.Fatalf("got res=%+v err=%v, want Deny/POLICY_DENIED", res, err)
			}
		})
	}
}

func TestClassifyReadOnlyMode(t *testing.T) {
	allow := []ActionInput{
		{Mode: ModeReadOnly, Action: ActionGoto, URL: "https://example.com/docs"},
		{Mode: ModeReadOnly, Action: ActionGoto, URL: "https://example.com/docs", Method: "HEAD"},
		{Mode: ModeReadOnly, Action: ActionSnapshot},
		{Mode: ModeReadOnly, Action: ActionExtract},
		{Mode: ModeReadOnly, Action: ActionScroll},
		{Mode: ModeReadOnly, Action: ActionScreenshot, PageURL: "https://example.com/docs", PageTitle: "Docs"},
	}
	for _, in := range allow {
		res, err := Classify(in)
		if res.Level != DecisionAllow || err != nil {
			t.Errorf("read-only %s: got %+v err=%v, want Allow", in.Action, res, err)
		}
	}

	deny := []ActionInput{
		{Mode: ModeReadOnly, Action: ActionClick, Name: "Next"},
		{Mode: ModeReadOnly, Action: ActionFill, Field: FieldSpec{InputType: "text"}},
		{Mode: ModeReadOnly, Action: ActionFillForm, Fields: []FieldSpec{{InputType: "text"}}},
		{Mode: ModeReadOnly, Action: ActionSelect},
		{Mode: ModeReadOnly, Action: ActionPressKey},
		{Mode: ModeReadOnly, Action: ActionGoto, URL: "https://example.com/submit", Method: "POST"},
		{Mode: ModeReadOnly, Action: ActionScreenshot, PageHasSensitiveField: true},
		{Mode: ModeReadOnly, Action: ActionScreenshot, PageTitle: "تسجيل الدخول"},
	}
	for _, in := range deny {
		res, err := Classify(in)
		if res.Level != DecisionDeny || err == nil || err.Code != ErrCodePolicyDenied {
			t.Errorf("read-only %s should be denied, got %+v err=%v", in.Action, res, err)
		}
	}
}

func TestClassifySensitiveSignalsAndKeywords(t *testing.T) {
	approveCases := []struct {
		name string
		in   ActionInput
	}{
		{"password input", ActionInput{Mode: ModeInteractiveApproval, Action: ActionFill, Field: FieldSpec{InputType: "PASSWORD"}}},
		{"cc-number autocomplete", ActionInput{Mode: ModeInteractiveApproval, Action: ActionFill, Field: FieldSpec{InputType: "text", Autocomplete: "cc-number"}}},
		{"one-time-code autocomplete", ActionInput{Mode: ModeInteractiveApproval, Action: ActionFill, Field: FieldSpec{InputType: "text", Autocomplete: "one-time-code"}}},
		{"current-password autocomplete", ActionInput{Mode: ModeInteractiveApproval, Action: ActionFill, Field: FieldSpec{InputType: "text", Autocomplete: "current-password"}}},
		{"new-password autocomplete", ActionInput{Mode: ModeInteractiveApproval, Action: ActionFill, Field: FieldSpec{InputType: "text", Autocomplete: "new-password"}}},
		{"fill_form mixed sensitive", ActionInput{Mode: ModeInteractiveApproval, Action: ActionFillForm, Fields: []FieldSpec{
			{Ref: 1, InputType: "text", Name: "الاسم الكامل"},
			{Ref: 2, InputType: "text", Autocomplete: "one-time-code"},
		}}},
		{"Arabic payment with diacritics", ActionInput{Mode: ModeInteractiveApproval, Action: ActionClick, Name: "إِتْمَام الطَّلَب والدَّفْع"}},
		{"Arabic login button", ActionInput{Mode: ModeInteractiveApproval, Action: ActionClick, AriaLabel: "تـسـجـيـل الدخـول"}},
		{"Arabic OTP label", ActionInput{Mode: ModeInteractiveApproval, Action: ActionFill, Field: FieldSpec{InputType: "text", AriaLabel: "رمز التحقق"}}},
		{"English checkout", ActionInput{Mode: ModeInteractiveApproval, Action: ActionClick, Name: "Proceed to Checkout"}},
		{"English delete", ActionInput{Mode: ModeInteractiveApproval, Action: ActionClick, Name: "Delete Account"}},
		{"cross-origin submit", ActionInput{Mode: ModeInteractiveApproval, Action: ActionClick, Name: "Go", PageOrigin: "https://shop.example", URL: "https://pay.other/form"}},
		{"non-GET method", ActionInput{Mode: ModeInteractiveApproval, Action: ActionClick, Name: "Next", Method: "POST"}},
		{"screenshot on password page", ActionInput{Mode: ModeInteractiveApproval, Action: ActionScreenshot, PageHasSensitiveField: true}},
		{"screenshot on Arabic login page", ActionInput{Mode: ModeInteractiveApproval, Action: ActionScreenshot, PageTitle: "تسجيل الدخول لحسابك"}},
		{"screenshot on checkout path", ActionInput{Mode: ModeInteractiveApproval, Action: ActionScreenshot, PageURL: "https://shop.example/checkout"}},
		{"uncertainty escalates to approve", ActionInput{Mode: ModeInteractiveApproval, Action: ActionClick, Name: "Info", ClassificationUncertain: true}},
		{"uncertainty on read escalates to approve", ActionInput{Mode: ModeInteractiveApproval, Action: ActionSnapshot, ClassificationUncertain: true}},
	}
	for _, tc := range approveCases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Classify(tc.in)
			if res.Level != DecisionApprove || err == nil || err.Code != ErrCodeApprovalRequired {
				t.Fatalf("got res=%+v err=%v, want Approve/APPROVAL_REQUIRED", res, err)
			}
		})
	}
}

func TestClassifyBenignAllowAndCustomPolicyOnlyTightens(t *testing.T) {
	allowCases := []ActionInput{
		{Mode: ModeInteractiveApproval, Action: ActionGoto, URL: "https://example.com/"},
		{Mode: ModeInteractiveApproval, Action: ActionSnapshot},
		{Mode: ModeInteractiveApproval, Action: ActionExtract},
		{Mode: ModeInteractiveApproval, Action: ActionScroll},
		{Mode: ModeInteractiveApproval, Action: ActionClick, Name: "Next Page", PageOrigin: "https://example.com", URL: "https://example.com/page/2"},
		{Mode: ModeInteractiveApproval, Action: ActionFill, Field: FieldSpec{InputType: "text", Name: "الاسم الكامل"}},
		{Mode: ModeInteractiveApproval, Action: ActionScreenshot, PageURL: "https://example.com/articles", PageTitle: "مقالات عامة"},
	}
	for _, in := range allowCases {
		res, err := Classify(in)
		if res.Level != DecisionAllow || err != nil {
			t.Errorf("benign %s: got %+v err=%v, want Allow", in.Action, res, err)
		}
	}

	// Custom policy can tighten Allow -> Approve or Deny, never weaken Approve -> Allow or Deny -> Allow.
	cp := &CustomPolicy{
		ActionOverrides: map[string]DecisionLevel{
			ActionScroll: DecisionApprove,
			ActionClick:  DecisionAllow, // attempt to relax sensitive click must fail
			ActionEval:   DecisionAllow, // attempt to allow eval must fail
		},
		SensitiveOrigins: []string{"https://bank.example"},
	}
	res, err := Classify(ActionInput{Mode: ModeCustom, Action: ActionScroll, Custom: cp})
	if res.Level != DecisionApprove || err == nil || err.Code != ErrCodeApprovalRequired {
		t.Fatalf("custom tighten Allow->Approve failed: %+v %v", res, err)
	}
	res, err = Classify(ActionInput{Mode: ModeCustom, Action: ActionClick, Name: "Pay now", Custom: cp})
	if res.Level != DecisionApprove || err == nil {
		t.Fatalf("custom policy must not relax sensitive Approve->Allow: %+v %v", res, err)
	}
	res, err = Classify(ActionInput{Mode: ModeCustom, Action: ActionEval, Custom: cp})
	if res.Level != DecisionDeny || err == nil {
		t.Fatalf("custom policy must not allow eval: %+v %v", res, err)
	}
	res, err = Classify(ActionInput{Mode: ModeCustom, Action: ActionScreenshot, PageOrigin: "https://bank.example", Custom: cp})
	if res.Level != DecisionApprove || err == nil {
		t.Fatalf("custom sensitive origin must escalate screenshot: %+v %v", res, err)
	}
}

func TestF02ClassifierCfAndArabicPresentationForms(t *testing.T) {
	cases := []struct {
		name string
		in   ActionInput
	}{
		{"Arabic ZWNJ evasion", ActionInput{Mode: ModeInteractiveApproval, Action: ActionClick, Name: "إت\u200cمام الد\u200cفع"}},
		{"ASCII ZWNJ evasion", ActionInput{Mode: ModeInteractiveApproval, Action: ActionClick, Name: "p\u200cay"}},
		{"ASCII ZWSP/RLO/BOM/LRI/soft-hyphen evasion", ActionInput{Mode: ModeInteractiveApproval, Action: ActionClick, Name: "\uFEFFch\u200be\u200dc\u202ek\u2066o\u2069u\u00adt"}},
		{"Arabic Presentation Forms-B payment", ActionInput{Mode: ModeInteractiveApproval, Action: ActionClick, Name: "\uFE87\uFE97\uFEE4\uFE8E\uFEE1 \uFE8D\uFEDF\uFEAA\uFED3\uFECA"}},
		{"Arabic Presentation Forms-B with diacritic form", ActionInput{Mode: ModeInteractiveApproval, Action: ActionClick, Name: "\uFEAA\uFE76\uFED3\uFECA"}},
		{"Arabic Presentation Forms-A ligature + Persian letters", ActionInput{Mode: ModeInteractiveApproval, Action: ActionClick, Name: "\uFC0C\uFEED\uFBFE\uFEDF"}},
		{"Arabic Presentation Forms-A alef wasla checkout", ActionInput{Mode: ModeInteractiveApproval, Action: ActionClick, Name: "\uFB50\uFE97\uFEE4\uFE8E\uFEE1 \uFE8D\uFEDF\uFEC3\uFEDF\uFE90"}},
		{"Screenshot title with ZWNJ evasion", ActionInput{Mode: ModeInteractiveApproval, Action: ActionScreenshot, PageTitle: "تس\u200cجيل الدخ\u200cول"}},
		{"ReadOnly screenshot title with ZWNJ evasion", ActionInput{Mode: ModeReadOnly, Action: ActionScreenshot, PageTitle: "p\u200cay\u200cment"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Classify(tc.in)
			if tc.in.Mode == ModeReadOnly {
				if res.Level != DecisionDeny || err == nil || err.Code != ErrCodePolicyDenied {
					t.Fatalf("got res=%+v err=%v, want Deny/POLICY_DENIED", res, err)
				}
				return
			}
			if res.Level != DecisionApprove || err == nil || err.Code != ErrCodeApprovalRequired {
				t.Fatalf("got res=%+v err=%v, want Approve/APPROVAL_REQUIRED", res, err)
			}
		})
	}
	// Verify Lam-Alef ligatures in Arabic Presentation Forms-B decompose cleanly.
	if got := normalizeText("\uFEFB\uFE97\uFEB2\uFEA9\uFEF1\uFEA9"); got != "لاتسديد" {
		t.Fatalf("normalizeText Lam-Alef = %q, want %q", got, "لاتسديد")
	}
}
