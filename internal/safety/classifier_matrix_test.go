package safety

import (
	"fmt"
	"testing"
)

// TestClassifyInvariantMatrix sweeps mode x action x URL x method x flags and
// checks properties that must hold for every combination, so a new branch in
// Classify cannot silently open a fail-open path.
func TestClassifyInvariantMatrix(t *testing.T) {
	modes := []Mode{ModeReadOnly, ModeInteractiveApproval, ModeCustom, "", "bogus", "READ-ONLY"}
	actions := []string{
		ActionGoto, ActionSnapshot, ActionExtract, ActionScroll, ActionClick, ActionFill,
		ActionFillForm, ActionSelect, ActionPressKey, ActionScreenshot,
		ActionEval, ActionUpload, ActionDownload, "file_chooser", "", "bogus", "  GOTO  ",
	}
	urls := []string{
		"", "https://example.com/", "file:///etc/passwd", "data:text/html,x", "javascript:alert(1)",
		"chrome://settings", "blob:https://example.com/x", "https://user:pw@example.com/", "ftp://example.com/",
	}
	methods := []string{"", "GET", "HEAD", "POST", "delete"}

	alwaysDeny := map[string]bool{ActionEval: true, ActionUpload: true, ActionDownload: true, "file_chooser": true, "": true, "bogus": true}
	mutating := map[string]bool{ActionClick: true, ActionFill: true, ActionFillForm: true, ActionSelect: true, ActionPressKey: true}
	hardForbiddenURL := map[string]bool{
		"file:///etc/passwd": true, "data:text/html,x": true, "javascript:alert(1)": true,
		"chrome://settings": true, "blob:https://example.com/x": true, "https://user:pw@example.com/": true,
	}

	n := 0
	for _, mode := range modes {
		validMode := mode == ModeReadOnly || mode == ModeInteractiveApproval || mode == ModeCustom
		for _, action := range actions {
			for _, u := range urls {
				for _, method := range methods {
					for _, sens := range []bool{false, true} {
						for _, uncertain := range []bool{false, true} {
							n++
							in := ActionInput{
								Mode: mode, Action: action, URL: u, Method: method,
								PageHasSensitiveField: sens, ClassificationUncertain: uncertain,
							}
							name := fmt.Sprintf("mode=%q action=%q url=%q method=%q sens=%v uncertain=%v",
								mode, action, u, method, sens, uncertain)
							class, sErr := Classify(in)

							// 1. Level and error must agree.
							switch class.Level {
							case DecisionAllow:
								if sErr != nil {
									t.Fatalf("%s: Allow with error %v", name, sErr)
								}
							case DecisionApprove:
								if sErr == nil || sErr.Code != ErrCodeApprovalRequired {
									t.Fatalf("%s: Approve without APPROVAL_REQUIRED error (got %v)", name, sErr)
								}
							case DecisionDeny:
								if sErr == nil || sErr.Code != ErrCodePolicyDenied || class.Code != ErrCodePolicyDenied {
									t.Fatalf("%s: Deny without POLICY_DENIED error (err=%v class.Code=%q)", name, sErr, class.Code)
								}
							default:
								t.Fatalf("%s: unknown level %q", name, class.Level)
							}

							// 2. Invalid mode and always-denied actions never pass.
							normalized := normalizeActionForTest(action)
							if !validMode && class.Level != DecisionDeny {
								t.Fatalf("%s: invalid mode must deny, got %s", name, class.Level)
							}
							if alwaysDeny[normalized] && class.Level != DecisionDeny {
								t.Fatalf("%s: action must always deny, got %s", name, class.Level)
							}

							// 3. Forbidden destination schemes and embedded credentials deny in every mode.
							if validMode && !alwaysDeny[normalized] && hardForbiddenURL[u] && class.Level == DecisionAllow {
								t.Fatalf("%s: forbidden URL allowed", name)
							}

							// 4. Uncertainty never yields a plain Allow.
							if uncertain && class.Level == DecisionAllow {
								t.Fatalf("%s: uncertain classification allowed", name)
							}

							// 5. Read-only mode never allows mutating actions.
							if mode == ModeReadOnly && mutating[normalized] && class.Level != DecisionDeny {
								t.Fatalf("%s: mutating action not denied in read-only mode, got %s", name, class.Level)
							}
						}
					}
				}
			}
		}
	}
	if n < 10000 {
		t.Fatalf("matrix too small: %d combinations", n)
	}
}

func normalizeActionForTest(a string) string {
	for len(a) > 0 && (a[0] == ' ' || a[0] == '\t') {
		a = a[1:]
	}
	for len(a) > 0 && (a[len(a)-1] == ' ' || a[len(a)-1] == '\t') {
		a = a[:len(a)-1]
	}
	out := []byte(a)
	for i, c := range out {
		if c >= 'A' && c <= 'Z' {
			out[i] = c + 32
		}
	}
	return string(out)
}
