package safety

import (
	"net/url"
	"slices"
	"strings"
	"unicode"
)

// Action names supported by the classifier.
const (
	ActionGoto       = "goto"
	ActionSnapshot   = "snapshot"
	ActionExtract    = "extract"
	ActionScroll     = "scroll"
	ActionClick      = "click"
	ActionFill       = "fill"
	ActionFillForm   = "fill_form"
	ActionSelect     = "select"
	ActionPressKey   = "press_key"
	ActionScreenshot = "screenshot"
	ActionEval       = "eval"
	ActionUpload     = "upload"
	ActionDownload   = "download"
)

// FieldSpec describes an abstract form field without referencing internal/agent.
type FieldSpec struct {
	Ref          int
	Tag          string
	InputType    string
	Autocomplete string
	Name         string
	AriaLabel    string
	Value        string
	Sensitive    bool
}

// ActionInput is the abstract action descriptor passed to Classify.
type ActionInput struct {
	Mode                    Mode
	Action                  string
	URL                     string
	PageOrigin              string
	PageURL                 string
	PageTitle               string
	PageHasSensitiveField   bool
	PageSensitive           bool
	Method                  string
	Role                    string
	Name                    string
	AriaLabel               string
	Value                   string
	Field                   FieldSpec
	Fields                  []FieldSpec
	ClassificationUncertain bool
	Custom                  *CustomPolicy
}

// Classification is the outcome of Classify.
type Classification struct {
	Level     DecisionLevel
	Code      ErrorCode
	Reasons   []string
	Sensitive bool
}

var forbiddenSchemes = map[string]bool{
	"file":       true,
	"chrome":     true,
	"devtools":   true,
	"blob":       true,
	"data":       true,
	"javascript": true,
	"vbscript":   true,
}

var sensitiveKeywords = []string{
	// Arabic (normalized: no diacritics/tatweel, alef -> ا, ة -> ه, ى -> ي)
	"دفع",
	"ادفع",
	"شراء",
	"اتمام الطلب",
	"تحويل",
	"حذف",
	"ازاله",
	"تسجيل الدخول",
	"كلمه المرور",
	"كلمه السر",
	"رمز التحقق",
	"تاكيد",
	"ارسال",
	"بطاقه ائتمان",
	// English
	"pay",
	"payment",
	"purchase",
	"checkout",
	"buy",
	"delete",
	"remove",
	"transfer",
	"confirm",
	"submit",
	"login",
	"signin",
	"sign-in",
	"password",
	"passwd",
	"otp",
	"one-time",
	"credit card",
	"card number",
	"cvv",
}

// pageAuthPayKeywords are used to classify overall page sensitivity for screenshots.
var pageAuthPayKeywords = []string{
	"دفع", "ادفع", "شراء", "اتمام الطلب", "تسجيل الدخول", "كلمه المرور", "رمز التحقق",
	"pay", "payment", "checkout", "login", "signin", "sign-in", "password", "otp", "card",
}

// Classify evaluates an abstract action under docs/design.md §6.5 (fail-closed).
func Classify(in ActionInput) (Classification, *SafetyError) {
	mode, err := ParseMode(string(in.Mode))
	if err != nil {
		return Classification{Level: DecisionDeny, Code: ErrCodePolicyDenied, Reasons: []string{"unknown_mode"}}, err.(*SafetyError)
	}

	action := strings.ToLower(strings.TrimSpace(in.Action))
	switch action {
	case ActionEval:
		return denyClass("eval_excluded", "eval is excluded from MVP")
	case ActionUpload, "file_chooser":
		return denyClass("file_upload_denied", "file upload is denied in Phase 1")
	case ActionDownload:
		return denyClass("download_denied", "file download is denied")
	case ActionGoto, ActionSnapshot, ActionExtract, ActionScroll, ActionClick, ActionFill, ActionFillForm, ActionSelect, ActionPressKey, ActionScreenshot:
	default:
		return denyClass("unknown_action", "unknown action is denied (fail-closed)")
	}

	// Hard scheme and embedded-credential blocks across all modes.
	if reason, bad := checkForbiddenURL(in.URL, action == ActionGoto); bad {
		return denyClass(reason, "destination scheme or embedded credentials are forbidden by policy")
	}
	if reason, bad := checkForbiddenURL(in.PageURL, false); bad {
		return denyClass(reason, "page scheme or embedded credentials are forbidden by policy")
	}

	// Check file inputs structurally (file chooser is denied in Phase 1).
	if hasFileInput(in.Field) || slices.ContainsFunc(in.Fields, hasFileInput) {
		return denyClass("file_input_denied", "file input interaction is denied in Phase 1")
	}

	pageSens, pageReasons := assessPageSensitivity(in)

	// Read-only mode (§6.5): only goto (GET/HEAD), snapshot, extract, scroll, and non-sensitive screenshot.
	if mode == ModeReadOnly {
		switch action {
		case ActionSnapshot, ActionExtract, ActionScroll:
			return applyUncertaintyAndCustom(Classification{Level: DecisionAllow}, in, pageSens)
		case ActionGoto:
			m := strings.ToUpper(strings.TrimSpace(in.Method))
			if m != "" && m != "GET" && m != "HEAD" {
				return denyClass("read_only_non_get", "non-GET/HEAD navigation is denied in read-only mode")
			}
			return applyUncertaintyAndCustom(Classification{Level: DecisionAllow}, in, pageSens)
		case ActionScreenshot:
			if pageSens || in.ClassificationUncertain {
				return denyClass("read_only_sensitive_screenshot", "screenshot of sensitive page is denied in read-only mode")
			}
			return applyUncertaintyAndCustom(Classification{Level: DecisionAllow}, in, false)
		default:
			return denyClass("read_only_mutating_action", "mutating or interactive action is denied in read-only mode")
		}
	}

	// Interactive-approval / custom base classification.
	var reasons []string
	level := DecisionAllow

	switch action {
	case ActionSnapshot, ActionExtract, ActionScroll:
		// Read-only navigation/observation actions stay Allow unless uncertain/custom.
	case ActionGoto:
		m := strings.ToUpper(strings.TrimSpace(in.Method))
		if m != "" && m != "GET" && m != "HEAD" {
			level = DecisionApprove
			reasons = append(reasons, "non_get_method")
		}
	case ActionScreenshot:
		if pageSens {
			level = DecisionApprove
			reasons = append(reasons, pageReasons...)
		}
	case ActionClick, ActionSelect, ActionPressKey, ActionFill, ActionFillForm:
		if r := collectMutationRisks(in); len(r) > 0 {
			level = DecisionApprove
			reasons = append(reasons, r...)
		}
	}

	res := Classification{
		Level:     level,
		Reasons:   reasons,
		Sensitive: level != DecisionAllow || pageSens,
	}
	return applyUncertaintyAndCustom(res, in, pageSens)
}

func denyClass(reason, msg string) (Classification, *SafetyError) {
	return Classification{
		Level:     DecisionDeny,
		Code:      ErrCodePolicyDenied,
		Reasons:   []string{reason},
		Sensitive: true,
	}, NewPolicyDenied(reason, msg)
}

func applyUncertaintyAndCustom(res Classification, in ActionInput, pageSens bool) (Classification, *SafetyError) {
	if res.Level == DecisionDeny {
		return res, NewPolicyDenied(strings.Join(res.Reasons, ","), "action denied by safety policy")
	}
	if in.ClassificationUncertain {
		res.Level = tighten(res.Level, DecisionApprove)
		res.Reasons = append(res.Reasons, "classification_uncertain")
		res.Sensitive = true
	}
	if in.Mode == ModeCustom && in.Custom != nil {
		action := strings.ToLower(strings.TrimSpace(in.Action))
		if ov, ok := in.Custom.ActionOverrides[action]; ok {
			prev := res.Level
			res.Level = tighten(res.Level, ov)
			if res.Level != prev {
				res.Reasons = append(res.Reasons, "custom_policy_override")
			}
		}
		if pageSens && action == ActionScreenshot {
			res.Level = tighten(res.Level, DecisionApprove)
		}
	}
	switch res.Level {
	case DecisionDeny:
		res.Code = ErrCodePolicyDenied
		res.Sensitive = true
		return res, NewPolicyDenied(strings.Join(res.Reasons, ","), "action denied by custom policy")
	case DecisionApprove:
		res.Code = ErrCodeApprovalRequired
		res.Sensitive = true
		return res, NewApprovalRequired("", strings.Join(res.Reasons, ","), "action requires human approval", map[string]any{
			"reasons": res.Reasons,
		})
	default:
		return res, nil
	}
}

func checkForbiddenURL(raw string, requireHTTP bool) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		if requireHTTP {
			return "missing_url", true
		}
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "invalid_url", true
	}
	scheme := strings.ToLower(u.Scheme)
	if forbiddenSchemes[scheme] {
		return "forbidden_scheme_" + scheme, true
	}
	if requireHTTP && scheme != "http" && scheme != "https" {
		return "unsupported_scheme", true
	}
	if requireHTTP && u.Host == "" {
		return "missing_host", true
	}
	if u.User != nil {
		return "embedded_credentials", true
	}
	return "", false
}

func hasFileInput(f FieldSpec) bool {
	return strings.EqualFold(strings.TrimSpace(f.InputType), "file")
}

func isSensitiveField(f FieldSpec) (bool, string) {
	if f.Sensitive {
		return true, "sticky_sensitive_field"
	}
	if strings.EqualFold(strings.TrimSpace(f.InputType), "password") {
		return true, "password_field"
	}
	ac := strings.ToLower(strings.TrimSpace(f.Autocomplete))
	for _, tok := range strings.Fields(ac) {
		if strings.HasPrefix(tok, "cc-") || tok == "one-time-code" || tok == "current-password" || tok == "new-password" {
			return true, "sensitive_autocomplete_" + tok
		}
	}
	return false, ""
}

func assessPageSensitivity(in ActionInput) (bool, []string) {
	var reasons []string
	if in.PageSensitive {
		reasons = append(reasons, "page_marked_sensitive")
	}
	if in.PageHasSensitiveField {
		reasons = append(reasons, "page_has_sensitive_field")
	}
	if matchAnyKeyword(pageAuthPayKeywords, nil, in.PageTitle, urlPathAndQuery(in.PageURL)) {
		reasons = append(reasons, "page_auth_or_payment_signal")
	}
	if in.Custom != nil && len(in.Custom.SensitiveOrigins) > 0 {
		po := originOf(in.PageOrigin)
		if po == "" {
			po = originOf(in.PageURL)
		}
		for _, s := range in.Custom.SensitiveOrigins {
			if po != "" && originOf(s) == po {
				reasons = append(reasons, "custom_sensitive_origin")
				break
			}
		}
	}
	return len(reasons) > 0, reasons
}

func collectMutationRisks(in ActionInput) []string {
	var reasons []string
	if m := strings.ToUpper(strings.TrimSpace(in.Method)); m != "" && m != "GET" && m != "HEAD" {
		reasons = append(reasons, "non_get_method_"+m)
	}
	if isCrossOrigin(in.PageOrigin, in.URL) {
		reasons = append(reasons, "cross_origin_target")
	}
	if ok, why := isSensitiveField(in.Field); ok {
		reasons = append(reasons, why)
	}
	for _, f := range in.Fields {
		if ok, why := isSensitiveField(f); ok {
			reasons = append(reasons, why)
		}
		if matchFieldKeywords(f, extraKeywords(in)) {
			reasons = append(reasons, "sensitive_field_keyword")
		}
	}
	if matchFieldKeywords(in.Field, extraKeywords(in)) {
		reasons = append(reasons, "sensitive_field_keyword")
	}
	if matchAnyKeyword(sensitiveKeywords, extraKeywords(in), in.Name, in.AriaLabel, in.Value, urlPathAndQuery(in.URL)) {
		reasons = append(reasons, "sensitive_keyword")
	}
	return dedupe(reasons)
}

func extraKeywords(in ActionInput) []string {
	if in.Custom == nil {
		return nil
	}
	return in.Custom.ExtraKeywords
}

func matchFieldKeywords(f FieldSpec, extra []string) bool {
	return matchAnyKeyword(sensitiveKeywords, extra, f.Name, f.AriaLabel, f.Value)
}

func matchAnyKeyword(base, extra []string, texts ...string) bool {
	for _, raw := range texts {
		if raw == "" {
			continue
		}
		norm := normalizeText(raw)
		if norm == "" {
			continue
		}
		for _, kw := range base {
			if containsTokenOrPhrase(norm, normalizeText(kw)) {
				return true
			}
		}
		for _, kw := range extra {
			if nk := normalizeText(kw); nk != "" && containsTokenOrPhrase(norm, nk) {
				return true
			}
		}
	}
	return false
}

func containsTokenOrPhrase(normText, normKW string) bool {
	if normKW == "" {
		return false
	}
	// If the keyword has spaces or non-ASCII (Arabic), substring matching after
	// normalization catches prefixes like "للدفع" / "بشراء". For short ASCII words,
	// enforce word boundaries to reduce false positives on unrelated identifiers.
	if strings.ContainsRune(normKW, ' ') || !isASCIIOnly(normKW) {
		return strings.Contains(normText, normKW)
	}
	idx := 0
	for {
		pos := strings.Index(normText[idx:], normKW)
		if pos < 0 {
			return false
		}
		start := idx + pos
		end := start + len(normKW)
		leftOK := start == 0 || !isASCIILetterOrDigit(normText[start-1])
		rightOK := end == len(normText) || !isASCIILetterOrDigit(normText[end])
		if leftOK && rightOK {
			return true
		}
		idx = start + 1
	}
}

func isASCIIOnly(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func isASCIILetterOrDigit(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

// normalizeText strips Unicode format characters (unicode.Cf: ZWNJ, ZWJ, bidi
// overrides, BOM, soft hyphen, etc.), combining nonspacing marks (unicode.Mn),
// and Arabic diacritics/tatweel, expands Arabic Presentation Forms, normalizes
// alef/teh marbuta/alef maksura (and Persian kaf/yeh), lowercases letters, and
// collapses separators.
func normalizeText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := true
	writeNormRune := func(r rune) {
		switch {
		case r == '\u0640': // Tatweel
			return
		case unicode.Is(unicode.Cf, r): // Format characters (U+200B..U+200F, U+202A..U+202E, U+2066..U+2069, U+FEFF, U+061C, U+00AD, etc.)
			return
		case (r >= '\u064B' && r <= '\u065F') || r == '\u0670' || unicode.Is(unicode.Mn, r): // Arabic diacritics & combining marks
			return
		case r == 'أ' || r == 'إ' || r == 'آ' || r == 'ٱ':
			r = 'ا'
		case r == 'ة':
			r = 'ه'
		case r == 'ى' || r == 'ی':
			r = 'ي'
		case r == 'ک':
			r = 'ك'
		case unicode.IsSpace(r) || r == '_' || r == '-' || r == '/' || r == '?' || r == '&' || r == '=':
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			return
		default:
			r = unicode.ToLower(r)
		}
		b.WriteRune(r)
		lastSpace = false
	}
	for _, r := range s {
		if expanded, ok := arabicPresentationForms[r]; ok {
			for _, er := range expanded {
				writeNormRune(er)
			}
			continue
		}
		writeNormRune(r)
	}
	return strings.TrimSpace(b.String())
}

func urlPathAndQuery(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if u.RawQuery == "" {
		return u.Path
	}
	return u.Path + " " + u.RawQuery
}

func originOf(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func isCrossOrigin(pageOrigin, targetURL string) bool {
	po := originOf(pageOrigin)
	to := originOf(targetURL)
	return po != "" && to != "" && po != to
}

func dedupe(in []string) []string {
	if len(in) <= 1 {
		return in
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, x := range in {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}
