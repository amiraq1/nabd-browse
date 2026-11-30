package agent

import (
	"fmt"
	"net/url"
	"strings"
	"unicode"

	"github.com/amiraq1/nabd-browse/internal/safety"
)

// ExtractFormat selects the output format for ExtractWithOptions.
type ExtractFormat string

const (
	ExtractFormatText     ExtractFormat = "text"
	ExtractFormatMarkdown ExtractFormat = "markdown"
)

// ExtractOptions configures ExtractWithOptions.
type ExtractOptions struct {
	Format ExtractFormat `json:"format,omitempty"`
}

// normalizeExtractFormat validates and normalizes an ExtractFormat value.
func normalizeExtractFormat(f ExtractFormat) (ExtractFormat, error) {
	s := strings.ToLower(strings.TrimSpace(string(f)))
	switch s {
	case "", string(ExtractFormatText):
		return ExtractFormatText, nil
	case string(ExtractFormatMarkdown):
		return ExtractFormatMarkdown, nil
	default:
		return "", safety.NewPolicyDenied("INVALID_EXTRACT_FORMAT", fmt.Sprintf("unsupported extract format %q (expected text or markdown)", string(f)))
	}
}

// buildExtractMarkdown converts the AX tree (plus DOM attributes from describe
// when needed for links/sensitivity) into safe readable Markdown without JS eval.
//
// Security properties:
//   - Sensitive field values (password, cc-*, one-time-code, protected, or uninspectable
//     value-bearing nodes) are always replaced with "[redacted]".
//   - Heading, link, paragraph, and list text is passed through SanitizeText to strip
//     bidi overrides / Cc characters, and Markdown structural tokens are escaped so
//     untrusted page text cannot inject headings, links, images, or instructions.
//   - Link URLs are validated strictly against http/https (resolving safe relative links
//     against pageURL); forbidden or non-HTTP(S) schemes render as plain escaped text.
func buildExtractMarkdown(
	pageURL string,
	rawNodes []rawAXNode,
	describe func(backendNodeID int64) (domNodeInfo, error),
	redactor *StickyRedactor,
) string {
	byID := make(map[string]*rawAXNode, len(rawNodes))
	for i := range rawNodes {
		byID[rawNodes[i].NodeID] = &rawNodes[i]
	}

	var blocks []string
	visited := make(map[string]bool, len(rawNodes))

	var axProp = func(n *rawAXNode, prop string) (*rawAXVal, bool) {
		for i := range n.Properties {
			if n.Properties[i].Name == prop {
				return &n.Properties[i].Value, true
			}
		}
		return nil, false
	}

	var nodeValueAndSens = func(n *rawAXNode, role string) (val string, redacted bool) {
		axProt := false
		if v, ok := axProp(n, "protected"); ok && v.asString() == "true" {
			axProt = true
		}
		rawVal := ""
		if n.Value != nil {
			rawVal = n.Value.asString()
		}
		stickySens := redactor.IsStickySensitive(n.BackendDOMNodeID)
		needDOM := valueBearingRoles[role] || rawVal != "" || axProt || role == "link"
		var domInfo domNodeInfo
		domErr := false
		if n.BackendDOMNodeID > 0 && (needDOM || stickySens) {
			info, err := describe(n.BackendDOMNodeID)
			if err != nil {
				domErr = true
			} else {
				domInfo = info
			}
		} else if valueBearingRoles[role] && n.BackendDOMNodeID <= 0 {
			domErr = true
		}
		domSens := !domErr && IsSensitiveDOM(domInfo.Tag, domInfo.Attrs)
		failClosed := domErr && (valueBearingRoles[role] || rawVal != "")
		sens := axProt || stickySens || domSens || failClosed
		if sens {
			redactor.MarkSensitive(n.BackendDOMNodeID)
			return "", true
		}
		if rawVal != "" {
			cleanVal, _, _ := SanitizeText(rawVal, 0)
			return cleanVal, false
		}
		return "", false
	}

	var linkURL = func(n *rawAXNode) string {
		if v, ok := axProp(n, "url"); ok {
			if s := sanitizeMarkdownURL(v.asString(), pageURL); s != "" {
				return s
			}
		}
		if n.BackendDOMNodeID > 0 {
			if info, err := describe(n.BackendDOMNodeID); err == nil {
				if href := info.Attrs["href"]; href != "" {
					return sanitizeMarkdownURL(href, pageURL)
				}
			}
		}
		return ""
	}

	var renderInline func(id string, stopAtContainers bool, inlineSeen map[string]bool) string
	renderInline = func(id string, stopAtContainers bool, inlineSeen map[string]bool) string {
		if inlineSeen[id] {
			return ""
		}
		n := byID[id]
		if n == nil || n.Ignored {
			return ""
		}
		role := ""
		if n.Role != nil {
			role = n.Role.asString()
		}
		if stopAtContainers && (role == "list" || role == "listitem" || role == "heading" || role == "paragraph") {
			return ""
		}
		inlineSeen[id] = true
		if role == "ListMarker" || role == "InlineTextBox" || role == "LineBreak" {
			return ""
		}

		name := ""
		if n.Name != nil {
			name = n.Name.asString()
		}
		if role == "link" {
			// Mark children visited in the main tree walk too so they aren't emitted twice.
			for _, cid := range n.ChildIDs {
				visited[cid] = true
			}
			label := escapeMarkdownInline(name)
			if label == "" {
				var parts []string
				for _, cid := range n.ChildIDs {
					if s := renderInline(cid, true, inlineSeen); s != "" {
						parts = append(parts, s)
					}
				}
				label = strings.Join(parts, " ")
			}
			label = strings.TrimSpace(label)
			if label == "" {
				return ""
			}
			if href := linkURL(n); href != "" {
				return "[" + label + "](" + href + ")"
			}
			return label
		}
		if role == "StaticText" {
			return escapeMarkdownInline(name)
		}

		var b strings.Builder
		for _, cid := range n.ChildIDs {
			visited[cid] = true
			part := renderInline(cid, stopAtContainers, inlineSeen)
			if part == "" {
				continue
			}
			if b.Len() > 0 {
				cur := b.String()
				last := cur[len(cur)-1]
				first := part[0]
				if last != ' ' && first != ' ' && first != ',' && first != '.' && first != ':' && first != ';' && first != '!' && first != '?' {
					b.WriteByte(' ')
				}
			}
			b.WriteString(strings.TrimSpace(part))
		}
		if b.Len() > 0 {
			return b.String()
		}
		return escapeMarkdownInline(name)
	}

	var walk func(id string, listDepth int)
	walk = func(id string, listDepth int) {
		if visited[id] {
			return
		}
		n := byID[id]
		if n == nil {
			return
		}
		visited[id] = true
		if n.Ignored {
			for _, cid := range n.ChildIDs {
				walk(cid, listDepth)
			}
			return
		}
		role := ""
		if n.Role != nil {
			role = n.Role.asString()
		}
		name := ""
		if n.Name != nil {
			name = n.Name.asString()
		}

		switch role {
		case "heading":
			lvl := 1
			if v, ok := axProp(n, "level"); ok {
				if parsed, okInt := v.asInt(); okInt {
					lvl = parsed
				}
			}
			if lvl < 1 {
				lvl = 1
			} else if lvl > 3 {
				lvl = 3
			}
			inlineSeen := map[string]bool{}
			var parts []string
			for _, cid := range n.ChildIDs {
				visited[cid] = true
				if s := strings.TrimSpace(renderInline(cid, true, inlineSeen)); s != "" {
					parts = append(parts, s)
				}
			}
			headingText := strings.Join(parts, " ")
			if headingText == "" {
				headingText = strings.TrimSpace(escapeMarkdownInline(name))
			}
			if headingText != "" {
				blocks = append(blocks, strings.Repeat("#", lvl)+" "+headingText)
			}
			for _, cid := range n.ChildIDs {
				if !visited[cid] {
					walk(cid, listDepth)
				}
			}
			return

		case "paragraph":
			inlineSeen := map[string]bool{}
			txt := strings.TrimSpace(renderInline(id, true, inlineSeen))
			if txt == "" {
				txt = strings.TrimSpace(escapeMarkdownInline(name))
			}
			if txt != "" {
				blocks = append(blocks, escapeMarkdownBlockPrefix(txt))
			}
			for _, cid := range n.ChildIDs {
				if !visited[cid] {
					walk(cid, listDepth)
				}
			}
			return

		case "list":
			for _, cid := range n.ChildIDs {
				walk(cid, listDepth+1)
			}
			return

		case "listitem":
			depth := listDepth
			if depth < 1 {
				depth = 1
			}
			inlineSeen := map[string]bool{}
			var inlineParts []string
			for _, cid := range n.ChildIDs {
				cn := byID[cid]
				if cn == nil {
					continue
				}
				crole := ""
				if cn.Role != nil {
					crole = cn.Role.asString()
				}
				if crole == "list" {
					continue
				}
				visited[cid] = true
				if s := strings.TrimSpace(renderInline(cid, true, inlineSeen)); s != "" {
					inlineParts = append(inlineParts, s)
				}
			}
			lineText := strings.Join(inlineParts, " ")
			if lineText == "" {
				lineText = strings.TrimSpace(escapeMarkdownInline(name))
			}
			if lineText != "" {
				indent := strings.Repeat("  ", depth-1)
				blocks = append(blocks, indent+"- "+lineText)
			}
			for _, cid := range n.ChildIDs {
				if !visited[cid] {
					walk(cid, depth)
				}
			}
			return

		case "link":
			inlineSeen := map[string]bool{}
			linkMD := strings.TrimSpace(renderInline(id, true, inlineSeen))
			if linkMD != "" {
				blocks = append(blocks, escapeMarkdownBlockPrefix(linkMD))
			}
			return

		case "textbox", "searchbox", "combobox", "spinbutton":
			val, redacted := nodeValueAndSens(n, role)
			label := strings.TrimSpace(escapeMarkdownInline(name))
			if redacted {
				if label != "" {
					blocks = append(blocks, label+": [redacted]")
				} else {
					blocks = append(blocks, "[redacted]")
				}
			} else if label != "" || val != "" {
				if label != "" && val != "" {
					blocks = append(blocks, escapeMarkdownBlockPrefix(label+": "+escapeMarkdownInline(val)))
				} else if label != "" {
					blocks = append(blocks, escapeMarkdownBlockPrefix(label))
				} else {
					blocks = append(blocks, escapeMarkdownBlockPrefix(escapeMarkdownInline(val)))
				}
			}
			return

		case "StaticText":
			txt := strings.TrimSpace(escapeMarkdownInline(name))
			if txt != "" {
				blocks = append(blocks, escapeMarkdownBlockPrefix(txt))
			}
			return
		}

		for _, cid := range n.ChildIDs {
			walk(cid, listDepth)
		}
	}

	for i := range rawNodes {
		if rawNodes[i].ParentID == "" {
			walk(rawNodes[i].NodeID, 0)
		}
	}

	// Join contiguous list items tightly with single newline, other blocks with blank line.
	if len(blocks) == 0 {
		return ""
	}
	var out strings.Builder
	isListLine := func(s string) bool {
		t := strings.TrimLeft(s, " ")
		return strings.HasPrefix(t, "- ")
	}
	for i, blk := range blocks {
		if i > 0 {
			if isListLine(blocks[i-1]) && isListLine(blk) {
				out.WriteByte('\n')
			} else {
				out.WriteString("\n\n")
			}
		}
		out.WriteString(blk)
	}
	return out.String()
}

func escapeMarkdownInline(raw string) string {
	clean, _, _ := SanitizeText(raw, 0)
	if clean == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(clean))
	for _, r := range clean {
		if r == '\r' || r == '\n' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		switch r {
		case '\\', '`', '*', '_', '[', ']', '<', '>', '!', '~', '|':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func escapeMarkdownBlockPrefix(s string) string {
	trimmed := strings.TrimLeft(s, " ")
	if trimmed == "" {
		return s
	}
	lead := s[:len(s)-len(trimmed)]
	if strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, ">") ||
		strings.HasPrefix(trimmed, "- ") ||
		strings.HasPrefix(trimmed, "+ ") ||
		strings.HasPrefix(trimmed, "* ") {
		return lead + `\` + trimmed
	}
	// Ordered list marker like "1. " or "1) ".
	i := 0
	for i < len(trimmed) && unicode.IsDigit(rune(trimmed[i])) {
		i++
	}
	if i > 0 && i+1 < len(trimmed) && (trimmed[i] == '.' || trimmed[i] == ')') && trimmed[i+1] == ' ' {
		return lead + trimmed[:i] + `\` + trimmed[i:]
	}
	return s
}

func sanitizeMarkdownURL(rawHref, pageURL string) string {
	href := strings.TrimSpace(rawHref)
	if href == "" {
		return ""
	}
	for _, r := range href {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	u, err := url.Parse(href)
	if err != nil {
		return ""
	}
	if u.Scheme == "" && u.Host == "" {
		base, bErr := url.Parse(strings.TrimSpace(pageURL))
		if bErr != nil || (strings.ToLower(base.Scheme) != "http" && strings.ToLower(base.Scheme) != "https") || base.Host == "" {
			return ""
		}
		u = base.ResolveReference(u)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return ""
	}
	u.User = nil
	s := u.String()
	return strings.NewReplacer(
		"\\", "%5C",
		"(", "%28",
		")", "%29",
		"[", "%5B",
		"]", "%5D",
		"<", "%3C",
		">", "%3E",
		"\"", "%22",
		" ", "%20",
	).Replace(s)
}
