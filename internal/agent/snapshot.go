package agent

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/amiraq1/nabd-browse/internal/safety"
)

// Snapshot limits from docs/design.md §6.1.
const (
	SnapshotSchemaVersion = 1
	SnapshotMaxBytes      = 51200
	NameMaxRunes          = 256
)

// ErrSnapshotEnvelopeTooLarge is returned when even a snapshot with zero nodes
// exceeds SnapshotMaxBytes.
var ErrSnapshotEnvelopeTooLarge = errors.New("agent: snapshot envelope exceeds 51200-byte limit")

// SnapshotNode is one semantic node inside a JSON Snapshot (docs/design.md §6.3).
// Sensitive or uninspectable nodes omit Value completely and set Redacted: true.
type SnapshotNode struct {
	Ref             int      `json:"ref"`
	Role            string   `json:"role"`
	Name            string   `json:"name"`
	NameSanitized   bool     `json:"name_sanitized,omitempty"`
	NameTruncated   bool     `json:"name_truncated,omitempty"`
	Value           string   `json:"value,omitempty"`
	Redacted        bool     `json:"redacted,omitempty"`
	States          []string `json:"states,omitempty"`
	Depth           int      `json:"depth"`
	FrameID         string   `json:"frame_id"`
	ItemsTotal      *int     `json:"items_total,omitempty"`
	ItemsTotalKnown *bool    `json:"items_total_known,omitempty"`
	ItemsIncluded   *int     `json:"items_included,omitempty"`
}

// SnapshotOptions configures SnapshotWithOptions.
type SnapshotOptions struct {
	InteractiveOnly bool `json:"interactive_only,omitempty"`
}

// Snapshot is the strict JSON AX snapshot contract of docs/design.md §6.3.
type Snapshot struct {
	SchemaVersion int            `json:"schema_version"`
	SessionID     string         `json:"session_id"`
	TargetID      string         `json:"target_id"`
	SnapshotID    string         `json:"snapshot_id"`
	Generation    uint64         `json:"generation"`
	FrameID       string         `json:"frame_id"`
	URL           string         `json:"url"`
	Title         string         `json:"title"`
	UntrustedData bool           `json:"untrusted_data"`
	Truncated     bool           `json:"truncated"`
	OmittedCount  int            `json:"omitted_count"`
	FilteredCount int            `json:"filtered_count,omitempty"`
	StatusCode    *string        `json:"status_code"`
	Nodes         []SnapshotNode `json:"nodes"`
}

var skipAXRoles = map[string]bool{
	"InlineTextBox": true,
	"none":          true,
	"presentation":  true,
	"generic":       true,
	"LineBreak":     true,
	"RootWebArea":   true,
}

var valueBearingRoles = map[string]bool{
	"textbox":    true,
	"searchbox":  true,
	"combobox":   true,
	"spinbutton": true,
}

func isInteractiveRole(role string) bool {
	return nodePriority(role) == 4
}

func nodePriority(role string) int {
	switch role {
	// Tier 4 (highest kept): interactive controls.
	case "button", "link", "textbox", "searchbox", "combobox", "checkbox", "radio",
		"switch", "slider", "spinbutton", "menuitem", "menuitemcheckbox", "menuitemradio",
		"tab", "option", "select", "listbox":
		return 4
	// Tier 3: headings, landmarks, form labels.
	case "heading", "LabelText", "caption", "columnheader", "rowheader", "alert", "status", "dialog":
		return 3
	// Tier 2: readable text and list/table items.
	case "StaticText", "paragraph", "listitem", "cell", "list", "table":
		return 2
	// Tier 1 (lowest, dropped first): structural wrappers.
	default:
		return 1
	}
}

type builtNode struct {
	axID                string
	node                SnapshotNode
	backendNodeID       int64
	domInfo             domNodeInfo
	domInspectErr       bool
	formActionOrigin    string
	ownFormAction       bool
	inheritedFormAction bool
	formBackendNodeID   int64
	containerCtx        string
	sensitive           bool
	listChildAXIDs      []string
}

func normalizedAutocomplete(attrs map[string]string) string {
	return strings.Join(strings.Fields(strings.ToLower(attrs["autocomplete"])), " ")
}

type snapshotBuild struct {
	snap             *Snapshot
	rawJSON          []byte
	refs             []RefEntry
	pageHasSensitive bool
}

func buildSnapshot(
	sessionID, targetID, snapshotID string,
	generation uint64,
	pageURL, pageTitle string,
	rawNodes []rawAXNode,
	describe func(backendNodeID int64) (domNodeInfo, error),
	redactor *StickyRedactor,
	maxBytes int,
) (*snapshotBuild, error) {
	return buildSnapshotWithOptions(sessionID, targetID, snapshotID, generation, pageURL, pageTitle, rawNodes, describe, redactor, maxBytes, SnapshotOptions{})
}

func buildSnapshotWithOptions(
	sessionID, targetID, snapshotID string,
	generation uint64,
	pageURL, pageTitle string,
	rawNodes []rawAXNode,
	describe func(backendNodeID int64) (domNodeInfo, error),
	redactor *StickyRedactor,
	maxBytes int,
	opts SnapshotOptions,
) (*snapshotBuild, error) {
	if maxBytes <= 0 || maxBytes > SnapshotMaxBytes {
		maxBytes = SnapshotMaxBytes
	}
	cleanTitle, _, _ := SanitizeText(pageTitle, NameMaxRunes)
	cleanURL, _, _ := SanitizeText(pageURL, 0)

	byID := make(map[string]*rawAXNode, len(rawNodes))
	for i := range rawNodes {
		byID[rawNodes[i].NodeID] = &rawNodes[i]
	}

	var built []builtNode
	pageSensitive := false
	nextRef := 0
	filteredCount := 0
	visited := make(map[string]bool, len(rawNodes))

	var walk func(id string, depth int, parentName string, ctxStack []string, formOrigin string, formBackendID int64)
	walk = func(id string, depth int, parentName string, ctxStack []string, formOrigin string, formBackendID int64) {
		if visited[id] {
			return
		}
		n := byID[id]
		if n == nil {
			return
		}
		visited[id] = true
		role := ""
		if n.Role != nil {
			role = n.Role.asString()
		}
		name := ""
		if n.Name != nil {
			name = n.Name.asString()
		}

		keep := !n.Ignored && !skipAXRoles[role]
		if role == "StaticText" && (name == "" || name == parentName) {
			keep = false
		}

		curFormOrigin := formOrigin
		curFormBackendID := formBackendID
		curStack := ctxStack
		if role == "form" || role == "region" || role == "navigation" || role == "main" || role == "table" || role == "list" || role == "dialog" {
			label, _, _ := SanitizeText(name, 48)
			tag := role
			if label != "" {
				tag = role + ":" + label
			}
			curStack = append(append([]string(nil), ctxStack...), tag)
			if role == "form" {
				if n.BackendDOMNodeID > 0 {
					if info, err := describe(n.BackendDOMNodeID); err == nil {
						curFormOrigin = info.FormActionOrigin
						curFormBackendID = n.BackendDOMNodeID
					}
				} else {
					curFormOrigin = ""
					curFormBackendID = 0
				}
			}
		}

		nextDepth, nextParent := depth, parentName
		if keep {
			axProtected := false
			var states []string
			for _, p := range n.Properties {
				pv := p.Value.asString()
				switch p.Name {
				case "required", "disabled", "readonly", "multiline":
					if pv == "true" {
						states = append(states, p.Name)
					}
				case "protected":
					if pv == "true" {
						axProtected = true
						states = append(states, "protected")
					}
				case "checked", "expanded", "selected":
					if pv != "" && pv != "false" {
						states = append(states, p.Name+"="+pv)
					}
				}
			}

			rawVal := ""
			if n.Value != nil {
				rawVal = n.Value.asString()
			}
			needDOM := valueBearingRoles[role] || rawVal != "" || axProtected || nodePriority(role) == 4

			var domInfo domNodeInfo
			domInspectErr := false
			if n.BackendDOMNodeID > 0 && (needDOM || redactor.IsStickySensitive(n.BackendDOMNodeID)) {
				var err error
				domInfo, err = describe(n.BackendDOMNodeID)
				if err != nil {
					domInspectErr = true
				}
			} else if valueBearingRoles[role] && n.BackendDOMNodeID <= 0 {
				domInspectErr = true
			}

			stickySens := redactor.IsStickySensitive(n.BackendDOMNodeID)
			domSens := !domInspectErr && IsSensitiveDOM(domInfo.Tag, domInfo.Attrs)
			// Fail closed: if attributes of a value-bearing/value-carrying field
			// cannot be inspected, redact its value rather than guessing.
			failClosedRedact := domInspectErr && (valueBearingRoles[role] || rawVal != "")

			sensitive := axProtected || stickySens || domSens || failClosedRedact
			if sensitive {
				redactor.MarkSensitive(n.BackendDOMNodeID)
				pageSensitive = true
			}

			if opts.InteractiveOnly && !isInteractiveRole(role) {
				filteredCount++
				nextParent = name
			} else {
				nextRef++
				frameID := n.FrameID
				if frameID == "" {
					frameID = "main"
				}
				cleanName, nameSanitized, nameTruncated := SanitizeText(name, NameMaxRunes)
				sn := SnapshotNode{
					Ref:           nextRef,
					Role:          role,
					Name:          cleanName,
					NameSanitized: nameSanitized,
					NameTruncated: nameTruncated,
					States:        states,
					Depth:         depth,
					FrameID:       frameID,
				}
				if sensitive {
					sn.Value = "" // Never output raw or masked value or length.
					sn.Redacted = true
				} else if rawVal != "" {
					cleanVal, _, _ := SanitizeText(rawVal, 0)
					sn.Value = cleanVal
				}

				var listChildren []string
				if role == "list" || role == "table" {
					inc := len(n.ChildIDs)
					known := false
					sn.ItemsIncluded = &inc
					sn.ItemsTotalKnown = &known
					sn.ItemsTotal = nil
					listChildren = append([]string(nil), n.ChildIDs...)
				}

				fOrigin := domInfo.FormActionOrigin
				ownFormAction := fOrigin != ""
				inheritedFormAction := false
				if !ownFormAction && curFormOrigin != "" {
					fOrigin = curFormOrigin
					inheritedFormAction = true
				}
				built = append(built, builtNode{
					axID:                n.NodeID,
					node:                sn,
					backendNodeID:       n.BackendDOMNodeID,
					domInfo:             domInfo,
					domInspectErr:       domInspectErr,
					formActionOrigin:    fOrigin,
					ownFormAction:       ownFormAction,
					inheritedFormAction: inheritedFormAction,
					formBackendNodeID:   curFormBackendID,
					containerCtx:        strings.Join(curStack, ">"),
					sensitive:           sensitive,
					listChildAXIDs:      listChildren,
				})
				nextDepth, nextParent = depth+1, name
			}
		}

		for _, cid := range n.ChildIDs {
			walk(cid, nextDepth, nextParent, curStack, curFormOrigin, curFormBackendID)
		}
	}

	for i := range rawNodes {
		if rawNodes[i].ParentID == "" {
			walk(rawNodes[i].NodeID, 0, "", nil, "", 0)
		}
	}

	snap := &Snapshot{
		SchemaVersion: SnapshotSchemaVersion,
		SessionID:     sessionID,
		TargetID:      targetID,
		SnapshotID:    snapshotID,
		Generation:    generation,
		FrameID:       "main",
		URL:           cleanURL,
		Title:         cleanTitle,
		UntrustedData: true,
		Truncated:     false,
		OmittedCount:  0,
		FilteredCount: filteredCount,
		StatusCode:    nil,
		Nodes:         make([]SnapshotNode, len(built)),
	}
	for i := range built {
		snap.Nodes[i] = built[i].node
	}

	keptIdx, rawJSON, err := fitSnapshotToMaxBytes(snap, maxBytes)
	if err != nil {
		return nil, err
	}

	if updateKeptItemsIncluded(snap, built, keptIdx, byID) {
		rawJSON, err = json.Marshal(snap)
		if err != nil {
			return nil, err
		}
	}

	refs := make([]RefEntry, 0, len(keptIdx))
	for _, idx := range keptIdx {
		bn := built[idx]
		fOrigin := bn.formActionOrigin
		if fOrigin == "" {
			fOrigin = originOfURL(cleanURL)
		}
		inputType := strings.ToLower(strings.TrimSpace(bn.domInfo.Attrs["type"]))
		ac := normalizedAutocomplete(bn.domInfo.Attrs)
		domSens := !bn.domInspectErr && IsSensitiveDOM(bn.domInfo.Tag, bn.domInfo.Attrs)
		fp := ComputeFingerprint(
			bn.node.Role,
			bn.node.Name,
			bn.node.FrameID,
			bn.domInfo.Tag,
			inputType,
			ac,
			fOrigin,
			bn.containerCtx,
			domSens,
		)
		refs = append(refs, RefEntry{
			SessionID:           sessionID,
			TargetID:            targetID,
			SnapshotID:          snapshotID,
			Ref:                 bn.node.Ref,
			BackendNodeID:       bn.backendNodeID,
			Fingerprint:         fp,
			Role:                bn.node.Role,
			Name:                bn.node.Name,
			FrameID:             bn.node.FrameID,
			DOMTag:              bn.domInfo.Tag,
			InputType:           inputType,
			Autocomplete:        ac,
			FormActionOrigin:    fOrigin,
			OwnFormAction:       bn.ownFormAction,
			InheritedFormAction: bn.inheritedFormAction,
			FormBackendNodeID:   bn.formBackendNodeID,
			ContainerContext:    bn.containerCtx,
			Sensitive:           bn.sensitive,
		})
	}

	return &snapshotBuild{
		snap:             snap,
		rawJSON:          rawJSON,
		refs:             refs,
		pageHasSensitive: pageSensitive,
	}, nil
}

func updateKeptItemsIncluded(snap *Snapshot, built []builtNode, keptIdx []int, byID map[string]*rawAXNode) bool {
	if len(keptIdx) == 0 {
		return false
	}
	keptAX := make(map[string]bool, len(keptIdx))
	hasContainers := false
	for i, idx := range keptIdx {
		keptAX[built[idx].axID] = true
		if snap.Nodes[i].ItemsIncluded != nil {
			hasContainers = true
		}
	}
	if !hasContainers {
		return false
	}
	subtreeHasKept := func(rootID string) bool {
		seen := map[string]bool{}
		stack := []string{rootID}
		for len(stack) > 0 {
			cur := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if seen[cur] {
				continue
			}
			seen[cur] = true
			if keptAX[cur] {
				return true
			}
			if n := byID[cur]; n != nil {
				stack = append(stack, n.ChildIDs...)
			}
		}
		return false
	}
	changed := false
	for i, idx := range keptIdx {
		if snap.Nodes[i].ItemsIncluded == nil {
			continue
		}
		cnt := 0
		for _, cid := range built[idx].listChildAXIDs {
			if subtreeHasKept(cid) {
				cnt++
			}
		}
		if *snap.Nodes[i].ItemsIncluded != cnt {
			v := cnt
			snap.Nodes[i].ItemsIncluded = &v
			changed = true
		}
	}
	return changed
}

func fitSnapshotToMaxBytes(snap *Snapshot, maxBytes int) ([]int, []byte, error) {
	b, err := json.Marshal(snap)
	if err != nil {
		return nil, nil, err
	}
	if len(b) <= maxBytes {
		idx := make([]int, len(snap.Nodes))
		for i := range idx {
			idx[i] = i
		}
		return idx, b, nil
	}

	// Check whether the bare envelope with 0 nodes fits within maxBytes.
	truncCode := string(safety.ErrCodeSnapshotTruncated)
	empty := *snap
	empty.Truncated = true
	empty.OmittedCount = len(snap.Nodes)
	empty.StatusCode = &truncCode
	empty.Nodes = []SnapshotNode{}
	emptyBytes, err := json.Marshal(&empty)
	if err != nil {
		return nil, nil, err
	}
	if len(emptyBytes) > maxBytes {
		return nil, nil, ErrSnapshotEnvelopeTooLarge
	}

	// Order indices by dropping priority: lowest priority first, then later in document.
	n := len(snap.Nodes)
	dropOrder := make([]int, n)
	for i := range dropOrder {
		dropOrder[i] = i
	}
	sort.SliceStable(dropOrder, func(i, j int) bool {
		pi := nodePriority(snap.Nodes[dropOrder[i]].Role)
		pj := nodePriority(snap.Nodes[dropOrder[j]].Role)
		if pi != pj {
			return pi < pj
		}
		return dropOrder[i] > dropOrder[j]
	})

	buildForDrop := func(dropCount int) ([]int, []byte) {
		dropped := make([]bool, n)
		for i := 0; i < dropCount; i++ {
			dropped[dropOrder[i]] = true
		}
		keptIdx := make([]int, 0, n-dropCount)
		keptNodes := make([]SnapshotNode, 0, n-dropCount)
		for i := 0; i < n; i++ {
			if !dropped[i] {
				keptIdx = append(keptIdx, i)
				keptNodes = append(keptNodes, snap.Nodes[i])
			}
		}
		cand := *snap
		cand.Truncated = dropCount > 0
		cand.OmittedCount = dropCount
		if dropCount > 0 {
			cand.StatusCode = &truncCode
		}
		cand.Nodes = keptNodes
		cb, _ := json.Marshal(&cand)
		return keptIdx, cb
	}

	// Binary search the minimum number of dropped nodes that fits within maxBytes.
	lo, hi := 1, n
	bestIdx := []int{}
	bestBytes := emptyBytes
	bestDrop := n
	for lo <= hi {
		mid := lo + (hi-lo)/2
		idx, cb := buildForDrop(mid)
		if len(cb) <= maxBytes {
			bestIdx, bestBytes, bestDrop = idx, cb, mid
			hi = mid - 1
		} else {
			lo = mid + 1
		}
	}

	snap.Truncated = true
	snap.OmittedCount = bestDrop
	snap.StatusCode = &truncCode
	keptNodes := make([]SnapshotNode, len(bestIdx))
	for i, idx := range bestIdx {
		keptNodes[i] = snap.Nodes[idx]
	}
	snap.Nodes = keptNodes
	return bestIdx, bestBytes, nil
}

// FormatHumanText renders a human-only compact view of snap wrapped with a
// random 128-bit untrusted-data boundary (docs/design.md §6.3, §8.2).
// Not an agent contract.
func FormatHumanText(s *Snapshot) string {
	var nonceBytes [16]byte
	_, _ = rand.Read(nonceBytes[:])
	nonce := hex.EncodeToString(nonceBytes[:])
	openTag := "<<UNTRUSTED:" + nonce + ">>"
	closeTag := "<</UNTRUSTED:" + nonce + ">>"

	var b strings.Builder
	fmt.Fprintf(&b, "snapshot=%s gen=%d url=%s\n", s.SnapshotID, s.Generation, s.URL)
	b.WriteString(openTag)
	b.WriteByte('\n')
	fmt.Fprintf(&b, "title: %s\n", strings.ReplaceAll(s.Title, closeTag, ""))
	for _, n := range s.Nodes {
		name := strings.ReplaceAll(n.Name, closeTag, "")
		val := strings.ReplaceAll(n.Value, closeTag, "")
		indent := strings.Repeat("  ", min(n.Depth, 8))
		fmt.Fprintf(&b, "%s[ref=%d] %s %q", indent, n.Ref, n.Role, name)
		if n.Redacted {
			b.WriteString(" [redacted]")
		} else if val != "" {
			fmt.Fprintf(&b, " value=%q", val)
		}
		if len(n.States) > 0 {
			fmt.Fprintf(&b, " (%s)", strings.Join(n.States, ","))
		}
		b.WriteByte('\n')
	}
	if s.Truncated {
		fmt.Fprintf(&b, "... SNAPSHOT_TRUNCATED omitted=%d\n", s.OmittedCount)
	}
	b.WriteString(closeTag)
	b.WriteByte('\n')
	return b.String()
}
