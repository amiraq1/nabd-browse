package test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	nabdbrowse "github.com/amiraq1/nabd-browse"
	"github.com/amiraq1/nabd-browse/internal/egress"
	"github.com/amiraq1/nabd-browse/internal/session"
	"github.com/amiraq1/nabd-browse/mcp"
)

type parityEngineSpec struct {
	name      string
	envEngine string
	execEnv   string
	execPath  string
}

func resolveParityEngines(t *testing.T) []parityEngineSpec {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping live Phase F parity tests in -short mode")
	}
	if runtime.GOOS != "linux" {
		t.Skip("live Phase F netns parity tests run on Linux")
	}
	if !egress.NetnsSupported() {
		t.Skip("skipping live Phase F parity tests: unprivileged netns unavailable")
	}

	root := findRepoRoot(t)
	requireBoth := os.Getenv("NABD_PARITY_REQUIRE_BOTH") == "1"

	resolveChrome := func() string {
		if p := os.Getenv("NABD_CHROME"); p != "" {
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				return p
			}
		}
		cached := filepath.Join(root, ".nabd-browse", "cache", "chrome-headless-shell", "131.0.6778.85", "chrome-headless-shell-linux64", "chrome-headless-shell")
		if fi, err := os.Stat(cached); err == nil && !fi.IsDir() {
			return cached
		}
		return findChromeBinary()
	}

	resolveLP := func() string {
		if p := os.Getenv("NABD_LIGHTPANDA"); p != "" {
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				return p
			}
		}
		cached := filepath.Join(root, ".nabd-browse", "cache", "lightpanda", "1.0.6", "lightpanda-x86_64-linux")
		if fi, err := os.Stat(cached); err == nil && !fi.IsDir() {
			return cached
		}
		if p, err := exec.LookPath("lightpanda"); err == nil {
			return p
		}
		return ""
	}

	chromePath := resolveChrome()
	lpPath := resolveLP()
	if requireBoth {
		if chromePath == "" {
			t.Fatal("NABD_PARITY_REQUIRE_BOTH=1 set, but Chromium binary not found")
		}
		if lpPath == "" {
			t.Fatal("NABD_PARITY_REQUIRE_BOTH=1 set, but Lightpanda binary not found")
		}
	}

	var specs []parityEngineSpec
	if chromePath != "" {
		specs = append(specs, parityEngineSpec{
			name:      "chromium",
			envEngine: "chromium",
			execEnv:   "NABD_CHROME",
			execPath:  chromePath,
		})
	}
	if lpPath != "" {
		specs = append(specs, parityEngineSpec{
			name:      "lightpanda",
			envEngine: "lightpanda",
			execEnv:   "NABD_LIGHTPANDA",
			execPath:  lpPath,
		})
	}
	if len(specs) == 0 {
		t.Skip("skipping live Phase F parity tests: neither Chromium nor Lightpanda binary found")
	}
	return specs
}

func configureParityEngine(t *testing.T, spec parityEngineSpec) {
	t.Helper()
	t.Setenv("NABD_BROWSER_ENGINE", spec.envEngine)
	t.Setenv(spec.execEnv, spec.execPath)
}

func findParityNode(nodes []nabdbrowse.SnapshotNode, role, nameSub string) (nabdbrowse.SnapshotNode, bool) {
	for _, n := range nodes {
		if (role == "" || n.Role == role) && (nameSub == "" || strings.Contains(n.Name, nameSub)) {
			return n, true
		}
	}
	return nabdbrowse.SnapshotNode{}, false
}

func parsePNGHeader(pngBytes []byte) (w, h uint32, ok bool) {
	sig := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	if len(pngBytes) < 24 || !bytes.Equal(pngBytes[:8], sig) || string(pngBytes[12:16]) != "IHDR" {
		return 0, 0, false
	}
	return binary.BigEndian.Uint32(pngBytes[16:20]), binary.BigEndian.Uint32(pngBytes[20:24]), true
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func assertKeySetMatch(t *testing.T, label string, got, want map[string]any, optionalKeys ...string) {
	t.Helper()
	opt := make(map[string]bool, len(optionalKeys))
	for _, k := range optionalKeys {
		opt[k] = true
	}
	for k := range want {
		if opt[k] {
			continue
		}
		if _, ok := got[k]; !ok {
			t.Errorf("%s: missing golden key %q (got keys=%v want=%v)", label, k, sortedMapKeys(got), sortedMapKeys(want))
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok && !opt[k] {
			t.Errorf("%s: unexpected extra key %q (got keys=%v want=%v)", label, k, sortedMapKeys(got), sortedMapKeys(want))
		}
	}
}

// TestParityPublicGoAPI verifies every core public Go API operation across both
// Chromium and Lightpanda on identical fixtures, including delayed DOM fetch,
// SPA pushState, iframes, partial FillForm errors, Scroll, Select, PressKey,
// Screenshot, approval replay, and UNKNOWN_OUTCOME recovery.
func TestParityPublicGoAPI(t *testing.T) {
	engines := resolveParityEngines(t)

	for _, eng := range engines {
		eng := eng
		t.Run(eng.name, func(t *testing.T) {
			configureParityEngine(t, eng)

			var holdEntered atomic.Bool
			holdGate := make(chan struct{})
			defer func() {
				select {
				case <-holdGate:
				default:
					close(holdGate)
				}
			}()

			const delayedSPAHTML = `<!doctype html>
<html lang="ar" dir="rtl">
<head><meta charset="utf-8"><title>صفحة التفاعل الموحدة</title></head>
<body>
<main>
  <h1 id="heading">جاري التحميل...</h1>
  <p id="intro">فقرة وصفية لاختبار الاستخراج والتصفية.</p>
  <a id="info-link" href="/delayed-spa/info">رابط المعلومات</a>
  <div id="spa-area"></div>
  <form id="parity-form" action="/submit" method="post">
    <label for="notes">ملاحظات العميل</label>
    <input id="notes" type="text" name="notes">
    <label for="disabled-field">حقل معطل</label>
    <input id="disabled-field" type="text" name="disabled_field" disabled>
    <label for="region">المدينة</label>
    <select id="region" onchange="document.getElementById('region-out').textContent='city:' + this.value">
      <option value="cairo">القاهرة</option>
      <option value="riyadh">الرياض</option>
    </select>
    <p id="region-out">city:cairo</p>
    <button id="key-btn" type="button" onkeydown="if(event.key==='Enter'){document.getElementById('key-out').textContent='enter-ok'}">اختبار المفتاح</button>
    <p id="key-out">waiting</p>
    <button id="sens-submit" type="submit">حذف الحساب</button>
  </form>
  <div id="scroll-box" role="listbox" aria-label="صندوق التمرير" tabindex="0" style="height:80px;width:240px;overflow:auto;border:1px solid #333">
    <div style="height:500px">صندوق التمرير</div>
  </div>
  <button id="slow-btn" type="button" onmousedown="(function(){var x=new XMLHttpRequest();x.open('GET','/hold-sync',false);x.send();document.getElementById('hold-out').textContent='done';})()">عملية بطيئة</button>
  <button id="safe-ping" type="button" onclick="document.getElementById('hold-out').textContent='safe-ok'">تحديث آمن</button>
  <p id="hold-out">idle</p>
</main>
<script>
window.addEventListener('DOMContentLoaded', function() {
  setTimeout(function() {
    fetch('/api/spa-data').then(function(r){ return r.json(); }).then(function(d) {
      document.getElementById('heading').textContent = d.title;
      var btn = document.createElement('button');
      btn.id = 'next-step-btn';
      btn.type = 'button';
      btn.textContent = d.buttonLabel;
      btn.onclick = function() {
        history.pushState({step:2}, '', '/delayed-spa/step2');
        var done = document.createElement('button');
        done.id = 'step2-done';
        done.type = 'button';
        done.textContent = 'تم الانتقال للمرحلة';
        document.getElementById('spa-area').appendChild(done);
      };
      document.getElementById('spa-area').appendChild(btn);
    });
  }, 50);
});
</script>
</body>
</html>`

			const iframeHostHTML = `<!doctype html>
<html lang="ar" dir="rtl">
<head><meta charset="utf-8"><title>مضيف الإطارات</title></head>
<body>
  <h1>الصفحة الرئيسية</h1>
  <button type="button" id="main-btn">زر رئيسي</button>
  <iframe id="sub" src="/iframe-child" title="إطار مضمن"></iframe>
</body>
</html>`

			const iframeChildHTML = `<!doctype html>
<html lang="ar" dir="rtl">
<head><meta charset="utf-8"><title>إطار فرعي</title></head>
<body>
  <h2>محتوى الإطار</h2>
  <button type="button" id="child-btn">زر الإطار</button>
</body>
</html>`

			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/delayed-spa" || r.URL.Path == "/delayed-spa/step2":
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					_, _ = io.WriteString(w, delayedSPAHTML)
				case r.URL.Path == "/api/spa-data":
					w.Header().Set("Content-Type", "application/json; charset=utf-8")
					_, _ = io.WriteString(w, `{"title":"بيانات محدثة غير متزامنة","buttonLabel":"إجراء المرحلة التالية"}`)
				case r.URL.Path == "/delayed-spa/info":
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					_, _ = io.WriteString(w, `<!doctype html><html><head><title>معلومات</title></head><body><h1>معلومات</h1></body></html>`)
				case r.URL.Path == "/submit":
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					_, _ = io.WriteString(w, `<!doctype html><html><head><title>تم التنفيذ</title></head><body><h1>تم حذف الحساب بنجاح</h1></body></html>`)
				case r.URL.Path == "/iframe-host":
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					_, _ = io.WriteString(w, iframeHostHTML)
				case r.URL.Path == "/iframe-child":
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					_, _ = io.WriteString(w, iframeChildHTML)
				case r.URL.Path == "/hold-sync":
					holdEntered.Store(true)
					select {
					case <-holdGate:
					case <-time.After(3 * time.Second):
					}
					w.Header().Set("Content-Type", "text/plain; charset=utf-8")
					_, _ = io.WriteString(w, "released")
				default:
					http.NotFound(w, r)
				}
			})

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			ctx = session.WithTestOrigin(ctx, "parity.test", handler)

			sess, ctrl, err := nabdbrowse.OpenWithControl(ctx, nabdbrowse.Options{
				Mode:        nabdbrowse.ModeInteractiveApproval,
				ProfileMode: nabdbrowse.ProfileEphemeral,
			})
			if err != nil {
				t.Fatalf("OpenWithControl(%s): %v", eng.name, err)
			}
			defer func() { _ = sess.Close() }()

			// 1. Goto + Wait for async fetch DOM update to settle cleanly.
			gRes, err := sess.Goto(ctx, "http://parity.test/delayed-spa")
			if err != nil {
				t.Fatalf("Goto: %v", err)
			}
			if !gRes.UntrustedData || gRes.Generation < 1 {
				t.Fatalf("Goto unexpected metadata: %+v", gRes)
			}

			var fullSnap *nabdbrowse.Snapshot
			deadline := time.Now().Add(4 * time.Second)
			for time.Now().Before(deadline) {
				fullSnap, err = sess.Snapshot(ctx)
				if err != nil {
					t.Fatalf("Snapshot: %v", err)
				}
				if _, ok := findParityNode(fullSnap.Nodes, "button", "إجراء المرحلة التالية"); ok {
					break
				}
				time.Sleep(80 * time.Millisecond)
			}
			if _, ok := findParityNode(fullSnap.Nodes, "button", "إجراء المرحلة التالية"); !ok {
				t.Fatalf("delayed async fetch button not rendered in snapshot: %+v", fullSnap.Nodes)
			}
			if _, ok := findParityNode(fullSnap.Nodes, "heading", "بيانات محدثة غير متزامنة"); !ok {
				t.Errorf("delayed heading not updated in snapshot: %+v", fullSnap.Nodes)
			}

			// 2. InteractiveOnly snapshot parity.
			interSnap, err := sess.SnapshotWithOptions(ctx, nabdbrowse.SnapshotOptions{InteractiveOnly: true})
			if err != nil {
				t.Fatalf("SnapshotWithOptions(InteractiveOnly): %v", err)
			}
			if interSnap.FilteredCount <= 0 {
				t.Errorf("expected FilteredCount > 0 on interactive-only snapshot, got %+v", interSnap)
			}
			if _, ok := findParityNode(interSnap.Nodes, "heading", ""); ok {
				t.Errorf("interactive-only snapshot leaked heading node: %+v", interSnap.Nodes)
			}

			// 3. Extract text & markdown parity.
			txtRes, err := sess.ExtractWithOptions(ctx, nabdbrowse.ExtractOptions{Format: nabdbrowse.ExtractFormatText})
			if err != nil {
				t.Fatalf("Extract(text): %v", err)
			}
			mdRes, err := sess.ExtractWithOptions(ctx, nabdbrowse.ExtractOptions{Format: nabdbrowse.ExtractFormatMarkdown})
			if err != nil {
				t.Fatalf("Extract(markdown): %v", err)
			}
			if !txtRes.UntrustedData || !mdRes.UntrustedData || mdRes.Format != "markdown" || !strings.Contains(mdRes.Markdown, "بيانات محدثة غير متزامنة") {
				t.Fatalf("Extract markdown/text parity failed: txt=%+v md=%+v", txtRes, mdRes)
			}

			// 4. Fill, Select, PressKey, Scroll, Screenshot (using latest interSnap ref).
			notesNode, ok := findParityNode(interSnap.Nodes, "textbox", "ملاحظات")
			if !ok {
				t.Fatalf("notes textbox missing from interSnap: %+v", interSnap.Nodes)
			}
			disabledNode, ok := findParityNode(interSnap.Nodes, "textbox", "حقل معطل")
			if !ok {
				t.Fatalf("disabled textbox missing from interSnap: %+v", interSnap.Nodes)
			}
			selectNode, ok := findParityNode(interSnap.Nodes, "combobox", "المدينة")
			if !ok {
				t.Fatalf("region combobox missing from interSnap: %+v", interSnap.Nodes)
			}
			keyBtn, ok := findParityNode(interSnap.Nodes, "button", "اختبار المفتاح")
			if !ok {
				t.Fatalf("key-btn missing from interSnap: %+v", interSnap.Nodes)
			}

			// Fill single field via InteractiveOnly snapshot ref
			if _, err := sess.Fill(ctx, interSnap.Ref(notesNode.Ref), "قيمة تجريبية عربية"); err != nil {
				t.Fatalf("Fill(notes): %v", err)
			}
			// FillForm partial failure against disabled field
			snapForForm, err := sess.Snapshot(ctx)
			if err != nil {
				t.Fatalf("Snapshot before FillForm: %v", err)
			}
			notes2, _ := findParityNode(snapForForm.Nodes, "textbox", "ملاحظات")
			dis2, _ := findParityNode(snapForForm.Nodes, "textbox", "حقل معطل")
			ffRes, ffErr := sess.FillForm(ctx, snapForForm, []nabdbrowse.FillFormField{
				{Ref: snapForForm.Ref(notes2.Ref), Value: "نص النموذج"},
				{Ref: snapForForm.Ref(dis2.Ref), Value: "blocked"},
			})
			var be *nabdbrowse.Error
			if !errors.As(ffErr, &be) || be.Code != nabdbrowse.ErrCodeNotInteractable {
				t.Fatalf("expected NOT_INTERACTABLE from FillForm disabled field, got err=%v res=%+v", ffErr, ffRes)
			}
			if ffRes == nil || !ffRes.PartialFailure || len(ffRes.Results) != 2 {
				t.Fatalf("expected PartialFailure FillFormResult with 2 results, got %+v", ffRes)
			}

			// Select
			snapAfterFF, err := sess.Snapshot(ctx)
			if err != nil {
				t.Fatalf("Snapshot after FillForm: %v", err)
			}
			sel2, _ := findParityNode(snapAfterFF.Nodes, "combobox", "المدينة")
			if _, err := sess.Select(ctx, snapAfterFF.Ref(sel2.Ref), "الرياض"); err != nil {
				t.Fatalf("Select(الرياض): %v", err)
			}

			// PressKey(Enter)
			snapAfterSel, err := sess.Snapshot(ctx)
			if err != nil {
				t.Fatalf("Snapshot after Select: %v", err)
			}
			if _, ok := findParityNode(snapAfterSel.Nodes, "", "city:riyadh"); !ok {
				t.Errorf("Select did not update DOM city:riyadh in %+v", snapAfterSel.Nodes)
			}
			kBtn2, _ := findParityNode(snapAfterSel.Nodes, "button", "اختبار المفتاح")
			if _, err := sess.PressKey(ctx, snapAfterSel.Ref(kBtn2.Ref), "Enter"); err != nil {
				t.Fatalf("PressKey(Enter): %v", err)
			}
			snapAfterKey, err := sess.Snapshot(ctx)
			if err != nil {
				t.Fatalf("Snapshot after PressKey: %v", err)
			}
			if _, ok := findParityNode(snapAfterKey.Nodes, "", "enter-ok"); !ok {
				t.Errorf("PressKey(Enter) handler did not update enter-ok in %+v", snapAfterKey.Nodes)
			}

			// Scroll page + element ref
			if _, err := sess.Scroll(ctx, snapAfterKey.Page(), "down"); err != nil {
				t.Fatalf("Scroll(Page, down): %v", err)
			}
			snapScrollRef, err := sess.Snapshot(ctx)
			if err != nil {
				t.Fatalf("Snapshot before element scroll: %v", err)
			}
			scrollNode, ok := findParityNode(snapScrollRef.Nodes, "listbox", "صندوق التمرير")
			if !ok {
				t.Fatalf("scroll listbox node missing: %+v", snapScrollRef.Nodes)
			}
			if _, err := sess.Scroll(ctx, snapScrollRef.Ref(scrollNode.Ref), "down"); err != nil {
				t.Fatalf("Scroll(ref, down): %v", err)
			}

			// Screenshot (both PNG validity + honest dimensions log)
			ssRes, err := sess.Screenshot(ctx)
			if err != nil {
				t.Fatalf("Screenshot: %v", err)
			}
			w, h, pngOK := parsePNGHeader(ssRes.PNG)
			if !pngOK || ssRes.MimeType != "image/png" || !ssRes.UntrustedData {
				t.Fatalf("Screenshot invalid PNG or metadata: ok=%v mime=%s untrusted=%v len=%d", pngOK, ssRes.MimeType, ssRes.UntrustedData, len(ssRes.PNG))
			}
			t.Logf("[%s] Screenshot: bytes=%d dimensions=%dx%d", eng.name, len(ssRes.PNG), w, h)

			// 5. SPA history.pushState click.
			snapPreSPA, err := sess.Snapshot(ctx)
			if err != nil {
				t.Fatalf("Snapshot pre-SPA: %v", err)
			}
			nextBtn2, ok := findParityNode(snapPreSPA.Nodes, "button", "إجراء المرحلة التالية")
			if !ok {
				t.Fatalf("next-step-btn missing: %+v", snapPreSPA.Nodes)
			}
			if actRes, err := sess.Click(ctx, snapPreSPA.Ref(nextBtn2.Ref)); err != nil || !actRes.OK {
				t.Fatalf("Click(next-step-btn): res=%+v err=%v", actRes, err)
			}
			snapPostSPA, err := sess.Snapshot(ctx)
			if err != nil {
				t.Fatalf("Snapshot post-SPA: %v", err)
			}
			if !strings.HasSuffix(snapPostSPA.URL, "/delayed-spa/step2") {
				t.Errorf("SPA pushState URL = %q, want suffix /delayed-spa/step2", snapPostSPA.URL)
			}
			if _, ok := findParityNode(snapPostSPA.Nodes, "button", "تم الانتقال للمرحلة"); !ok {
				t.Errorf("SPA post-click button missing: %+v", snapPostSPA.Nodes)
			}

			// 6. Sensitive click -> APPROVAL_REQUIRED -> Approve -> succeed -> replay APPROVAL_STALE.
			sensBtn, ok := findParityNode(snapPostSPA.Nodes, "button", "حذف الحساب")
			if !ok {
				t.Fatalf("sensitive submit button missing: %+v", snapPostSPA.Nodes)
			}
			_, sensErr := sess.Click(ctx, snapPostSPA.Ref(sensBtn.Ref), nabdbrowse.WithIntent("test parity approval"))
			if !errors.As(sensErr, &be) || be.Code != nabdbrowse.ErrCodeApprovalRequired {
				t.Fatalf("expected APPROVAL_REQUIRED on sensitive click, got %v", sensErr)
			}
			apID, _ := be.Details["approval_id"].(string)
			if apID == "" {
				t.Fatalf("missing approval_id in %+v", be.Details)
			}
			if sum, hasSum := ctrl.Inspect(apID); !hasSum || sum.Action != "click" {
				t.Fatalf("ctrl.Inspect(%s) = (%+v, %v)", apID, sum, hasSum)
			}
			if err := ctrl.Approve(apID); err != nil {
				t.Fatalf("ctrl.Approve(%s): %v", apID, err)
			}
			if _, err := sess.Click(ctx, snapPostSPA.Ref(sensBtn.Ref), nabdbrowse.WithApprovalID(apID), nabdbrowse.WithIntent("test parity approval")); err != nil {
				t.Fatalf("approved sensitive click failed: %v", err)
			}
			// Navigate back to delayed-spa (same ref/snap replay) -> APPROVAL_STALE.
			if _, err := sess.Goto(ctx, "http://parity.test/delayed-spa"); err != nil {
				t.Fatalf("Goto back to delayed-spa: %v", err)
			}
			var snapBack *nabdbrowse.Snapshot
			for i := 0; i < 40; i++ {
				snapBack, err = sess.Snapshot(ctx)
				if err != nil {
					t.Fatalf("Snapshot back: %v", err)
				}
				if _, ok := findParityNode(snapBack.Nodes, "button", "إجراء المرحلة التالية"); ok {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			sensBtn2, _ := findParityNode(snapBack.Nodes, "button", "حذف الحساب")
			_, replayErr := sess.Click(ctx, snapBack.Ref(sensBtn2.Ref), nabdbrowse.WithApprovalID(apID))
			if !errors.As(replayErr, &be) || be.Code != nabdbrowse.ErrCodeApprovalStale {
				t.Fatalf("expected APPROVAL_STALE on consumed approval_id replay, got %v", replayErr)
			}

			// 7. UNKNOWN_OUTCOME lock & out-of-band HumanControl recovery.
			snapSlow, err := sess.Snapshot(ctx)
			if err != nil {
				t.Fatalf("Snapshot before slow click: %v", err)
			}
			slowBtn, ok := findParityNode(snapSlow.Nodes, "button", "عملية بطيئة")
			if !ok {
				t.Fatalf("slow-btn missing: %+v", snapSlow.Nodes)
			}
			safePing, ok := findParityNode(snapSlow.Nodes, "button", "تحديث آمن")
			if !ok {
				t.Fatalf("safe-ping missing: %+v", snapSlow.Nodes)
			}
			shortCtx, shortCancel := context.WithTimeout(ctx, 700*time.Millisecond)
			_, uoErr := sess.Click(shortCtx, snapSlow.Ref(slowBtn.Ref))
			shortCancel()
			select {
			case <-holdGate:
			default:
				close(holdGate)
			}
			if !errors.As(uoErr, &be) || be.Code != nabdbrowse.ErrCodeUnknownOutcome {
				t.Fatalf("expected UNKNOWN_OUTCOME when sync-XHR exceeds click deadline (holdEntered=%v), got %v", holdEntered.Load(), uoErr)
			}
			// Mutation must stay locked while read-only Snapshot still works.
			_, lockedErr := sess.Click(ctx, snapSlow.Ref(safePing.Ref))
			if !errors.As(lockedErr, &be) || be.Code != nabdbrowse.ErrCodeUnknownOutcome {
				t.Fatalf("expected mutation locked with UNKNOWN_OUTCOME, got %v", lockedErr)
			}
			if _, err := sess.Snapshot(ctx); err != nil {
				t.Fatalf("read-only Snapshot while UNKNOWN_OUTCOME locked failed: %v", err)
			}
			if err := ctrl.ResolveUnknownOutcome(nabdbrowse.UnknownResolution{
				ResolvedBy: "parity-tester",
				Note:       "verified state after timeout",
			}); err != nil {
				t.Fatalf("ctrl.ResolveUnknownOutcome: %v", err)
			}
			snapUnlocked, err := sess.Snapshot(ctx)
			if err != nil {
				t.Fatalf("Snapshot after ResolveUnknownOutcome: %v", err)
			}
			safePing2, _ := findParityNode(snapUnlocked.Nodes, "button", "تحديث آمن")
			if _, err := sess.Click(ctx, snapUnlocked.Ref(safePing2.Ref)); err != nil {
				t.Fatalf("Click after ResolveUnknownOutcome failed: %v", err)
			}

			// 8. Iframe parity probe: observe honestly whether child iframe nodes flatten into main Snapshot.
			if _, err := sess.Goto(ctx, "http://parity.test/iframe-host"); err != nil {
				t.Fatalf("Goto(iframe-host): %v", err)
			}
			iframeSnap, err := sess.Snapshot(ctx)
			if err != nil {
				t.Fatalf("Snapshot(iframe-host): %v", err)
			}
			if _, ok := findParityNode(iframeSnap.Nodes, "button", "زر رئيسي"); !ok {
				t.Fatalf("main frame button missing on iframe-host: %+v", iframeSnap.Nodes)
			}
			_, hasChildBtn := findParityNode(iframeSnap.Nodes, "button", "زر الإطار")
			_, hasIframeRole := findParityNode(iframeSnap.Nodes, "Iframe", "")
			_, hasChildFrame := findParityNode(iframeSnap.Nodes, "", "محتوى الإطار")
			t.Logf("[%s] Iframe AX observation: nodes=%d hasChildBtn=%v hasIframeNode=%v hasChildText=%v",
				eng.name, len(iframeSnap.Nodes), hasChildBtn, hasIframeRole, hasChildFrame)
			_ = keyBtn
			_ = selectNode
			_ = disabledNode
		})
	}
}

// TestParityMCPContractsBothEngines drives all 12 MCP tools over stdio on both
// Chromium and Lightpanda, verifying verbatim schema/key parity against Phase A goldens.
func TestParityMCPContractsBothEngines(t *testing.T) {
	engines := resolveParityEngines(t)
	root := findRepoRoot(t)

	goldenToolsBytes, err := os.ReadFile(filepath.Join(root, "mcp", "testdata", "tools_list.golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	var goldenTools map[string]any
	if err := json.Unmarshal(goldenToolsBytes, &goldenTools); err != nil {
		t.Fatal(err)
	}

	goldenShapesBytes, err := os.ReadFile(filepath.Join(root, "mcp", "testdata", "contract_shapes.golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	var goldenShapes struct {
		Errors  map[string]map[string]any `json:"errors"`
		Outputs map[string]map[string]any `json:"outputs"`
	}
	if err := json.Unmarshal(goldenShapesBytes, &goldenShapes); err != nil {
		t.Fatal(err)
	}

	extractEnvelopeObj := func(raw map[string]any) map[string]any {
		res, _ := raw["result"].(map[string]any)
		content, _ := res["content"].([]any)
		if len(content) == 0 {
			return nil
		}
		last := content[len(content)-1].(map[string]any)
		txt, _ := last["text"].(string)
		var m map[string]any
		_ = json.Unmarshal([]byte(txt), &m)
		return m
	}

	const mcpFixtureHTML = `<!doctype html>
<html lang="ar" dir="rtl">
<head><meta charset="utf-8"><title>اختبار عقد MCP</title></head>
<body>
<main>
  <h1>اختبار عقد MCP</h1>
  <label for="user">الاسم</label>
  <input id="user" type="text" name="user">
  <label for="tok">الرمز السري</label>
  <input id="tok" type="password" name="tok" autocomplete="one-time-code">
  <label for="country">الدولة</label>
  <select id="country">
    <option value="eg">مصر</option>
    <option value="sa">السعودية</option>
  </select>
  <button id="norm-btn" type="button" onclick="document.getElementById('status').textContent='norm-clicked'">تنفيذ عادي</button>
  <button id="enter-btn" type="button" onkeydown="if(event.key==='Enter'){document.getElementById('status').textContent='key-pressed'}">زر الإدخال</button>
  <form action="/mcp-submit" method="post"><button id="pay-btn" type="submit">تأكيد الدفع</button></form>
  <div id="scroller" role="listbox" aria-label="تمرير" tabindex="0" style="height:60px;overflow:auto"><div style="height:400px">تمرير</div></div>
  <p id="status">init</p>
</main>
</body>
</html>`

	for _, eng := range engines {
		eng := eng
		t.Run(eng.name, func(t *testing.T) {
			configureParityEngine(t, eng)
			t.Setenv("NBROWSE_SECRET_OTP_KEY", "492018-parity-secret")

			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/mcp":
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					_, _ = io.WriteString(w, mcpFixtureHTML)
				case "/mcp-submit":
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					_, _ = io.WriteString(w, `<!doctype html><html><head><title>تم</title></head><body><h1>تم التأكيد</h1></body></html>`)
				default:
					http.NotFound(w, r)
				}
			})

			mb2, err := mcp.NewManagedBackendWithConfig(mcp.ManagedBackendConfig{
				AuditDir: filepath.Join(t.TempDir(), "mcp-audit-2"),
			})
			if err != nil {
				t.Fatal(err)
			}
			srv, err := mcp.NewServer(mcp.Config{Backend: mb2, Stderr: io.Discard})
			if err != nil {
				t.Fatal(err)
			}

			inR, inW := io.Pipe()
			outR, outW := io.Pipe()
			mcpCtx, mcpCancel := context.WithTimeout(context.Background(), 2*time.Minute)
			mcpCtx = session.WithTestOrigin(mcpCtx, "mcp.test", handler)
			serveDone := make(chan struct{})
			go func() {
				_ = srv.Serve(mcpCtx, inR, outW)
				_ = outW.Close()
				close(serveDone)
			}()
			defer func() {
				_ = inW.Close()
				mcpCancel()
				<-serveDone
			}()

			scan := bufio.NewScanner(outR)
			scan.Buffer(make([]byte, 0, 64*1024), 4<<20)
			idSeq := 0
			callRPC := func(method string, params any) (map[string]any, string) {
				t.Helper()
				idSeq++
				b, _ := json.Marshal(map[string]any{
					"jsonrpc": "2.0",
					"id":      idSeq,
					"method":  method,
					"params":  params,
				})
				if _, err := inW.Write(append(b, '\n')); err != nil {
					t.Fatal(err)
				}
				if !scan.Scan() {
					t.Fatalf("MCP stream closed on %s: %v", method, scan.Err())
				}
				rawLine := scan.Text()
				var m map[string]any
				if err := json.Unmarshal([]byte(rawLine), &m); err != nil {
					t.Fatalf("bad JSON on %s: %v", method, err)
				}
				return m, rawLine
			}
			callTool := func(name string, args map[string]any) (map[string]any, map[string]any, bool) {
				t.Helper()
				resp, raw := callRPC("tools/call", map[string]any{"name": name, "arguments": args})
				res, _ := resp["result"].(map[string]any)
				if res == nil {
					t.Fatalf("%s returned protocol error: %s", name, raw)
				}
				isErr, _ := res["isError"].(bool)
				content, _ := res["content"].([]any)
				if len(content) == 0 {
					t.Fatalf("%s missing content: %s", name, raw)
				}
				last := content[len(content)-1].(map[string]any)
				txt, _ := last["text"].(string)
				var payload map[string]any
				if err := json.Unmarshal([]byte(txt), &payload); err != nil {
					t.Fatalf("%s text payload not JSON %q: %v", name, txt, err)
				}
				return resp, payload, isErr
			}

			// 1. initialize + tools/list golden equality.
			initResp, _ := callRPC("initialize", map[string]any{"protocolVersion": mcp.DefaultProtocolVersion})
			initRes, _ := initResp["result"].(map[string]any)
			goldenInitRes, _ := goldenShapes.Outputs["initialize"]["result"].(map[string]any)
			assertKeySetMatch(t, "initialize.result", initRes, goldenInitRes)

			notif, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
			_, _ = inW.Write(append(notif, '\n'))

			toolsResp, _ := callRPC("tools/list", map[string]any{})
			gotToolsRes, _ := toolsResp["result"].(map[string]any)
			if !reflect.DeepEqual(gotToolsRes, goldenTools) {
				t.Fatalf("tools/list drifted from Phase A golden")
			}

			// 2. browser_start
			_, startObj, isErr := callTool("browser_start", map[string]any{"mode": "interactive-approval", "profile": "ephemeral"})
			if isErr {
				t.Fatalf("browser_start failed: %+v", startObj)
			}
			assertKeySetMatch(t, "browser_start", startObj, extractEnvelopeObj(goldenShapes.Outputs["browser_start"]))
			sid, _ := startObj["session_id"].(string)

			// 3. browser_goto
			_, gotoObj, isErr := callTool("browser_goto", map[string]any{"session_id": sid, "url": "http://mcp.test/mcp"})
			if isErr {
				t.Fatalf("browser_goto failed: %+v", gotoObj)
			}
			assertKeySetMatch(t, "browser_goto", gotoObj, extractEnvelopeObj(goldenShapes.Outputs["browser_goto"]))

			// 4. browser_snapshot (full + interactive_only)
			_, snapObj, isErr := callTool("browser_snapshot", map[string]any{"session_id": sid})
			if isErr {
				t.Fatalf("browser_snapshot failed: %+v", snapObj)
			}
			assertKeySetMatch(t, "browser_snapshot", snapObj, extractEnvelopeObj(goldenShapes.Outputs["browser_snapshot"]), "filtered_count")
			_, interObj, isErr := callTool("browser_snapshot", map[string]any{"session_id": sid, "interactive_only": true})
			if isErr {
				t.Fatalf("browser_snapshot(interactive_only) failed: %+v", interObj)
			}
			assertKeySetMatch(t, "browser_snapshot_inter", interObj, extractEnvelopeObj(goldenShapes.Outputs["browser_snapshot_inter"]))

			// 5. browser_extract (text + markdown)
			_, exTxt, isErr := callTool("browser_extract", map[string]any{"session_id": sid, "format": "text"})
			if isErr {
				t.Fatalf("browser_extract(text) failed: %+v", exTxt)
			}
			assertKeySetMatch(t, "browser_extract_text", exTxt, extractEnvelopeObj(goldenShapes.Outputs["browser_extract_text"]))
			_, exMd, isErr := callTool("browser_extract", map[string]any{"session_id": sid, "format": "markdown"})
			if isErr {
				t.Fatalf("browser_extract(markdown) failed: %+v", exMd)
			}
			assertKeySetMatch(t, "browser_extract_markdown", exMd, extractEnvelopeObj(goldenShapes.Outputs["browser_extract_markdown"]))

			// Locate refs from the latest snapshot (interObj after interactive_only call).
			snapID := interObj["snapshot_id"].(string)
			findRef := func(obj map[string]any, role, sub string) int {
				nodes, _ := obj["nodes"].([]any)
				for _, raw := range nodes {
					nm, _ := raw.(map[string]any)
					r, _ := nm["role"].(string)
					n, _ := nm["name"].(string)
					if (role == "" || r == role) && (sub == "" || strings.Contains(n, sub)) {
						return int(nm["ref"].(float64))
					}
				}
				t.Fatalf("missing node role=%s sub=%s", role, sub)
				return 0
			}
			userRef := findRef(interObj, "textbox", "الاسم")
			var passRef, selRef, normBtn, enterBtn, payBtn int
			_ = findRef(interObj, "textbox", "الرمز")
			_ = findRef(interObj, "combobox", "الدولة")
			_ = findRef(interObj, "button", "تنفيذ عادي")
			_ = findRef(interObj, "button", "زر الإدخال")
			_ = findRef(interObj, "button", "تأكيد")

			// 6. browser_fill (value + secret_ref)
			_, fillValObj, isErr := callTool("browser_fill", map[string]any{"session_id": sid, "snapshot_id": snapID, "ref": userRef, "value": "أحمد"})
			if isErr {
				t.Fatalf("browser_fill(value) failed: %+v", fillValObj)
			}
			assertKeySetMatch(t, "browser_fill_value", fillValObj, extractEnvelopeObj(goldenShapes.Outputs["browser_fill_value"]))

			_, snap2, _ := callTool("browser_snapshot", map[string]any{"session_id": sid})
			passRef = findRef(snap2, "textbox", "الرمز")
			snapID2 := snap2["snapshot_id"].(string)
			_, fillSecReq, isErr := callTool("browser_fill", map[string]any{"session_id": sid, "snapshot_id": snapID2, "ref": passRef, "secret_ref": "otp_key"})
			if !isErr {
				t.Fatalf("expected APPROVAL_REQUIRED for sensitive secret_ref fill in interactive-approval mode, got %+v", fillSecReq)
			}
			fillApID := fillSecReq["error"].(map[string]any)["details"].(map[string]any)["approval_id"].(string)
			apFill, ok := mb2.Approver(sid)
			if !ok {
				t.Fatalf("Approver(%s) missing", sid)
			}
			if err := apFill.Approve(fillApID); err != nil {
				t.Fatal(err)
			}
			_, fillSecObj, isErr := callTool("browser_fill", map[string]any{"session_id": sid, "snapshot_id": snapID2, "ref": passRef, "secret_ref": "otp_key", "approval_id": fillApID})
			if isErr {
				t.Fatalf("browser_fill(secret_ref approved) failed: %+v", fillSecObj)
			}
			assertKeySetMatch(t, "browser_fill_secret_ref", fillSecObj, extractEnvelopeObj(goldenShapes.Outputs["browser_fill_secret_ref"]))
			_ = userRef

			// 7. browser_fill_form
			_, snap3, _ := callTool("browser_snapshot", map[string]any{"session_id": sid})
			snapID3 := snap3["snapshot_id"].(string)
			u3 := findRef(snap3, "textbox", "الاسم")
			p3 := findRef(snap3, "textbox", "الرمز")
			_, ffReq, isErr := callTool("browser_fill_form", map[string]any{
				"session_id":  sid,
				"snapshot_id": snapID3,
				"fields": []map[string]any{
					{"ref": u3, "value": "سالم"},
					{"ref": p3, "secret_ref": "otp_key"},
				},
			})
			if !isErr {
				t.Fatalf("expected APPROVAL_REQUIRED for sensitive FillForm in interactive-approval mode, got %+v", ffReq)
			}
			ffApID := ffReq["error"].(map[string]any)["details"].(map[string]any)["approval_id"].(string)
			if err := apFill.Approve(ffApID); err != nil {
				t.Fatal(err)
			}
			_, ffObj, isErr := callTool("browser_fill_form", map[string]any{
				"session_id":  sid,
				"snapshot_id": snapID3,
				"approval_id": ffApID,
				"fields": []map[string]any{
					{"ref": u3, "value": "سالم"},
					{"ref": p3, "secret_ref": "otp_key"},
				},
			})
			if isErr {
				t.Fatalf("browser_fill_form(approved) failed: %+v", ffObj)
			}
			assertKeySetMatch(t, "browser_fill_form", ffObj, extractEnvelopeObj(goldenShapes.Outputs["browser_fill_form"]), "partial_failure", "snapshot")

			// 8. browser_select
			_, snap4, _ := callTool("browser_snapshot", map[string]any{"session_id": sid})
			snapID4 := snap4["snapshot_id"].(string)
			selRef = findRef(snap4, "combobox", "الدولة")
			_, selObj, isErr := callTool("browser_select", map[string]any{"session_id": sid, "snapshot_id": snapID4, "ref": selRef, "option": "السعودية"})
			if isErr {
				t.Fatalf("browser_select failed: %+v", selObj)
			}
			assertKeySetMatch(t, "browser_select", selObj, extractEnvelopeObj(goldenShapes.Outputs["browser_select"]))

			// 9. browser_press
			_, snap5, _ := callTool("browser_snapshot", map[string]any{"session_id": sid})
			snapID5 := snap5["snapshot_id"].(string)
			enterBtn = findRef(snap5, "button", "زر الإدخال")
			_, pressObj, isErr := callTool("browser_press", map[string]any{"session_id": sid, "snapshot_id": snapID5, "ref": enterBtn, "key": "Enter"})
			if isErr {
				t.Fatalf("browser_press failed: %+v", pressObj)
			}
			assertKeySetMatch(t, "browser_press", pressObj, extractEnvelopeObj(goldenShapes.Outputs["browser_press"]))

			// 10. browser_scroll (page & ref)
			_, snap6, _ := callTool("browser_snapshot", map[string]any{"session_id": sid})
			snapID6 := snap6["snapshot_id"].(string)
			_, scrollPageObj, isErr := callTool("browser_scroll", map[string]any{"session_id": sid, "snapshot_id": snapID6, "direction": "down"})
			if isErr {
				t.Fatalf("browser_scroll(page) failed: %+v", scrollPageObj)
			}
			assertKeySetMatch(t, "browser_scroll_page", scrollPageObj, extractEnvelopeObj(goldenShapes.Outputs["browser_scroll_page"]))
			_, snap6b, _ := callTool("browser_snapshot", map[string]any{"session_id": sid})
			snapID6b := snap6b["snapshot_id"].(string)
			scrollItemRef := findRef(snap6b, "listbox", "تمرير")
			_, scrollRefObj, isErr := callTool("browser_scroll", map[string]any{"session_id": sid, "snapshot_id": snapID6b, "ref": scrollItemRef, "direction": "down"})
			if isErr {
				t.Fatalf("browser_scroll(ref) failed: %+v", scrollRefObj)
			}
			assertKeySetMatch(t, "browser_scroll_ref", scrollRefObj, extractEnvelopeObj(goldenShapes.Outputs["browser_scroll_ref"]))

			// 11. browser_click (normal + approval + APPROVAL_STALE)
			_, snap7, _ := callTool("browser_snapshot", map[string]any{"session_id": sid})
			snapID7 := snap7["snapshot_id"].(string)
			normBtn = findRef(snap7, "button", "تنفيذ عادي")
			_, clkObj, isErr := callTool("browser_click", map[string]any{"session_id": sid, "snapshot_id": snapID7, "ref": normBtn})
			if isErr {
				t.Fatalf("browser_click(normal) failed: %+v", clkObj)
			}
			assertKeySetMatch(t, "browser_click", clkObj, extractEnvelopeObj(goldenShapes.Outputs["browser_click"]))

			// Screenshot (inherits page_has_sensitive_field from password field on page)
			_, ssReqObj, isErr := callTool("browser_screenshot", map[string]any{"session_id": sid})
			if !isErr {
				t.Fatalf("expected APPROVAL_REQUIRED on sensitive page screenshot, got %+v", ssReqObj)
			}
			ssApID := ssReqObj["error"].(map[string]any)["details"].(map[string]any)["approval_id"].(string)
			if err := apFill.Approve(ssApID); err != nil {
				t.Fatal(err)
			}
			ssResp, ssMeta, isErr := callTool("browser_screenshot", map[string]any{"session_id": sid, "approval_id": ssApID})
			if isErr {
				t.Fatalf("browser_screenshot(approved) failed: %+v", ssMeta)
			}
			assertKeySetMatch(t, "browser_screenshot", ssMeta, extractEnvelopeObj(goldenShapes.Outputs["browser_screenshot"]))
			imgContent := ssResp["result"].(map[string]any)["content"].([]any)[0].(map[string]any)
			decodedPNG, err := base64.StdEncoding.DecodeString(imgContent["data"].(string))
			if err != nil {
				t.Fatalf("screenshot base64 decode: %v", err)
			}
			if _, _, ok := parsePNGHeader(decodedPNG); !ok {
				t.Fatalf("screenshot over MCP is not valid PNG (%d bytes)", len(decodedPNG))
			}

			// Approval cycle over MCP + stale replay error key comparison
			_, snap8, _ := callTool("browser_snapshot", map[string]any{"session_id": sid})
			snapID8 := snap8["snapshot_id"].(string)
			payBtn = findRef(snap8, "button", "تأكيد")
			_, apReqObj, isErr := callTool("browser_click", map[string]any{"session_id": sid, "snapshot_id": snapID8, "ref": payBtn})
			if !isErr {
				t.Fatalf("expected APPROVAL_REQUIRED on %s pay button", eng.name)
			}
			assertKeySetMatch(t, "tool_approval_req.error", apReqObj["error"].(map[string]any), extractEnvelopeObj(goldenShapes.Errors["tool_approval_req"])["error"].(map[string]any))
			apID := apReqObj["error"].(map[string]any)["details"].(map[string]any)["approval_id"].(string)
			ap, ok := mb2.Approver(sid)
			if !ok {
				t.Fatalf("Approver(%s) missing", sid)
			}
			if err := ap.Approve(apID); err != nil {
				t.Fatal(err)
			}
			if _, apPassObj, isErr := callTool("browser_click", map[string]any{"session_id": sid, "snapshot_id": snapID8, "ref": payBtn, "approval_id": apID}); isErr {
				t.Fatalf("approved click over MCP failed: %+v", apPassObj)
			}
			_, staleApObj, isErr := callTool("browser_click", map[string]any{"session_id": sid, "snapshot_id": snapID8, "ref": payBtn, "approval_id": apID})
			if !isErr {
				t.Fatalf("expected APPROVAL_STALE replay error")
			}
			assertKeySetMatch(t, "tool_approval_stale.error", staleApObj["error"].(map[string]any), extractEnvelopeObj(goldenShapes.Errors["tool_approval_stale"])["error"].(map[string]any))

			// 12. browser_close
			_, closeObj, isErr := callTool("browser_close", map[string]any{"session_id": sid})
			if isErr {
				t.Fatalf("browser_close failed: %+v", closeObj)
			}
			assertKeySetMatch(t, "browser_close", closeObj, extractEnvelopeObj(goldenShapes.Outputs["browser_close"]))
		})
	}
}

// TestParityArabicAndI18nMatrix runs deep Arabic/RTL, bidi, tashkeel, Arabic-Indic
// numerals, ZWNJ/ZWJ preservation, ZWJ-emoji, combining marks, NameMaxRunes
// truncation, UTF-8 byte boundary SnapshotMaxBytes truncation, Input.insertText
// read-back, and legacy windows-1256 charset pages on both Chromium and Lightpanda.
func TestParityArabicAndI18nMatrix(t *testing.T) {
	engines := resolveParityEngines(t)

	longArabic310 := strings.Repeat("العربية🌐", 39) // > 256 runes, multi-byte + 4-byte emoji
	const bidiControls = "\u202E\u202A\u202B\u202C\u202D\u2066\u2067\u2068\u2069\u061C"

	arabicDeepHTML := fmt.Sprintf(`<!doctype html>
<html lang="ar" dir="rtl">
<head><meta charset="utf-8"><title>مَرْحَبًا بِكُمْ فِى النِّظَامِ — بوابة الأمان</title></head>
<body>
<main>
  <h1 id="tashkeel">مَرْحَبًا بِكُمْ فِى النِّظَامِ</h1>
  <p id="mixed-bidi">رقم الطلب ORD-9042 السعر 1,250.75 USD متاح</p>
  <p id="arabic-indic">الإجمالي: ١٢٣٤٥٦٧٨٩٠ ريال</p>
  <p id="zw-preserve">اختبار: می&#x200C;خواهم والوصل&#x200D;النصي</p>
  <p id="emoji-comb">الحالة: 👨‍👩‍👧‍👦 café ✅ 🚀</p>
  <button type="button" id="bidi-strip" aria-label="حذف%sexe.txt">زر البيدي</button>
  <button type="button" id="zwnj-sens" onclick="document.getElementById('zout').textContent='bypassed'">تأك&#x200C;يد الدفع</button>
  <p id="zout">blocked</p>
  <h2 id="long-title">%s</h2>
  <label for="ar-inp">حقل الإدخال العربي</label>
  <input id="ar-inp" type="text" oninput="document.getElementById('ar-mirror').textContent=this.value" onkeydown="if(event.key==='Enter'){document.getElementById('ar-enter').textContent='enter-arabic-ok'}">
  <p id="ar-mirror">empty</p>
  <p id="ar-enter">no-enter</p>
</main>
</body>
</html>`, bidiControls, longArabic310)

	// Build huge Arabic fixture (> 120 multi-byte paragraphs to exercise SnapshotMaxBytes=3200).
	var hugeB strings.Builder
	hugeB.WriteString(`<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><title>صفحة عربية ضخمة</title></head><body><main>`)
	hugeB.WriteString(`<h1>قائمة المستندات الطويلة</h1>`)
	for i := 1; i <= 120; i++ {
		fmt.Fprintf(&hugeB, `<p>الفقرة رقم %d تحتوي على نص عربي متكامل ورموز 🌐 وبيانات مالية ١٢٣٤.</p>`, i)
	}
	hugeB.WriteString(`</main></body></html>`)
	hugeArabicHTML := hugeB.String()

	// Legacy Windows-1256 (cp1256) payload: "مرحبا بكم في مصر"
	// Verified bytes: 0xe3 0xd1 0xcd 0xc8 0xc7 0x20 0xc8 0xdf 0xe3 0x20 0xdd 0xed 0x20 0xe3 0xd5 0xd1
	const win1256Phrase = "مرحبا بكم في مصر"
	win1256TextBytes := []byte{0xe3, 0xd1, 0xcd, 0xc8, 0xc7, 0x20, 0xc8, 0xdf, 0xe3, 0x20, 0xdd, 0xed, 0x20, 0xe3, 0xd5, 0xd1}
	var win1256Body bytes.Buffer
	win1256Body.WriteString("<!doctype html><html lang=\"ar\" dir=\"rtl\"><head><title>")
	win1256Body.Write(win1256TextBytes)
	win1256Body.WriteString("</title></head><body><h1>")
	win1256Body.Write(win1256TextBytes)
	win1256Body.WriteString("</h1><p>ASCII-123</p></body></html>")

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/arabic-deep":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, arabicDeepHTML)
		case "/arabic-huge":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, hugeArabicHTML)
		case "/windows-1256":
			w.Header().Set("Content-Type", "text/html; charset=windows-1256")
			_, _ = w.Write(win1256Body.Bytes())
		default:
			http.NotFound(w, r)
		}
	})

	for _, eng := range engines {
		eng := eng
		t.Run(eng.name, func(t *testing.T) {
			configureParityEngine(t, eng)

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			ctx = session.WithTestOrigin(ctx, "arabic.test", handler)

			// Part A + C on standard SnapshotMaxBytes session.
			sess, _, err := nabdbrowse.OpenWithControl(ctx, nabdbrowse.Options{
				Mode:        nabdbrowse.ModeInteractiveApproval,
				ProfileMode: nabdbrowse.ProfileEphemeral,
			})
			if err != nil {
				t.Fatalf("OpenWithControl(%s): %v", eng.name, err)
			}
			defer func() { _ = sess.Close() }()

			if _, err := sess.Goto(ctx, "http://arabic.test/arabic-deep"); err != nil {
				t.Fatalf("Goto(arabic-deep): %v", err)
			}
			snap, err := sess.Snapshot(ctx)
			if err != nil {
				t.Fatalf("Snapshot(arabic-deep): %v", err)
			}
			rawSnapJSON, err := json.Marshal(snap)
			if err != nil {
				t.Fatal(err)
			}
			snapStr := string(rawSnapJSON)
			if !utf8.Valid(rawSnapJSON) {
				t.Fatalf("snapshot JSON invalid UTF-8")
			}

			// 1. Tashkeel, mixed RTL/LTR, Arabic-Indic numerals, ZWJ/ZWNJ, Emoji/combining marks.
			mustContain := []struct {
				label string
				sub   string
			}{
				{"tashkeel", "مَرْحَبًا بِكُمْ فِى النِّظَامِ"},
				{"mixed_bidi", "ORD-9042"},
				{"mixed_price", "1,250.75 USD"},
				{"arabic_indic", "١٢٣٤٥٦٧٨٩٠"},
				{"zwnj", "می\u200Cخواهم"},
				{"zwj", "والوصل\u200Dالنصي"},
				{"emoji_zwj_family", "👨\u200D👩\u200D👧\u200D👦"},
				{"emoji_rocket", "🚀"},
				{"combining", "café"},
			}
			for _, tc := range mustContain {
				if !strings.Contains(snapStr, tc.sub) {
					t.Errorf("[%s] missing %s (%q) in snapshot JSON", eng.name, tc.label, tc.sub)
				}
			}

			// Extract Markdown also preserves tashkeel, ZWNJ/ZWJ, Arabic-Indic digits.
			mdRes, err := sess.ExtractWithOptions(ctx, nabdbrowse.ExtractOptions{Format: nabdbrowse.ExtractFormatMarkdown})
			if err != nil {
				t.Fatalf("Extract(markdown): %v", err)
			}
			for _, tc := range mustContain[:5] {
				if !strings.Contains(mdRes.Markdown, tc.sub) {
					t.Errorf("[%s] Extract(markdown) missing %s (%q)", eng.name, tc.label, tc.sub)
				}
			}

			// 2. Bidi controls stripped & NameSanitized=true.
			for _, r := range bidiControls {
				if strings.ContainsRune(snapStr, r) {
					t.Errorf("[%s] bidi control U+%04X leaked into snapshot", eng.name, r)
				}
			}
			bidiBtn, ok := findParityNode(snap.Nodes, "button", "حذف")
			if !ok {
				t.Fatalf("[%s] bidi button missing: %+v", eng.name, snap.Nodes)
			}
			if !bidiBtn.NameSanitized {
				t.Errorf("[%s] expected NameSanitized=true on stripped bidi button", eng.name)
			}

			// 3. ZWNJ-obfuscated sensitive keyword still triggers APPROVAL_REQUIRED.
			zwnjSensBtn, ok := findParityNode(snap.Nodes, "button", "تأك\u200Cيد الدفع")
			if !ok {
				t.Fatalf("[%s] ZWNJ sensitive button missing: %+v", eng.name, snap.Nodes)
			}
			_, zErr := sess.Click(ctx, snap.Ref(zwnjSensBtn.Ref))
			var be *nabdbrowse.Error
			if !errors.As(zErr, &be) || be.Code != nabdbrowse.ErrCodeApprovalRequired {
				t.Fatalf("[%s] expected APPROVAL_REQUIRED on ZWNJ-obfuscated button, got %v", eng.name, zErr)
			}

			// 4. NameMaxRunes=256 truncation preserves valid UTF-8 & exact rune cap.
			longHeading, ok := findParityNode(snap.Nodes, "heading", "العربية🌐")
			if !ok {
				t.Fatalf("[%s] long Arabic heading missing: %+v", eng.name, snap.Nodes)
			}
			if !longHeading.NameTruncated || utf8.RuneCountInString(longHeading.Name) != 256 || !utf8.ValidString(longHeading.Name) {
				t.Errorf("[%s] long heading truncation failed: truncated=%v runes=%d validUTF8=%v",
					eng.name, longHeading.NameTruncated, utf8.RuneCountInString(longHeading.Name), utf8.ValidString(longHeading.Name))
			}

			// 5. Fill + Input.insertText Arabic read-back + PressKey(Enter).
			arInp, ok := findParityNode(snap.Nodes, "textbox", "حقل الإدخال العربي")
			if !ok {
				t.Fatalf("[%s] Arabic textbox missing: %+v", eng.name, snap.Nodes)
			}
			const insertTextArabic = "الشَّرِكَةُ العَرَبِيَّةُ — ٤٢ شارع النيل 🚀"
			if _, err := sess.Fill(ctx, snap.Ref(arInp.Ref), insertTextArabic); err != nil {
				t.Fatalf("[%s] Fill Arabic: %v", eng.name, err)
			}
			snapAfterFill, err := sess.Snapshot(ctx)
			if err != nil {
				t.Fatalf("Snapshot after Arabic Fill: %v", err)
			}
			arInp2, _ := findParityNode(snapAfterFill.Nodes, "textbox", "حقل الإدخال العربي")
			if arInp2.Value != insertTextArabic {
				t.Errorf("[%s] textbox.Value read-back = %q, want %q", eng.name, arInp2.Value, insertTextArabic)
			}
			if _, ok := findParityNode(snapAfterFill.Nodes, "", insertTextArabic); !ok {
				t.Errorf("[%s] reflected Arabic DOM paragraph missing %q", eng.name, insertTextArabic)
			}
			if _, err := sess.PressKey(ctx, snapAfterFill.Ref(arInp2.Ref), "Enter"); err != nil {
				t.Fatalf("[%s] PressKey(Enter) on Arabic input: %v", eng.name, err)
			}
			snapAfterEnter, err := sess.Snapshot(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := findParityNode(snapAfterEnter.Nodes, "", "enter-arabic-ok"); !ok {
				t.Errorf("[%s] Enter key handler did not fire on Arabic input", eng.name)
			}

			// 6. Legacy windows-1256 charset test.
			gWin, err := sess.Goto(ctx, "http://arabic.test/windows-1256")
			if err != nil {
				t.Fatalf("[%s] Goto(windows-1256): %v", eng.name, err)
			}
			sWin, err := sess.Snapshot(ctx)
			if err != nil {
				t.Fatalf("[%s] Snapshot(windows-1256): %v", eng.name, err)
			}
			winJSON, err := json.Marshal(sWin)
			if err != nil || !utf8.Valid(winJSON) || !utf8.ValidString(gWin.Title) || !utf8.ValidString(sWin.Title) {
				t.Fatalf("[%s] windows-1256 broke UTF-8 validity: title=%q err=%v", eng.name, sWin.Title, err)
			}
			decodedExact := strings.Contains(sWin.Title, win1256Phrase) && strings.Contains(string(winJSON), win1256Phrase)
			if !decodedExact {
				t.Errorf("[%s] expected windows-1256 decoded verbatim to %q, got title=%q json=%s", eng.name, win1256Phrase, sWin.Title, string(winJSON))
			}
			t.Logf("[%s] windows-1256 decoding: exactMatch=%v title=%q validUTF8=true", eng.name, decodedExact, sWin.Title)

			// 7. Huge multi-byte Arabic SnapshotMaxBytes=3200 UTF-8 boundary truncation.
			truncSess, err := nabdbrowse.Open(ctx, nabdbrowse.Options{
				Mode:             nabdbrowse.ModeReadOnly,
				ProfileMode:      nabdbrowse.ProfileEphemeral,
				SnapshotMaxBytes: 3200,
			})
			if err != nil {
				t.Fatalf("[%s] Open truncSess: %v", eng.name, err)
			}
			defer func() { _ = truncSess.Close() }()
			if _, err := truncSess.Goto(ctx, "http://arabic.test/arabic-huge"); err != nil {
				t.Fatalf("[%s] Goto(arabic-huge): %v", eng.name, err)
			}
			hugeSnap, err := truncSess.Snapshot(ctx)
			if err != nil {
				t.Fatalf("[%s] Snapshot(arabic-huge): %v", eng.name, err)
			}
			hugeBytes, err := json.Marshal(hugeSnap)
			if err != nil {
				t.Fatal(err)
			}
			if !hugeSnap.Truncated || hugeSnap.OmittedCount <= 0 || hugeSnap.StatusCode == nil || *hugeSnap.StatusCode != "SNAPSHOT_TRUNCATED" {
				t.Fatalf("[%s] expected SNAPSHOT_TRUNCATED metadata, got truncated=%v omitted=%d status=%v",
					eng.name, hugeSnap.Truncated, hugeSnap.OmittedCount, hugeSnap.StatusCode)
			}
			if !utf8.Valid(hugeBytes) {
				t.Fatalf("[%s] truncated Arabic snapshot emitted invalid UTF-8", eng.name)
			}
			for _, n := range hugeSnap.Nodes {
				if !utf8.ValidString(n.Name) || !utf8.ValidString(n.Value) {
					t.Errorf("[%s] invalid UTF-8 in truncated node: %+v", eng.name, n)
				}
			}
			t.Logf("[%s] huge Arabic truncation: nodes=%d omitted=%d jsonBytes=%d validUTF8=true",
				eng.name, len(hugeSnap.Nodes), hugeSnap.OmittedCount, len(hugeBytes))
		})
	}
}
