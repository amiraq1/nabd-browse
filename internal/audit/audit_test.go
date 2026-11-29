package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type env struct {
	t    *testing.T
	dir  string
	cp   string
	keys Keys
	now  time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	root := t.TempDir()
	k, err := GenerateKeys()
	if err != nil {
		t.Fatal(err)
	}
	return &env{t: t, dir: filepath.Join(root, "log"), cp: filepath.Join(root, "state", "audit.checkpoint"), keys: k, now: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)}
}

func (e *env) open(mod ...func(*Config)) *Logger {
	e.t.Helper()
	cfg := Config{Dir: e.dir, CheckpointPath: e.cp, Keys: e.keys, Now: func() time.Time { e.now = e.now.Add(time.Second); return e.now }}
	for _, m := range mod {
		m(&cfg)
	}
	l, err := Open(cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	return l
}

func (e *env) verify() (Result, error) { return Verify(e.dir, e.cp, e.keys) }

func (e *env) logPath() string { return filepath.Join(e.dir, "audit.log") }

func (e *env) lines() []string {
	b, err := os.ReadFile(e.logPath())
	if err != nil {
		e.t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func (e *env) writeLines(l []string) {
	if err := os.WriteFile(e.logPath(), []byte(strings.Join(l, "\n")+"\n"), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func click(i int) Entry {
	return Entry{SessionID: "s1", TargetID: "t1", SnapshotID: "snap_1", Action: "click", Ref: i + 1,
		Fingerprint: fmt.Sprintf("fp%d", i), URL: "https://example.com/path?q=1#frag", Decision: DecisionAllow, Outcome: OutcomeConfirmed}
}

func fill(fields ...Field) Entry {
	return Entry{SessionID: "s1", TargetID: "t1", SnapshotID: "snap_1", Action: "fill_form", Fingerprint: "fpF",
		URL: "https://example.com/login", Decision: DecisionApproval, ApprovalID: "ap_1", ApproverKind: "tty", Outcome: OutcomeConfirmed, Fields: fields}
}

func appendN(t *testing.T, l *Logger, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := l.Append(click(i)); err != nil {
			t.Fatal(err)
		}
	}
}

func mustTamper(t *testing.T, e *env, wantSubstr string) {
	t.Helper()
	_, err := e.verify()
	var ie *IntegrityError
	if !errors.As(err, &ie) {
		t.Fatalf("expected IntegrityError, got %v", err)
	}
	if wantSubstr != "" && !strings.Contains(ie.Error(), wantSubstr) {
		t.Fatalf("problems %q do not mention %q", ie.Error(), wantSubstr)
	}
}

func TestChainVerifiesAndReopenContinues(t *testing.T) {
	e := newEnv(t)
	l := e.open()
	appendN(t, l, 5)
	l.Close()
	res, err := e.verify()
	if err != nil || res.Records != 5 || res.LastSeq != 5 || !res.CheckpointMatched || res.UnanchoredRecords != 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	l = e.open()
	appendN(t, l, 3)
	l.Close()
	res, err = e.verify()
	if err != nil || res.Records != 8 || res.LastSeq != 8 {
		t.Fatalf("after reopen: res=%+v err=%v", res, err)
	}
	first := e.lines()[0]
	var r Record
	json.Unmarshal([]byte(first), &r)
	if r.PrevMAC != GenesisMAC || r.Seq != 1 {
		t.Fatalf("first record %+v", r)
	}
}

func TestOriginOnlyNoPathOrQuery(t *testing.T) {
	e := newEnv(t)
	l := e.open()
	appendN(t, l, 1)
	l.Close()
	b, _ := os.ReadFile(e.logPath())
	if !bytes.Contains(b, []byte(`"origin":"https://example.com"`)) {
		t.Fatal("origin missing")
	}
	for _, leak := range []string{"/path", "q=1", "frag"} {
		if bytes.Contains(b, []byte(leak)) {
			t.Errorf("URL part %q leaked into the log", leak)
		}
	}
}

func TestTamperDetection(t *testing.T) {
	setup := func(t *testing.T) *env {
		e := newEnv(t)
		l := e.open()
		appendN(t, l, 6)
		l.Close()
		if _, err := e.verify(); err != nil {
			t.Fatal(err)
		}
		return e
	}
	t.Run("modify a field", func(t *testing.T) {
		e := setup(t)
		ls := e.lines()
		ls[2] = strings.Replace(ls[2], `"outcome":"CONFIRMED"`, `"outcome":"STALE_REF"`, 1)
		e.writeLines(ls)
		mustTamper(t, e, "MAC mismatch")
	})
	t.Run("modify decision allow->deny", func(t *testing.T) {
		e := setup(t)
		ls := e.lines()
		ls[3] = strings.Replace(ls[3], `"decision":"allow"`, `"decision":"deny"`, 1)
		e.writeLines(ls)
		mustTamper(t, e, "MAC mismatch")
	})
	t.Run("delete a middle record", func(t *testing.T) {
		e := setup(t)
		ls := e.lines()
		e.writeLines(append(append([]string{}, ls[:2]...), ls[3:]...))
		mustTamper(t, e, "sequence gap")
	})
	t.Run("insert a duplicate record", func(t *testing.T) {
		e := setup(t)
		ls := e.lines()
		e.writeLines(append(append(append([]string{}, ls[:3]...), ls[2]), ls[3:]...))
		mustTamper(t, e, "")
	})
	t.Run("insert a forged record with recomputed seq but no key", func(t *testing.T) {
		e := setup(t)
		ls := e.lines()
		var r Record
		json.Unmarshal([]byte(ls[2]), &r)
		r.Action, r.Seq = "forged", 4
		b, _ := json.Marshal(r)
		e.writeLines(append(append(append([]string{}, ls[:3]...), string(b)), ls[3:]...))
		mustTamper(t, e, "MAC mismatch")
	})
	t.Run("swap two records", func(t *testing.T) {
		e := setup(t)
		ls := e.lines()
		ls[1], ls[2] = ls[2], ls[1]
		e.writeLines(ls)
		mustTamper(t, e, "sequence")
	})
	t.Run("whitespace-only edit is detected", func(t *testing.T) {
		e := setup(t)
		ls := e.lines()
		ls[1] = strings.Replace(ls[1], `{"v":1,`, `{"v": 1,`, 1)
		e.writeLines(ls)
		mustTamper(t, e, "not canonical")
	})
	t.Run("unknown field is detected", func(t *testing.T) {
		e := setup(t)
		ls := e.lines()
		ls[1] = strings.Replace(ls[1], `{"v":1,`, `{"v":1,"extra":"x",`, 1)
		e.writeLines(ls)
		mustTamper(t, e, "undecodable")
	})
	t.Run("rewriting everything without the key", func(t *testing.T) {
		e := setup(t)
		other, _ := GenerateKeys()
		other.KID = e.keys.KID
		forged := newEnv(t)
		forged.keys = other
		l := forged.open()
		appendN(t, l, 6)
		l.Close()
		b, _ := os.ReadFile(forged.logPath())
		os.WriteFile(e.logPath(), b, 0o600)
		mustTamper(t, e, "MAC mismatch")
	})
	t.Run("wrong key", func(t *testing.T) {
		e := setup(t)
		e.keys, _ = GenerateKeys()
		mustTamper(t, e, "")
	})
	t.Run("partial tail record", func(t *testing.T) {
		e := setup(t)
		f, _ := os.OpenFile(e.logPath(), os.O_APPEND|os.O_WRONLY, 0)
		f.WriteString(`{"v":1,"seq":7`)
		f.Close()
		mustTamper(t, e, "partial record")
	})
}

func TestTruncationAndCheckpoint(t *testing.T) {
	t.Run("tail removed below the checkpoint is detected", func(t *testing.T) {
		e := newEnv(t)
		l := e.open()
		appendN(t, l, 6)
		l.Close() // checkpoint = seq 6
		ls := e.lines()
		e.writeLines(ls[:3])
		mustTamper(t, e, "log truncated")
	})
	t.Run("tail removed after the last checkpoint is NOT detectable but is reported", func(t *testing.T) {
		e := newEnv(t)
		l := e.open(func(c *Config) { c.CheckpointEvery = 1000 })
		appendN(t, l, 6)
		// لا Close: آخر نقطة تحقق عند seq 1 فقط
		ls := e.lines()
		e.writeLines(ls[:4]) // حذف آخر سجلين
		res, err := e.verify()
		if err != nil {
			t.Fatalf("truncation after the checkpoint cannot be detected by design, got %v", err)
		}
		if res.CheckpointSeq != 1 || res.UnanchoredRecords != 3 {
			t.Fatalf("res=%+v: the unanchored window must be reported", res)
		}
		l.Close()
	})
	t.Run("checkpoint missing", func(t *testing.T) {
		e := newEnv(t)
		l := e.open()
		appendN(t, l, 2)
		l.Close()
		os.Remove(e.cp)
		mustTamper(t, e, "checkpoint file missing")
	})
	t.Run("checkpoint altered", func(t *testing.T) {
		e := newEnv(t)
		l := e.open()
		appendN(t, l, 4)
		l.Close()
		b, _ := os.ReadFile(e.cp)
		os.WriteFile(e.cp, bytes.Replace(b, []byte(`"seq":4`), []byte(`"seq":2`), 1), 0o600)
		mustTamper(t, e, "checkpoint MAC invalid")
	})
	t.Run("approval decisions force a checkpoint", func(t *testing.T) {
		e := newEnv(t)
		l := e.open(func(c *Config) { c.CheckpointEvery = 1000 })
		appendN(t, l, 3)
		if _, err := l.Append(fill(Field{Ref: 1, Sensitivity: SensitivitySensitive, Value: "x"})); err != nil {
			t.Fatal(err)
		}
		res, err := e.verify()
		if err != nil || res.CheckpointSeq != 4 || res.UnanchoredRecords != 0 {
			t.Fatalf("res=%+v err=%v", res, err)
		}
		l.Close()
	})
	t.Run("checkpoint stays outside the log directory", func(t *testing.T) {
		e := newEnv(t)
		e.cp = filepath.Join(e.dir, "cp")
		if _, err := Open(Config{Dir: e.dir, CheckpointPath: e.cp, Keys: e.keys}); !errors.Is(err, ErrPaths) {
			t.Fatalf("err = %v", err)
		}
		e2 := newEnv(t)
		if _, err := Open(Config{Dir: e2.dir, CheckpointPath: e2.cp, Keys: e2.keys, KeysPath: filepath.Join(e2.dir, "keys.json")}); !errors.Is(err, ErrPaths) {
			t.Fatalf("keys inside dir: err = %v", err)
		}
	})
}

func TestRotationKeepsChainAcrossSegments(t *testing.T) {
	e := newEnv(t)
	l := e.open(func(c *Config) { c.MaxFileBytes = 1200 })
	appendN(t, l, 20)
	l.Close()
	segs, _ := segments(e.dir)
	if len(segs) < 3 {
		t.Fatalf("expected several segments, got %d", len(segs))
	}
	res, err := e.verify()
	if err != nil || res.Files != len(segs) || !res.CheckpointMatched {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if res.Records <= 20 {
		t.Fatalf("rotate records must be part of the chain: %d", res.Records)
	}
	rotates := 0
	for _, s := range segs {
		b, _ := os.ReadFile(s)
		rotates += bytes.Count(b, []byte(`"action":"rotate"`))
	}
	if rotates != len(segs)-1 {
		t.Fatalf("rotate records = %d, segments = %d", rotates, len(segs))
	}
	// إعادة الفتح بعد التدوير تكمل السلسلة
	l = e.open(func(c *Config) { c.MaxFileBytes = 1200 })
	appendN(t, l, 2)
	l.Close()
	if _, err := e.verify(); err != nil {
		t.Fatal(err)
	}
	// فقدان شريحة وسطى
	os.Remove(filepath.Join(e.dir, "audit.log.2"))
	mustTamper(t, e, "missing rotated segment")
}

func TestReopenWithEmptyCurrentFileAfterRotation(t *testing.T) {
	e := newEnv(t)
	l := e.open(func(c *Config) { c.MaxFileBytes = 700 })
	appendN(t, l, 6)
	l.Close()
	os.Truncate(e.logPath(), 0) // الملف الحالي فارغ؛ الاستمرار يجب أن يأتي من آخر شريحة مدوّرة
	l = e.open()
	if _, err := l.Append(click(99)); err != nil {
		t.Fatal(err)
	}
	l.Close()
	if _, err := e.verify(); err != nil {
		t.Fatalf("verify after reopen: %v", err)
	}
}

func TestWrongKeyAtOpen(t *testing.T) {
	e := newEnv(t)
	l := e.open()
	appendN(t, l, 2)
	l.Close()
	e.keys, _ = GenerateKeys()
	if _, err := Open(Config{Dir: e.dir, CheckpointPath: e.cp, Keys: e.keys}); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("err = %v", err)
	}
}

func TestCorruptTailAtOpen(t *testing.T) {
	e := newEnv(t)
	l := e.open()
	appendN(t, l, 2)
	l.Close()
	f, _ := os.OpenFile(e.logPath(), os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"v":1,"seq":3,"ts"`)
	f.Close()
	if _, err := Open(Config{Dir: e.dir, CheckpointPath: e.cp, Keys: e.keys}); !errors.Is(err, ErrCorruptTail) {
		t.Fatalf("err = %v", err)
	}
}

func TestSecondOpenIsLocked(t *testing.T) {
	e := newEnv(t)
	l := e.open()
	defer l.Close()
	if _, err := Open(Config{Dir: e.dir, CheckpointPath: e.cp, Keys: e.keys}); !errors.Is(err, ErrLocked) {
		t.Fatalf("err = %v", err)
	}
}

// ---------- الحقول الحساسة والقيم ----------

func TestNoValuesOrLengthsInLogOrCheckpoint(t *testing.T) {
	e := newEnv(t)
	l := e.open()
	secrets := []string{"123456", "hunter2-super-secret", "4111111111111111", "unknown-field-value"}
	_, err := l.Append(fill(
		Field{Ref: 3, Sensitivity: SensitivitySensitive, Value: secrets[0]},    // OTP
		Field{Ref: 4, Sensitivity: SensitivitySensitive, Value: secrets[1]},    // password
		Field{Ref: 5, Sensitivity: SensitivitySensitive, Value: secrets[2]},    // cc
		Field{Ref: 6, Sensitivity: SensitivityUnknown, Value: secrets[3]},      // غير معروف = حساس
		Field{Ref: 7, Sensitivity: SensitivityNotSensitive, Value: "Ahmad-42"}, // عادي
	))
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	var all []byte
	filepath.Walk(e.dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			b, _ := os.ReadFile(p)
			all = append(all, b...)
		}
		return nil
	})
	cpb, _ := os.ReadFile(e.cp)
	all = append(all, cpb...)
	for _, s := range append(secrets, "Ahmad-42") {
		if bytes.Contains(all, []byte(s)) {
			t.Errorf("value %q leaked into the audit files", s)
		}
		sum := sha256.Sum256([]byte(s))
		if bytes.Contains(all, []byte(hex.EncodeToString(sum[:]))) {
			t.Errorf("plain SHA-256 of %q found in the audit files", s)
		}
	}
	var r Record
	json.Unmarshal([]byte(e.lines()[0]), &r)
	if len(r.ValueTags) != 5 {
		t.Fatalf("value tags = %+v", r.ValueTags)
	}
	for i := 0; i < 4; i++ {
		vt := r.ValueTags[i]
		if !vt.Redacted || vt.Tag != "" || vt.KID != "" {
			t.Errorf("field %d must be redacted without any tag: %+v", vt.Ref, vt)
		}
	}
	if vt := r.ValueTags[4]; vt.Redacted || len(vt.Tag) != 64 || vt.KID != e.keys.KID {
		t.Errorf("non-sensitive field must carry a tag: %+v", vt)
	}
	if _, err := e.verify(); err != nil {
		t.Fatal(err)
	}
}

func TestSensitiveRecordsDoNotRevealLength(t *testing.T) {
	short, long := newEnv(t), newEnv(t)
	long.keys = short.keys // نفس المفاتيح ليتطابق كل شيء عدا القيمة
	for _, c := range []struct {
		e *env
		v string
	}{{short, "12"}, {long, "this-is-a-very-long-secret-value-0123456789-abcdefghij"}} {
		c.e.now = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
		l := c.e.open()
		if _, err := l.Append(fill(Field{Ref: 9, Sensitivity: SensitivitySensitive, Value: c.v})); err != nil {
			t.Fatal(err)
		}
		l.Close()
	}
	a, _ := os.ReadFile(short.logPath())
	b, _ := os.ReadFile(long.logPath())
	if !bytes.Equal(a, b) {
		t.Fatalf("records for a 2-char and a 55-char sensitive value differ:\n%s\n%s", a, b)
	}
}

func TestValueTagProperties(t *testing.T) {
	e := newEnv(t)
	tag := func(k Keys, sess, fp, v string) string { return k.valueTag(sess, fp, v) }
	base := tag(e.keys, "s1", "fp", "alice")
	if base != tag(e.keys, "s1", "fp", "alice") {
		t.Error("tag must be deterministic")
	}
	if base == tag(e.keys, "s2", "fp", "alice") {
		t.Error("tag must not link equal values across sessions")
	}
	if base == tag(e.keys, "s1", "fp2", "alice") {
		t.Error("tag must depend on the field fingerprint")
	}
	other, _ := GenerateKeys()
	if base == tag(other, "s1", "fp", "alice") {
		t.Error("tag must depend on k_value")
	}
	// ترميز بطول مسبق: لا تصادم عند إزاحة الحدود
	if tag(e.keys, "ab", "c", "v") == tag(e.keys, "a", "bc", "v") {
		t.Error("ambiguous concatenation")
	}
	sum := sha256.Sum256([]byte("alice"))
	if base == hex.EncodeToString(sum[:]) {
		t.Error("tag must not equal the unkeyed hash")
	}
	// استقلال المفتاحين: تغيير k_chain لا يغيّر الوسم، وتغيير k_value لا يغيّر MAC السلسلة
	k2 := e.keys
	k2.Chain = bytes.Repeat([]byte{7}, 32)
	if base != tag(k2, "s1", "fp", "alice") {
		t.Error("value tag must not depend on k_chain")
	}
	k3 := e.keys
	k3.Value = bytes.Repeat([]byte{9}, 32)
	if e.keys.chainMAC("p", []byte("c")) != k3.chainMAC("p", []byte("c")) {
		t.Error("chain MAC must not depend on k_value")
	}
}

func TestEntryValidation(t *testing.T) {
	e := newEnv(t)
	l := e.open()
	defer l.Close()
	bad := []Entry{
		{Action: "", Outcome: OutcomeConfirmed},
		{Action: "click", Outcome: "free text with a secret"},
		{Action: "click", Outcome: ""},
		{Action: "click", Outcome: OutcomeConfirmed, Decision: "maybe"},
		{Action: "click", Outcome: OutcomeConfirmed, Fields: []Field{{Ref: 1, Value: "x"}}},
	}
	for i, b := range bad {
		if _, err := l.Append(b); !errors.Is(err, ErrInvalidEntry) {
			t.Errorf("entry %d: err = %v", i, err)
		}
	}
	// الإدخال غير الصالح لا يعطّل المسجِّل
	if _, err := l.Append(click(0)); err != nil {
		t.Fatalf("logger must stay usable after a rejected entry: %v", err)
	}
}

func TestIntentIsSanitizedTruncatedAndMarked(t *testing.T) {
	e := newEnv(t)
	l := e.open()
	en := click(0)
	en.Intent = "ok\u202Etxt.exe\u0007" + strings.Repeat("ع", 500)
	r, err := l.Append(en)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if strings.ContainsRune(r.Intent, 0x202E) || strings.ContainsRune(r.Intent, 7) {
		t.Errorf("intent not sanitized: %q", r.Intent)
	}
	if n := len([]rune(r.Intent)); n != maxIntentRunes {
		t.Errorf("intent runes = %d, want %d", n, maxIntentRunes)
	}
	if r.IntentSource != "agent-claimed-unverified" {
		t.Errorf("intent source = %q", r.IntentSource)
	}
	b, _ := os.ReadFile(e.logPath())
	if bytes.ContainsRune(b, 0x202E) {
		t.Error("U+202E written to disk")
	}
}

func TestWriteFailureBreaksLoggerFailClosed(t *testing.T) {
	e := newEnv(t)
	l := e.open()
	appendN(t, l, 1)
	l.f.Close() // يحاكي فشل القرص
	if _, err := l.Append(click(1)); !errors.Is(err, ErrBroken) {
		t.Fatalf("err = %v", err)
	}
	if _, err := l.Append(click(2)); !errors.Is(err, ErrBroken) {
		t.Fatalf("a broken logger must keep refusing: %v", err)
	}
	l.Close()
}

func TestConcurrentAppendsKeepASingleChain(t *testing.T) {
	e := newEnv(t)
	l := e.open(func(c *Config) { c.MaxFileBytes = 6000 })
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				if _, err := l.Append(click(g*100 + i)); err != nil {
					t.Error(err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	l.Close()
	res, err := e.verify()
	if err != nil || res.Records < 200 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestFilesAndDirectoryPermissions(t *testing.T) {
	e := newEnv(t)
	l := e.open()
	appendN(t, l, 1)
	l.Close()
	st, _ := os.Stat(e.dir)
	if st.Mode().Perm() != 0o700 {
		t.Errorf("dir mode = %v", st.Mode().Perm())
	}
	for _, p := range []string{e.logPath(), e.cp} {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %v", p, st.Mode().Perm())
		}
	}
}

func TestKeyFiles(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "k", "audit.keys")
	k1, err := LoadOrCreateKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0o600 {
		t.Errorf("key file mode = %v", st.Mode().Perm())
	}
	k2, err := LoadOrCreateKeys(path)
	if err != nil || k2.KID != k1.KID || !bytes.Equal(k2.Chain, k1.Chain) || !bytes.Equal(k2.Value, k1.Value) {
		t.Fatalf("reload mismatch: %v", err)
	}
	if bytes.Equal(k1.Chain, k1.Value) {
		t.Fatal("k_chain and k_value must be independent")
	}
	os.Chmod(path, 0o644)
	if _, err := LoadKeys(path); !errors.Is(err, ErrKeyPermissions) {
		t.Fatalf("err = %v", err)
	}
	os.Chmod(path, 0o600)
	if err := SaveKeys(path, k1); err == nil {
		t.Fatal("SaveKeys must not overwrite an existing key file")
	}
	same := k1
	same.Value = k1.Chain
	if err := same.validate(); !errors.Is(err, ErrKeyInvalid) {
		t.Fatalf("identical keys must be rejected: %v", err)
	}
	os.WriteFile(path, []byte("{bad"), 0o600)
	if _, err := LoadKeys(path); !errors.Is(err, ErrKeyInvalid) {
		t.Fatalf("err = %v", err)
	}
}
