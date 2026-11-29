// Package audit implements the tamper-evident audit.log of docs/design.md §8.7:
// JSONL records chained with HMAC-SHA256 (k_chain), an external checkpoint
// file, and per-field fill-value tags under an independent key (k_value).
// Field values, and anything that reveals their length, are never recorded.
package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Errors.
var (
	ErrCorruptTail  = errors.New("audit: log tail is corrupt (partial or undecodable last record)")
	ErrWrongKey     = errors.New("audit: keys do not match the existing log")
	ErrBroken       = errors.New("audit: logger is broken after a write failure; actions that need auditing must fail closed")
	ErrLocked       = errors.New("audit: log directory is locked by another process")
	ErrInvalidEntry = errors.New("audit: invalid entry")
	ErrRecordSize   = errors.New("audit: record exceeds size limit")
	ErrPaths        = errors.New("audit: checkpoint and keys must live outside the log directory")
)

const (
	// SchemaVersion is the record schema version.
	SchemaVersion = 1
	// GenesisMAC is the prev_mac of the first record.
	GenesisMAC = "0000000000000000000000000000000000000000000000000000000000000000"

	maxRecordBytes = 64 << 10
	maxIntentRunes = 200
	logName        = "audit.log"
	lockName       = "audit.lock"
)

// Decision is the policy decision (design §6.5).
type Decision string

// Decisions.
const (
	DecisionAllow    Decision = "allow"
	DecisionApproval Decision = "approval"
	DecisionDeny     Decision = "deny"
)

// Outcome values besides error codes.
const (
	OutcomeConfirmed = "CONFIRMED"
	OutcomeUnknown   = "UNKNOWN_OUTCOME"
)

var validOutcomes = map[string]bool{
	OutcomeConfirmed: true, OutcomeUnknown: true,
	"STALE_REF": true, "SESSION_DEAD": true, "POLICY_DENIED": true, "APPROVAL_REQUIRED": true,
	"APPROVAL_STALE": true, "SSRF_BLOCKED": true, "NAV_TIMEOUT": true, "SNAPSHOT_TRUNCATED": true,
	"NOT_INTERACTABLE": true,
}

// Sensitivity classifies a filled field. Unknown is treated as Sensitive
// (design §6.5 المعيار 1: عدم اليقين يعني حساساً).
type Sensitivity int

// Sensitivities.
const (
	SensitivityUnknown Sensitivity = iota
	SensitivityNotSensitive
	SensitivitySensitive
)

// Field is one filled field. Value is used only to derive the tag of a
// non-sensitive field and is never stored or serialized.
type Field struct {
	Ref         int
	Sensitivity Sensitivity
	Value       string `json:"-"`
}

// Entry is the input to Append.
type Entry struct {
	SessionID    string
	TargetID     string
	SnapshotID   string
	Action       string
	Ref          int // 0 = none
	Fingerprint  string
	URL          string // reduced to its origin before writing
	Intent       string // agent-claimed; sanitized and truncated
	Decision     Decision
	ApprovalID   string
	ApproverKind string
	Outcome      string
	Fields       []Field // only for fill / fill_form
}

// ValueTag is the per-field audit output. A sensitive (or unknown) field has
// Redacted=true and no tag, so nothing derived from the value or its length is stored.
type ValueTag struct {
	Ref      int    `json:"ref"`
	KID      string `json:"kid,omitempty"`
	Tag      string `json:"tag,omitempty"`
	Redacted bool   `json:"redacted,omitempty"`
}

// Record is one line of audit.log. Field order is the canonical order.
type Record struct {
	V            int        `json:"v"`
	Seq          uint64     `json:"seq"`
	TS           string     `json:"ts"`
	SessionID    string     `json:"session_id,omitempty"`
	TargetID     string     `json:"target_id,omitempty"`
	SnapshotID   string     `json:"snapshot_id,omitempty"`
	Action       string     `json:"action"`
	Ref          int        `json:"ref,omitempty"`
	Fingerprint  string     `json:"fingerprint,omitempty"`
	Origin       string     `json:"origin,omitempty"`
	Intent       string     `json:"intent,omitempty"`
	IntentSource string     `json:"intent_source,omitempty"`
	Decision     Decision   `json:"decision,omitempty"`
	ApprovalID   string     `json:"approval_id,omitempty"`
	ApproverKind string     `json:"approver_kind,omitempty"`
	Outcome      string     `json:"outcome"`
	ValueTags    []ValueTag `json:"value_tags,omitempty"`
	PrevMAC      string     `json:"prev_mac"`
	MAC          string     `json:"mac"`
}

func (r Record) canonical() []byte {
	r.MAC = ""
	b, _ := json.Marshal(r)
	return b
}

// Config configures Open.
type Config struct {
	// Dir holds audit.log and its rotated segments (created 0700).
	Dir string
	// CheckpointPath is the external checkpoint file; it must be outside Dir.
	CheckpointPath string
	Keys           Keys
	// KeysPath, when set, is checked to be outside Dir.
	KeysPath string
	// MaxFileBytes triggers rotation. Default 8 MiB.
	MaxFileBytes int64
	// CheckpointEvery writes a checkpoint every N records (and always for the
	// first record, approval decisions and rotation). Default 16.
	CheckpointEvery int
	Now             func() time.Time
}

// Logger appends records. It is safe for concurrent use.
type Logger struct {
	cfg Config

	mu      sync.Mutex
	f       *os.File
	size    int64
	lastSeq uint64
	lastMAC string
	broken  error
	unlock  func()
	sinceCP int
}

func within(dir, path string) bool {
	d, err1 := filepath.Abs(dir)
	p, err2 := filepath.Abs(path)
	if err1 != nil || err2 != nil {
		return true
	}
	rel, err := filepath.Rel(d, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// Open opens (creating if needed) the log and continues its chain.
func Open(cfg Config) (*Logger, error) {
	if err := cfg.Keys.validate(); err != nil {
		return nil, err
	}
	if cfg.Dir == "" || cfg.CheckpointPath == "" {
		return nil, fmt.Errorf("%w: Dir and CheckpointPath are required", ErrInvalidEntry)
	}
	if within(cfg.Dir, cfg.CheckpointPath) || (cfg.KeysPath != "" && within(cfg.Dir, cfg.KeysPath)) {
		return nil, ErrPaths
	}
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = 8 << 20
	}
	if cfg.CheckpointEvery <= 0 {
		cfg.CheckpointEvery = 16
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, err
	}
	if err := checkDirPerm(cfg.Dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(cfg.CheckpointPath), 0o700); err != nil {
		return nil, err
	}
	if err := checkDirPerm(filepath.Dir(cfg.CheckpointPath)); err != nil {
		return nil, err
	}
	if cfg.KeysPath != "" {
		if _, err := os.Stat(filepath.Dir(cfg.KeysPath)); err == nil {
			if err := checkDirPerm(filepath.Dir(cfg.KeysPath)); err != nil {
				return nil, err
			}
		}
	}
	unlock, err := lockDir(filepath.Join(cfg.Dir, lockName))
	if err != nil {
		return nil, err
	}
	l := &Logger{cfg: cfg, unlock: unlock, lastMAC: GenesisMAC}
	if err := l.recover(); err != nil {
		unlock()
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(cfg.Dir, logName), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		unlock()
		return nil, err
	}
	st, _ := f.Stat()
	l.f, l.size = f, st.Size()
	return l, nil
}

// segments lists rotated segments (audit.log.N, ascending) followed by audit.log if present.
func segments(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	type seg struct {
		n    int
		path string
	}
	var rot []seg
	cur := ""
	for _, e := range ents {
		name := e.Name()
		switch {
		case name == logName:
			cur = filepath.Join(dir, name)
		case strings.HasPrefix(name, logName+"."):
			if n, err := strconv.Atoi(strings.TrimPrefix(name, logName+".")); err == nil && n > 0 {
				rot = append(rot, seg{n, filepath.Join(dir, name)})
			}
		}
	}
	sort.Slice(rot, func(i, j int) bool { return rot[i].n < rot[j].n })
	var out []string
	for _, s := range rot {
		out = append(out, s.path)
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out, nil
}

// lastLine returns the last complete line of a file (reading only its tail).
func lastLine(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() == 0 {
		return nil, nil
	}
	n := int64(maxRecordBytes + 2)
	if n > st.Size() {
		n = st.Size()
	}
	buf := make([]byte, n)
	if _, err := f.ReadAt(buf, st.Size()-n); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if buf[len(buf)-1] != '\n' {
		return nil, ErrCorruptTail
	}
	buf = buf[:len(buf)-1]
	if i := bytes.LastIndexByte(buf, '\n'); i >= 0 {
		buf = buf[i+1:]
	} else if st.Size() > n {
		return nil, ErrCorruptTail
	}
	return buf, nil
}

func (l *Logger) recover() error {
	segs, err := segments(l.cfg.Dir)
	if err != nil {
		return err
	}
	for i := len(segs) - 1; i >= 0; i-- {
		line, err := lastLine(segs[i])
		if err != nil {
			return err
		}
		if line == nil {
			continue // ملف فارغ (بعد تدوير مثلاً)؛ ننظر في السابق
		}
		var r Record
		if err := json.Unmarshal(line, &r); err != nil {
			return fmt.Errorf("%w: %v", ErrCorruptTail, err)
		}
		if l.cfg.Keys.chainMAC(r.PrevMAC, r.canonical()) != r.MAC {
			return ErrWrongKey
		}
		l.lastSeq, l.lastMAC = r.Seq, r.MAC
		return nil
	}
	return nil
}

func sanitizeIntent(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		switch {
		case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x061C:
			continue
		case unicode.IsControl(r):
			r = ' '
		}
		if n >= maxIntentRunes {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func originOf(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "invalid"
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func (l *Logger) build(e Entry) (Record, error) {
	if e.Action == "" {
		return Record{}, fmt.Errorf("%w: action required", ErrInvalidEntry)
	}
	if e.Decision != "" && e.Decision != DecisionAllow && e.Decision != DecisionApproval && e.Decision != DecisionDeny {
		return Record{}, fmt.Errorf("%w: decision %q", ErrInvalidEntry, e.Decision)
	}
	if !validOutcomes[e.Outcome] {
		return Record{}, fmt.Errorf("%w: outcome %q must be CONFIRMED, UNKNOWN_OUTCOME or an error code", ErrInvalidEntry, e.Outcome)
	}
	if len(e.Fields) > 0 && e.Action != "fill" && e.Action != "fill_form" {
		return Record{}, fmt.Errorf("%w: fields are only allowed for fill/fill_form", ErrInvalidEntry)
	}
	r := Record{
		V: SchemaVersion, TS: l.cfg.Now().UTC().Format(time.RFC3339Nano),
		SessionID: e.SessionID, TargetID: e.TargetID, SnapshotID: e.SnapshotID, Action: e.Action,
		Ref: e.Ref, Fingerprint: e.Fingerprint, Origin: originOf(e.URL),
		Decision: e.Decision, ApprovalID: e.ApprovalID, ApproverKind: e.ApproverKind, Outcome: e.Outcome,
	}
	if in := sanitizeIntent(e.Intent); in != "" {
		r.Intent, r.IntentSource = in, "agent-claimed-unverified"
	}
	for _, f := range e.Fields {
		if f.Sensitivity == SensitivityNotSensitive {
			r.ValueTags = append(r.ValueTags, ValueTag{Ref: f.Ref, KID: l.cfg.Keys.KID, Tag: l.cfg.Keys.valueTag(e.SessionID, e.Fingerprint, f.Ref, f.Value)})
		} else { // حساس أو غير معروف: لا وسم ولا أي مشتق من القيمة أو طولها
			r.ValueTags = append(r.ValueTags, ValueTag{Ref: f.Ref, Redacted: true})
		}
	}
	return r, nil
}

// Append writes one record. On any I/O failure the logger becomes broken and
// every later Append returns ErrBroken, so callers fail closed.
func (l *Logger) Append(e Entry) (Record, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.broken != nil {
		return Record{}, fmt.Errorf("%w: %v", ErrBroken, l.broken)
	}
	r, err := l.build(e)
	if err != nil {
		return Record{}, err
	}
	// تدوير قبل الكتابة إن لزم
	est := int64(512 + len(r.Intent) + 120*len(r.ValueTags))
	if l.size > 0 && l.size+est > l.cfg.MaxFileBytes {
		if err := l.rotate(); err != nil {
			return Record{}, l.fail(err)
		}
	}
	if err := l.write(&r); err != nil {
		return Record{}, l.fail(err)
	}
	l.sinceCP++
	if r.Seq == 1 || r.Decision == DecisionApproval || l.sinceCP >= l.cfg.CheckpointEvery {
		if err := l.checkpoint(); err != nil {
			return r, l.fail(err)
		}
	}
	return r, nil
}

func (l *Logger) fail(err error) error {
	l.broken = err
	return fmt.Errorf("%w: %v", ErrBroken, err)
}

func (l *Logger) write(r *Record) error {
	r.Seq = l.lastSeq + 1
	r.PrevMAC = l.lastMAC
	r.MAC = l.cfg.Keys.chainMAC(r.PrevMAC, r.canonical())
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(line) > maxRecordBytes {
		return ErrRecordSize
	}
	line = append(line, '\n')
	if _, err := l.f.Write(line); err != nil {
		return err
	}
	if err := l.f.Sync(); err != nil {
		return err
	}
	l.size += int64(len(line))
	l.lastSeq, l.lastMAC = r.Seq, r.MAC
	return nil
}

func (l *Logger) rotate() error {
	rec := Record{V: SchemaVersion, TS: l.cfg.Now().UTC().Format(time.RFC3339Nano), Action: "rotate", Outcome: OutcomeConfirmed}
	if err := l.write(&rec); err != nil {
		return err
	}
	if err := l.checkpoint(); err != nil {
		return err
	}
	if err := l.f.Close(); err != nil {
		return err
	}
	segs, err := segments(l.cfg.Dir)
	if err != nil {
		return err
	}
	next := 1
	for _, s := range segs {
		if n, err := strconv.Atoi(strings.TrimPrefix(filepath.Base(s), logName+".")); err == nil && n >= next {
			next = n + 1
		}
	}
	cur := filepath.Join(l.cfg.Dir, logName)
	if err := os.Rename(cur, fmt.Sprintf("%s.%d", cur, next)); err != nil {
		return err
	}
	f, err := os.OpenFile(cur, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	l.f, l.size = f, 0
	return nil
}

type checkpointFile struct {
	V   int    `json:"v"`
	KID string `json:"kid"`
	Seq uint64 `json:"seq"`
	MAC string `json:"mac"`
	TS  string `json:"ts"`
	CMA string `json:"cmac"`
}

// checkpoint stores the chain head outside the log directory (atomic replace, mode 0600).
func (l *Logger) checkpoint() error {
	ts := l.cfg.Now().UTC().Format(time.RFC3339Nano)
	cp := checkpointFile{V: 1, KID: l.cfg.Keys.KID, Seq: l.lastSeq, MAC: l.lastMAC, TS: ts}
	cp.CMA = l.cfg.Keys.checkpointMAC(cp.KID, cp.Seq, cp.MAC, cp.TS)
	b, _ := json.Marshal(cp)
	dir := filepath.Dir(l.cfg.CheckpointPath)
	f, err := os.CreateTemp(dir, "."+filepath.Base(l.cfg.CheckpointPath)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmp)
		}
	}()
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, l.cfg.CheckpointPath); err != nil {
		return err
	}
	cleanup = false
	if err := syncDir(dir); err != nil {
		return err
	}
	l.sinceCP = 0
	return nil
}

// Close writes a final checkpoint and releases the directory lock.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	var err error
	if l.broken == nil && l.lastSeq > 0 {
		err = l.checkpoint()
	}
	if l.f != nil {
		if cerr := l.f.Close(); err == nil {
			err = cerr
		}
		l.f = nil
	}
	if l.unlock != nil {
		l.unlock()
		l.unlock = nil
	}
	return err
}

// scanLines reads complete lines; the final element flags a missing trailing newline.
func scanLines(path string, fn func(line []byte, partial bool) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 1<<16)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			partial := line[len(line)-1] != '\n'
			if !partial {
				line = line[:len(line)-1]
			}
			if ferr := fn(line, partial); ferr != nil {
				return ferr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}
