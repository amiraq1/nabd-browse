package audit

import (
	"bytes"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// IntegrityError lists every problem found by Verify.
type IntegrityError struct{ Problems []string }

func (e *IntegrityError) Error() string {
	return fmt.Sprintf("audit: integrity check failed (%d problems): %s", len(e.Problems), strings.Join(e.Problems, "; "))
}

// Result summarizes a verification.
type Result struct {
	Files             int
	Records           int
	LastSeq           uint64
	LastMAC           string
	CheckpointSeq     uint64
	CheckpointMatched bool
	// UnanchoredRecords counts records after the last checkpoint. Truncation
	// of exactly these records cannot be detected (design §8.7: حدود الضمان).
	UnanchoredRecords uint64
}

// Verify recomputes the whole chain (all segments, in order) and compares
// the head with the external checkpoint. A non-nil error of type
// *IntegrityError means tampering, truncation, a wrong key or a missing
// checkpoint; other errors are I/O failures.
func Verify(dir, checkpointPath string, keys Keys) (Result, error) {
	var res Result
	if err := keys.validate(); err != nil {
		return res, err
	}
	var problems []string
	bad := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }

	segs, err := segments(dir)
	if err != nil {
		return res, err
	}
	if len(segs) == 0 {
		return res, errors.New("audit: no log found")
	}
	// الشرائح المدوّرة يجب أن تكون 1..N متصلة
	rotated := 0
	for _, s := range segs {
		if strings.HasPrefix(filepath.Base(s), logName+".") {
			n, _ := strconv.Atoi(strings.TrimPrefix(filepath.Base(s), logName+"."))
			rotated++
			if n != rotated {
				bad("missing rotated segment: expected %s.%d, found %s", logName, rotated, filepath.Base(s))
				rotated = n
			}
		}
	}
	res.Files = len(segs)
	prevMAC := GenesisMAC
	var prevSeq uint64
	macAt := map[uint64]string{}
	for si, path := range segs {
		last := si == len(segs)-1
		name := filepath.Base(path)
		line := 0
		err := scanLines(path, func(raw []byte, partial bool) error {
			line++
			where := fmt.Sprintf("%s:%d", name, line)
			if partial {
				bad("%s: partial record (no trailing newline)", where)
				return nil
			}
			var r Record
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&r); err != nil {
				bad("%s: undecodable record: %v", where, err)
				return nil
			}
			if again, _ := json.Marshal(r); !bytes.Equal(again, raw) {
				bad("%s: record bytes are not canonical (modified)", where)
			}
			if r.V != SchemaVersion {
				bad("%s: unsupported schema version %d", where, r.V)
			}
			if r.Seq != prevSeq+1 {
				bad("%s: sequence gap or reorder: got %d after %d", where, r.Seq, prevSeq)
			}
			if r.PrevMAC != prevMAC {
				bad("%s: prev_mac does not link to the previous record", where)
			}
			want := keys.chainMAC(r.PrevMAC, r.canonical())
			got, err1 := hex.DecodeString(r.MAC)
			exp, _ := hex.DecodeString(want)
			if err1 != nil || !hmac.Equal(got, exp) {
				bad("%s: MAC mismatch (record altered or wrong key)", where)
			}
			for _, vt := range r.ValueTags {
				if vt.Redacted && (vt.Tag != "" || vt.KID != "") {
					bad("%s: redacted field carries a tag", where)
				}
				if !vt.Redacted && (len(vt.Tag) != 64 || vt.KID == "") {
					bad("%s: malformed value tag", where)
				}
			}
			macAt[r.Seq] = r.MAC
			prevMAC, prevSeq = r.MAC, r.Seq
			res.Records++
			return nil
		})
		if err != nil {
			return res, err
		}
		_ = last
	}
	res.LastSeq, res.LastMAC = prevSeq, prevMAC

	cpb, err := os.ReadFile(checkpointPath)
	switch {
	case errors.Is(err, os.ErrNotExist):
		bad("checkpoint file missing: the log tail is not anchored")
	case err != nil:
		return res, err
	default:
		var cp checkpointFile
		if err := json.Unmarshal(cpb, &cp); err != nil {
			bad("checkpoint undecodable: %v", err)
			break
		}
		want := keys.checkpointMAC(cp.KID, cp.Seq, cp.MAC, cp.TS)
		got, e1 := hex.DecodeString(cp.CMA)
		exp, _ := hex.DecodeString(want)
		if e1 != nil || !hmac.Equal(got, exp) {
			bad("checkpoint MAC invalid (checkpoint altered or wrong key)")
			break
		}
		if cp.KID != keys.KID {
			bad("checkpoint was written under a different key id")
		}
		res.CheckpointSeq = cp.Seq
		switch {
		case cp.Seq > prevSeq:
			bad("log truncated: checkpoint covers seq %d but the log ends at seq %d", cp.Seq, prevSeq)
		case macAt[cp.Seq] != cp.MAC:
			bad("checkpoint head does not match the record at seq %d", cp.Seq)
		default:
			res.CheckpointMatched = true
			res.UnanchoredRecords = prevSeq - cp.Seq
		}
	}
	if len(problems) > 0 {
		return res, &IntegrityError{Problems: problems}
	}
	return res, nil
}
