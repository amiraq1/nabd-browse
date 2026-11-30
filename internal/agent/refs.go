package agent

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sync"

	"github.com/amiraq1/nabd-browse/internal/safety"
)

// RefEntry binds one numeric reference to its exact snapshot and live element identity.
type RefEntry struct {
	SessionID           string
	TargetID            string
	SnapshotID          string
	Ref                 int
	BackendNodeID       int64
	Fingerprint         string
	Role                string
	Name                string
	FrameID             string
	DOMTag              string
	InputType           string
	Autocomplete        string
	FormActionOrigin    string
	OwnFormAction       bool
	InheritedFormAction bool
	FormBackendNodeID   int64
	ContainerContext    string
	Sensitive           bool
}

// ComputeFingerprint derives a deterministic SHA-256 fingerprint from semantic
// and structural node attributes (docs/design.md §6.4 item 4), including
// autocomplete and IsSensitiveDOM status (F-07).
func ComputeFingerprint(role, name, frameID, domTag, domType, autocomplete, formActionOrigin, containerContext string, sensitiveDOM bool) string {
	h := sha256.New()
	h.Write([]byte("nbrowse/fp/v2\x00"))
	sensStr := "0"
	if sensitiveDOM {
		sensStr = "1"
	}
	for _, part := range []string{role, name, frameID, domTag, domType, autocomplete, formActionOrigin, containerContext, sensStr} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(part)))
		h.Write(n[:])
		h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// RefRegistry holds the latest snapshot's reference map per target.
// No name-based search or auto-rebind is provided (§6.4, §7.2).
type RefRegistry struct {
	mu     sync.Mutex
	latest map[string]snapshotRefs // targetID -> latest snapshot refs
}

type snapshotRefs struct {
	sessionID  string
	snapshotID string
	generation uint64
	byRef      map[int]RefEntry
}

// NewRefRegistry returns an empty RefRegistry.
func NewRefRegistry() *RefRegistry {
	return &RefRegistry{latest: map[string]snapshotRefs{}}
}

// Put replaces the stored refs for targetID, invalidating all prior snapshots (§6.4 item 5).
func (r *RefRegistry) Put(sessionID, targetID, snapshotID string, generation uint64, entries []RefEntry) {
	m := make(map[int]RefEntry, len(entries))
	for _, e := range entries {
		m[e.Ref] = e
	}
	r.mu.Lock()
	r.latest[targetID] = snapshotRefs{
		sessionID:  sessionID,
		snapshotID: snapshotID,
		generation: generation,
		byRef:      m,
	}
	r.mu.Unlock()
}

// ResolveSnapshot validates that snapshotID matches the latest snapshot for
// (sessionID, targetID) and currentGeneration without requiring a positive ref.
func (r *RefRegistry) ResolveSnapshot(sessionID, targetID, snapshotID string, currentGeneration uint64) error {
	if snapshotID == "" {
		return staleRefError("snapshot_id is required")
	}
	r.mu.Lock()
	cur, ok := r.latest[targetID]
	r.mu.Unlock()
	if !ok || cur.snapshotID != snapshotID || (cur.sessionID != "" && cur.sessionID != sessionID) {
		return staleRefError("snapshot_id is not the latest snapshot for this target")
	}
	if cur.generation != currentGeneration {
		return staleRefError("page generation changed since snapshot")
	}
	return nil
}

// Resolve validates (sessionID, targetID, snapshotID, ref) against the latest
// snapshot and current generation. Any mismatch returns STALE_REF.
func (r *RefRegistry) Resolve(sessionID, targetID, snapshotID string, ref int, currentGeneration uint64) (RefEntry, error) {
	if snapshotID == "" || ref <= 0 {
		return RefEntry{}, staleRefError("snapshot_id and positive numeric ref are required")
	}
	r.mu.Lock()
	cur, ok := r.latest[targetID]
	r.mu.Unlock()
	if !ok || cur.snapshotID != snapshotID {
		return RefEntry{}, staleRefError("snapshot_id is not the latest snapshot for this target")
	}
	if cur.generation != currentGeneration {
		return RefEntry{}, staleRefError("page generation changed since snapshot")
	}
	e, ok := cur.byRef[ref]
	if !ok || e.SessionID != sessionID || e.TargetID != targetID {
		return RefEntry{}, staleRefError(fmt.Sprintf("ref %d not found in snapshot %s", ref, snapshotID))
	}
	return e, nil
}

func staleRefError(msg string) *safety.SafetyError {
	return safety.NewError(
		safety.ErrCodeStaleRef,
		"STALE_REF",
		msg,
		"call snapshot to obtain fresh refs and resubmit",
		true,
		nil,
	)
}
