package audit

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Key errors.
var (
	ErrKeyPermissions = errors.New("audit: key file must not be accessible by group or others (mode 0600)")
	ErrKeyInvalid     = errors.New("audit: invalid key file")
)

// Keys holds the two independent HMAC keys of docs/design.md §8.7.
// Chain authenticates the record chain (k_chain); Value produces the
// fill-value tags (k_value). They are generated independently and neither is
// derived from the other.
type Keys struct {
	KID   string
	Chain []byte
	Value []byte
}

type keyFile struct {
	KID   string `json:"kid"`
	Chain string `json:"k_chain"`
	Value string `json:"k_value"`
}

// GenerateKeys creates two independent 256-bit random keys.
func GenerateKeys() (Keys, error) {
	k := Keys{Chain: make([]byte, 32), Value: make([]byte, 32)}
	kid := make([]byte, 6)
	for _, b := range [][]byte{k.Chain, k.Value, kid} {
		if _, err := rand.Read(b); err != nil {
			return Keys{}, err
		}
	}
	k.KID = "k" + hex.EncodeToString(kid)
	return k, nil
}

func (k Keys) validate() error {
	if k.KID == "" || len(k.Chain) != 32 || len(k.Value) != 32 {
		return fmt.Errorf("%w: need kid and two 32-byte keys", ErrKeyInvalid)
	}
	if hmac.Equal(k.Chain, k.Value) {
		return fmt.Errorf("%w: k_chain and k_value must be independent", ErrKeyInvalid)
	}
	return nil
}

// SaveKeys writes the keys to path with mode 0600, failing if it exists.
func SaveKeys(path string, k Keys) error {
	if err := k.validate(); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := checkDirPerm(dir); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(keyFile{KID: k.KID, Chain: hex.EncodeToString(k.Chain), Value: hex.EncodeToString(k.Value)})
	_, werr := f.Write(append(b, '\n'))
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return werr
	}
	return syncDir(dir)
}

// LoadKeys reads a key file, refusing group/world-accessible files.
func LoadKeys(path string) (Keys, error) {
	if err := checkDirPerm(filepath.Dir(path)); err != nil {
		return Keys{}, err
	}
	if err := checkFilePerm(path); err != nil {
		return Keys{}, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Keys{}, err
	}
	var kf keyFile
	if err := json.Unmarshal(b, &kf); err != nil {
		return Keys{}, fmt.Errorf("%w: %v", ErrKeyInvalid, err)
	}
	c, err1 := hex.DecodeString(kf.Chain)
	v, err2 := hex.DecodeString(kf.Value)
	if err1 != nil || err2 != nil {
		return Keys{}, fmt.Errorf("%w: bad hex", ErrKeyInvalid)
	}
	k := Keys{KID: kf.KID, Chain: c, Value: v}
	return k, k.validate()
}

// LoadOrCreateKeys loads the key file or creates it on first use.
func LoadOrCreateKeys(path string) (Keys, error) {
	k, err := LoadKeys(path)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return k, err
	}
	k, err = GenerateKeys()
	if err != nil {
		return Keys{}, err
	}
	if err := SaveKeys(path, k); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return LoadKeys(path)
		}
		return Keys{}, err
	}
	return k, nil
}

func lenPrefixed(h interface{ Write([]byte) (int, error) }, parts ...string) {
	for _, p := range parts {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(p)))
		h.Write(n[:])
		h.Write([]byte(p))
	}
}

// valueTag = HMAC-SHA256(k_value, "nbrowse/fill/v1" ‖ len-prefixed(session_id, fingerprint, ref, value)).
func (k Keys) valueTag(sessionID, fingerprint string, ref int, value string) string {
	h := hmac.New(sha256.New, k.Value)
	h.Write([]byte("nbrowse/fill/v1\x00"))
	lenPrefixed(h, sessionID, fingerprint, fmt.Sprint(ref), value)
	return hex.EncodeToString(h.Sum(nil))
}

func (k Keys) chainMAC(prev string, canonical []byte) string {
	h := hmac.New(sha256.New, k.Chain)
	h.Write([]byte("nbrowse/audit/chain/v1\x00"))
	lenPrefixed(h, prev)
	h.Write(canonical)
	return hex.EncodeToString(h.Sum(nil))
}

func (k Keys) checkpointMAC(kid string, seq uint64, mac, ts string) string {
	h := hmac.New(sha256.New, k.Chain)
	h.Write([]byte("nbrowse/audit/checkpoint/v1\x00"))
	lenPrefixed(h, kid, fmt.Sprint(seq), mac, ts)
	return hex.EncodeToString(h.Sum(nil))
}
