//go:build !unix

package audit

// POSIX mode bits are not enforced by os.Stat on non-Unix platforms (Windows is
// experimental per docs/design.md §9.3).
func checkDirPerm(string) error  { return nil }
func checkFilePerm(string) error { return nil }
func syncDir(string) error       { return nil }
