//go:build !unix

package audit

// lockDir is a no-op on platforms without flock (Windows is experimental, design §9.3).
func lockDir(path string) (func(), error) { return func() {}, nil }
