//go:build !linux

package egress

// NetnsSupported returns false on non-Linux platforms.
func NetnsSupported() bool {
	return false
}

// NetnsPrefix returns nil on non-Linux platforms.
func NetnsPrefix(socketPath string) []string {
	return nil
}
