//go:build unix && !linux

package main

import (
	"net"
)

func verifyPeerCred(_ net.Conn) error {
	// Non-Linux Unix relies on runDir 0700 + socket 0600 ownership verified at dial/listen.
	return nil
}
