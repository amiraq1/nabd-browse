//go:build !unix

package proxy

import "os"

func checkPathOwner(_ os.FileInfo, _ string) error {
	return nil
}
