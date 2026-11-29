//go:build !linux

package session

import "context"

type unsupportedMemoryReader struct {
	cgroupPath string
}

func newPlatformMemoryReader(cgroupPath string) MemoryReader {
	return unsupportedMemoryReader{cgroupPath: cgroupPath}
}

func (u unsupportedMemoryReader) Read(ctx context.Context, _ int) (MemorySample, error) {
	if err := ctx.Err(); err != nil {
		return MemorySample{}, err
	}
	if u.cgroupPath != "" {
		if sample, err := readCgroupMemoryFile(u.cgroupPath); err == nil {
			return sample, nil
		}
	}
	return MemorySample{}, ErrPSSUnsupported
}
