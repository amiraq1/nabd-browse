package engine

import (
	"bytes"
	"debug/elf"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// FindLightpanda resolves the Lightpanda binary from resolved config or PATH.
func FindLightpanda(resolved ResolvedConfig) (string, error) {
	if p := strings.TrimSpace(resolved.LightpandaPath); p != "" {
		return p, nil
	}
	if p, err := exec.LookPath("lightpanda"); err == nil {
		return p, nil
	}
	return "", &UnavailableError{
		Engine: KindLightpanda,
		Reason: "no lightpanda binary found (set NABD_LIGHTPANDA or install lightpanda on PATH)",
	}
}

// ValidateLightpandaBinary performs pre-launch binary checks (existence, permissions,
// ELF architecture, and ELF dynamic linker interpreter on Linux) without spawning it.
func ValidateLightpandaBinary(path string) error {
	if err := validateExecutableFile(KindLightpanda, path); err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return &UnavailableError{
			Engine: KindLightpanda,
			Path:   path,
			Reason: fmt.Sprintf("cannot open binary: %v", err),
			Cause:  err,
		}
	}
	var magic [4]byte
	n, _ := io.ReadFull(f, magic[:])
	_ = f.Close()

	// Allow shebang scripts (used in isolated unit/lifecycle harness tests).
	if n >= 2 && magic[0] == '#' && magic[1] == '!' {
		return nil
	}
	if n < 4 || !bytes.Equal(magic[:], []byte{0x7f, 'E', 'L', 'F'}) {
		if runtime.GOOS == "linux" {
			return &UnavailableError{
				Engine: KindLightpanda,
				Path:   path,
				Reason: "file is neither a valid Linux ELF executable nor script",
			}
		}
		return nil
	}

	ef, err := elf.Open(path)
	if err != nil {
		return &UnavailableError{
			Engine: KindLightpanda,
			Path:   path,
			Reason: fmt.Sprintf("invalid ELF executable: %v", err),
			Cause:  err,
		}
	}
	defer ef.Close()

	if ef.Type != elf.ET_EXEC && ef.Type != elf.ET_DYN {
		return &UnavailableError{
			Engine: KindLightpanda,
			Path:   path,
			Reason: fmt.Sprintf("unsupported ELF type %s (expected executable)", ef.Type),
		}
	}

	if wantMach, ok := expectedELFMachine(runtime.GOARCH); ok && ef.Machine != wantMach {
		return &UnavailableError{
			Engine: KindLightpanda,
			Path:   path,
			Reason: fmt.Sprintf("wrong ELF architecture %s for host arch %s (want %s)", ef.Machine, runtime.GOARCH, wantMach),
		}
	}

	if runtime.GOOS == "linux" {
		for _, prog := range ef.Progs {
			if prog.Type != elf.PT_INTERP {
				continue
			}
			raw, rerr := io.ReadAll(io.LimitReader(prog.Open(), 512))
			if rerr != nil {
				return &UnavailableError{
					Engine: KindLightpanda,
					Path:   path,
					Reason: fmt.Sprintf("failed reading ELF PT_INTERP: %v", rerr),
					Cause:  rerr,
				}
			}
			interp := strings.TrimRight(string(raw), "\x00\r\n ")
			if interp != "" {
				if _, serr := os.Stat(interp); serr != nil {
					return &UnavailableError{
						Engine: KindLightpanda,
						Path:   path,
						Reason: fmt.Sprintf("missing ELF dynamic interpreter %q (incompatible libc/ABI): %v", interp, serr),
						Cause:  serr,
					}
				}
			}
		}
	}
	return nil
}

func expectedELFMachine(goarch string) (elf.Machine, bool) {
	switch goarch {
	case "amd64":
		return elf.EM_X86_64, true
	case "arm64":
		return elf.EM_AARCH64, true
	case "386":
		return elf.EM_386, true
	case "arm":
		return elf.EM_ARM, true
	default:
		return 0, false
	}
}
