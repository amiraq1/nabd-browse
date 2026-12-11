package engine

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// minimalELF64 builds a header-only little-endian ELF64 file with no program
// or section headers, enough for debug/elf to open it.
func minimalELF64(typ elf.Type, mach elf.Machine) []byte {
	b := make([]byte, 64)
	copy(b, []byte{0x7f, 'E', 'L', 'F', byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)})
	binary.LittleEndian.PutUint16(b[16:], uint16(typ))
	binary.LittleEndian.PutUint16(b[18:], uint16(mach))
	binary.LittleEndian.PutUint32(b[20:], uint32(elf.EV_CURRENT))
	binary.LittleEndian.PutUint16(b[52:], 64) // e_ehsize
	binary.LittleEndian.PutUint16(b[54:], 56) // e_phentsize
	binary.LittleEndian.PutUint16(b[58:], 64) // e_shentsize
	return b
}

func hostELFMachine(t *testing.T) elf.Machine {
	t.Helper()
	m, ok := expectedELFMachine(runtime.GOARCH)
	if !ok {
		t.Skipf("no ELF machine mapping for GOARCH %s", runtime.GOARCH)
	}
	return m
}

func otherELFMachine(host elf.Machine) elf.Machine {
	if host == elf.EM_X86_64 {
		return elf.EM_AARCH64
	}
	return elf.EM_X86_64
}

func writeBinary(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestValidateLightpandaBinaryEdgeCases(t *testing.T) {
	host := hostELFMachine(t)
	plainWantsErr := runtime.GOOS == "linux" // non-ELF, non-script files only fail on Linux

	tests := []struct {
		name    string
		path    func(t *testing.T) string
		wantErr bool
	}{
		{"missing file", func(t *testing.T) string { return filepath.Join(t.TempDir(), "nope") }, true},
		{"directory", func(t *testing.T) string { return t.TempDir() }, true},
		{"shebang script", func(t *testing.T) string { return writeBinary(t, "lp", []byte("#!/bin/sh\nexit 0\n")) }, false},
		{"empty file", func(t *testing.T) string { return writeBinary(t, "lp", nil) }, plainWantsErr},
		{"plain text", func(t *testing.T) string { return writeBinary(t, "lp", []byte("hello world")) }, plainWantsErr},
		{"truncated ELF", func(t *testing.T) string { return writeBinary(t, "lp", []byte{0x7f, 'E', 'L', 'F', 2, 1}) }, true},
		{"relocatable object", func(t *testing.T) string { return writeBinary(t, "lp", minimalELF64(elf.ET_REL, host)) }, true},
		{"core dump", func(t *testing.T) string { return writeBinary(t, "lp", minimalELF64(elf.ET_CORE, host)) }, true},
		{"wrong architecture", func(t *testing.T) string {
			return writeBinary(t, "lp", minimalELF64(elf.ET_EXEC, otherELFMachine(host)))
		}, true},
		{"matching executable", func(t *testing.T) string { return writeBinary(t, "lp", minimalELF64(elf.ET_EXEC, host)) }, false},
		{"matching shared object", func(t *testing.T) string { return writeBinary(t, "lp", minimalELF64(elf.ET_DYN, host)) }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateLightpandaBinary(tc.path(t))
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateLightpandaBinary error = %v, wantErr %v", err, tc.wantErr)
			}
			if err != nil {
				var ue *UnavailableError
				if !errors.As(err, &ue) || ue.Engine != KindLightpanda {
					t.Fatalf("error = %T %v, want *UnavailableError for lightpanda", err, err)
				}
			}
		})
	}
}

func TestValidateLightpandaBinaryRequiresExecPermission(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no executable permission bit")
	}
	p := filepath.Join(t.TempDir(), "lp")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := ValidateLightpandaBinary(p); err == nil || !strings.Contains(err.Error(), "executable permission") {
		t.Fatalf("error = %v, want missing executable permission", err)
	}
}

func TestExpectedELFMachine(t *testing.T) {
	tests := []struct {
		goarch string
		want   elf.Machine
		ok     bool
	}{
		{"amd64", elf.EM_X86_64, true},
		{"arm64", elf.EM_AARCH64, true},
		{"386", elf.EM_386, true},
		{"arm", elf.EM_ARM, true},
		{"riscv64", 0, false},
		{"", 0, false},
	}
	for _, tc := range tests {
		got, ok := expectedELFMachine(tc.goarch)
		if got != tc.want || ok != tc.ok {
			t.Errorf("expectedELFMachine(%q) = (%v, %v), want (%v, %v)", tc.goarch, got, ok, tc.want, tc.ok)
		}
	}
}

func TestContainsCredentialSyntax(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"http://user:pass@proxy:8080", true},
		{"https://token@host/path", true},
		{"socks5://u:p@127.0.0.1:1080", true},
		{"http://host/path@notcreds", false},
		{"http://host:8080", false},
		{"http://127.0.0.1:8080/a?x=y@z", false},
		{"user:pass@host", false}, // no scheme separator: not URL syntax
		{"", false},
		{"://@", true},
	}
	for _, tc := range tests {
		if got := containsCredentialSyntax(tc.in); got != tc.want {
			t.Errorf("containsCredentialSyntax(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestSanitizeSafeURL(t *testing.T) {
	tests := []struct{ in, want string }{
		{"https://User:Pw@Example.COM:8443/a/b?token=secret#frag", "https://example.com:8443"},
		{"http://example.com", "http://example.com"},
		{"HTTP://EXAMPLE.com/x", "http://example.com"},
		{"about:blank", "about:..."},
		{"data:text/html,<p>x</p>", "data:..."},
		{"not a url", "<invalid-url>"},
		{"", "<invalid-url>"},
		{"://nohost", "<invalid-url>"},
	}
	for _, tc := range tests {
		got := sanitizeSafeURL(tc.in)
		if got != tc.want {
			t.Errorf("sanitizeSafeURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
		for _, leak := range []string{"secret", "Pw", "frag", "token"} {
			if strings.Contains(got, leak) {
				t.Errorf("sanitizeSafeURL(%q) leaked %q: %q", tc.in, leak, got)
			}
		}
	}
}

func TestNonNilExitErr(t *testing.T) {
	boom := errors.New("signal: killed")
	if got := nonNilExitErr(boom); got != boom {
		t.Fatalf("nonNilExitErr(err) = %v, want the same error", got)
	}
	if got := nonNilExitErr(nil); got == nil || !strings.Contains(got.Error(), "status 0") {
		t.Fatalf("nonNilExitErr(nil) = %v, want a non-nil error mentioning status 0", got)
	}
}

func TestLockedTailBufBoundsAndRedacts(t *testing.T) {
	var b lockedTailBuf
	secret := "http://admin:hunter2@proxy.internal:3128"
	if n, err := b.Write([]byte("proxy failed via " + secret + "\n")); err != nil || n == 0 {
		t.Fatalf("Write = (%d, %v)", n, err)
	}
	got := b.TailRedacted()
	if strings.Contains(got, "hunter2") || !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("TailRedacted did not redact credentials: %q", got)
	}

	// Write always reports the full length, even once the buffer is full, so a
	// chatty child process never gets a short-write error.
	chunk := []byte(strings.Repeat("x", 4096))
	for i := 0; i < 16; i++ {
		if n, err := b.Write(chunk); n != len(chunk) || err != nil {
			t.Fatalf("Write #%d = (%d, %v), want (%d, nil)", i, n, err, len(chunk))
		}
	}
	if got := b.TailRedacted(); len(got) > 2000 {
		t.Fatalf("TailRedacted returned %d bytes, want at most 2000", len(got))
	}
}
