package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/amiraq1/nabd-browse/internal/safety"
)

const (
	exitOK             = 0
	exitUsage          = 1
	exitSessionBrowser = 2
	exitPolicyApproval = 3
	exitStaleRef       = 4
	exitUnknownOutcome = 5
)

type ipcRequest struct {
	Op      string          `json:"op"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

type ipcResponse struct {
	OK    bool                `json:"ok"`
	Data  json.RawMessage     `json:"data,omitempty"`
	Error *safety.SafetyError `json:"error,omitempty"`
}

type cliErrorEnvelope struct {
	Error *safety.SafetyError `json:"error"`
}

// ExitCodeForError maps docs/design.md §6.7 error codes to §7.1 CLI exit codes 0..5.
func ExitCodeForError(err error) int {
	if err == nil {
		return exitOK
	}
	var se *safety.SafetyError
	if !errors.As(err, &se) {
		return exitUsage
	}
	switch se.Code {
	case safety.ErrCodeSnapshotTruncated:
		return exitOK
	case safety.ErrCodeSessionDead, safety.ErrCodeNavTimeout, safety.ErrCodeNotInteractable:
		return exitSessionBrowser
	case safety.ErrCodePolicyDenied, safety.ErrCodeSSRFBlocked, safety.ErrCodeApprovalRequired, safety.ErrCodeApprovalStale:
		return exitPolicyApproval
	case safety.ErrCodeStaleRef:
		return exitStaleRef
	case safety.ErrCodeUnknownOutcome:
		return exitUnknownOutcome
	default:
		return exitUsage
	}
}

func toSafetyError(err error) *safety.SafetyError {
	if err == nil {
		return nil
	}
	var se *safety.SafetyError
	if errors.As(err, &se) {
		return se
	}
	return &safety.SafetyError{
		Code:      "CLI_ERROR",
		Message:   sanitizeSingleLine(err.Error(), 240),
		Retryable: false,
		NextStep:  "check CLI usage or daemon state and retry explicitly",
	}
}

func sendIPC(sockPath string, op string, payload any) (json.RawMessage, error) {
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	conn, err := dialSocket(sockPath)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	reqBytes, err := json.Marshal(ipcRequest{Op: op, Payload: raw})
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(append(reqBytes, '\n')); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(io.LimitReader(conn, 8<<20))
	var resp ipcResponse
	if err := dec.Decode(&resp); err != nil {
		return nil, fmt.Errorf("ipc decode failed: %w", err)
	}
	if !resp.OK {
		if resp.Error != nil {
			return nil, resp.Error
		}
		return nil, errors.New("ipc request failed")
	}
	return resp.Data, nil
}

func writeIPCResponse(conn net.Conn, resp ipcResponse) {
	b, _ := json.Marshal(resp)
	_, _ = conn.Write(append(b, '\n'))
}

var ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]`)

// sanitizeSingleLine strips ANSI escape sequences, CR/LF, C0/C1 control chars,
// and bidi override runes so untrusted strings cannot forge multi-line TTY prompts.
func sanitizeSingleLine(s string, maxRunes int) string {
	s = ansiEscapeRe.ReplaceAllString(s, " ")
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for _, r := range s {
		if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) || r == 0x061C {
			continue
		}
		if r == '\n' || r == '\r' || r == '\t' || unicode.IsControl(r) {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		b.WriteRune(r)
		lastSpace = (r == ' ')
	}
	out := strings.TrimSpace(b.String())
	if maxRunes > 0 {
		rs := []rune(out)
		if len(rs) > maxRunes {
			out = string(rs[:maxRunes])
		}
	}
	return out
}

// FormatApprovalPromptOneLine formats an ApprovalSummary into a single sanitized
// line safe to display on /dev/tty with an out-of-band confirmation challenge.
func FormatApprovalPromptOneLine(action, origin, role, name, intent, approvalID, challenge string) string {
	parts := []string{
		fmt.Sprintf("id=%q", sanitizeSingleLine(approvalID, 64)),
		fmt.Sprintf("action=%q", sanitizeSingleLine(action, 48)),
		fmt.Sprintf("origin=%q", sanitizeSingleLine(origin, 128)),
		fmt.Sprintf("role=%q", sanitizeSingleLine(role, 48)),
		fmt.Sprintf("name=%q", sanitizeSingleLine(name, 96)),
	}
	if strings.TrimSpace(intent) != "" {
		parts = append(parts, fmt.Sprintf("agent_claim_unverified=%q", sanitizeSingleLine(intent, 120)))
	}
	parts = append(parts, fmt.Sprintf("challenge=%q", sanitizeSingleLine(challenge, 32)))
	return "APPROVAL " + strings.Join(parts, " ")
}

func readSecretFromSource(useStdin bool, fdNum int, secretRef string, stdin io.Reader) (string, error) {
	return readSecretFromSourceWithEnv(useStdin, fdNum, secretRef, stdin, nil)
}

func readSecretFromSourceWithEnv(useStdin bool, fdNum int, secretRef string, stdin io.Reader, lookupEnv func(string) string) (string, error) {
	count := 0
	if useStdin {
		count++
	}
	if fdNum >= 0 {
		count++
	}
	if strings.TrimSpace(secretRef) != "" {
		count++
	}
	if count != 1 {
		return "", safety.NewPolicyDenied("SECRET_SOURCE_REQUIRED", "fill requires exactly one of --stdin, --fd <n>, or --secret-ref <name>; CLI value arguments are forbidden")
	}
	if useStdin {
		if stdin == nil {
			stdin = os.Stdin
		}
		b, err := io.ReadAll(io.LimitReader(stdin, 1<<20))
		if err != nil {
			return "", fmt.Errorf("read stdin: %w", err)
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
	if fdNum >= 0 {
		f := os.NewFile(uintptr(fdNum), fmt.Sprintf("fd:%d", fdNum))
		if f == nil {
			return "", fmt.Errorf("invalid file descriptor %d", fdNum)
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, 1<<20))
		if err != nil {
			return "", fmt.Errorf("read fd %d: %w", fdNum, err)
		}
		return strings.TrimRight(string(b), "\r\n"), nil
	}
	return resolveSecretRefWithEnv(secretRef, lookupEnv)
}

var validCLISecretName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

func resolveSecretRefEnv(name string) (string, error) {
	return resolveSecretRefWithEnv(name, nil)
}

func resolveSecretRefWithEnv(name string, lookupEnv func(string) string) (string, error) {
	name = strings.TrimSpace(name)
	if !validCLISecretName.MatchString(name) {
		return "", safety.NewPolicyDenied("INVALID_SECRET_REF", "invalid --secret-ref name")
	}
	key := "NBROWSE_SECRET_" + strings.ToUpper(strings.NewReplacer("-", "_", ".", "_").Replace(name))
	if lookupEnv != nil {
		if val := lookupEnv(key); val != "" {
			return val, nil
		}
	}
	if val, ok := os.LookupEnv(key); ok {
		return val, nil
	}
	return "", safety.NewPolicyDenied("SECRET_REF_NOT_FOUND", "referenced secret is not set in environment")
}

func parsePositiveRef(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid numeric ref %q", s)
	}
	return n, nil
}
