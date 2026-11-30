package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	nabdbrowse "github.com/amiraq1/nabd-browse"
	"github.com/amiraq1/nabd-browse/internal/agent"
	"github.com/amiraq1/nabd-browse/internal/audit"
	"github.com/amiraq1/nabd-browse/internal/safety"
	"github.com/amiraq1/nabd-browse/mcp"
)

type cliDeps struct {
	runDirFn          func() (string, error)
	ensureDaemon      func(runDir string, exitAfterIdle time.Duration) error
	ensureDaemonAudit func(runDir, auditDir string, exitAfterIdle time.Duration) error
	sendIPC           func(sockPath, op string, payload any) (json.RawMessage, error)
	confirmTTY        func(promptLine string) error
	openManaged       daemonOpenFunc
	lookupEnv         func(string) string
	stdin             io.Reader
	stdout            io.Writer
	stderr            io.Writer
}

func defaultCLIDeps() cliDeps {
	return cliDeps{
		runDirFn:          defaultRunDir,
		ensureDaemon:      ensureDaemonRunning,
		ensureDaemonAudit: ensureDaemonRunningWithAudit,
		sendIPC:           sendIPC,
		confirmTTY:        confirmTTYChallenge,
		openManaged:       defaultDaemonOpen,
		lookupEnv:         os.Getenv,
		stdin:             os.Stdin,
		stdout:            os.Stdout,
		stderr:            os.Stderr,
	}
}

func main() {
	os.Exit(runCLI(context.Background(), os.Args[1:], defaultCLIDeps()))
}

func runCLI(ctx context.Context, args []string, deps cliDeps) int {
	if deps.stdout == nil {
		deps.stdout = io.Discard
	}
	if deps.stderr == nil {
		deps.stderr = io.Discard
	}
	if deps.lookupEnv == nil {
		deps.lookupEnv = os.Getenv
	}
	if len(args) == 0 {
		writeCLIError(deps.stderr, &safety.SafetyError{
			Code:     "USAGE_ERROR",
			Message:  "subcommand required (start, close, goto, snapshot, extract, click, fill, fill-form, select, press, scroll, screenshot, approve, reject, resolve-unknown, audit, doctor, skill, mcp)",
			NextStep: "run nbrowse skill or provide a valid subcommand",
		})
		return exitUsage
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "_daemon":
		return cmdInternalDaemon(ctx, rest, deps)
	case "skill":
		_, _ = io.WriteString(deps.stdout, nabdbrowse.SkillMarkdown())
		return exitOK
	case "doctor":
		return cmdDoctor(ctx, rest, deps)
	case "mcp":
		return cmdMCP(ctx, rest, deps)
	case "audit":
		return cmdAudit(rest, deps)
	case "start":
		return cmdStart(rest, deps)
	case "close", "stop":
		return cmdClose(rest, deps)
	case "goto":
		return cmdGoto(rest, deps)
	case "snapshot":
		return cmdSnapshot(rest, deps)
	case "extract":
		return cmdExtract(rest, deps)
	case "click":
		return cmdClick(rest, deps)
	case "fill":
		return cmdFill(rest, deps)
	case "fill-form":
		return cmdFillForm(rest, deps)
	case "select":
		return cmdSelect(rest, deps)
	case "press", "press-key":
		return cmdPress(rest, deps)
	case "scroll":
		return cmdScroll(rest, deps)
	case "screenshot":
		return cmdScreenshot(rest, deps)
	case "approve":
		return cmdApproveOrReject(rest, "approve", deps)
	case "reject":
		return cmdApproveOrReject(rest, "reject", deps)
	case "resolve-unknown":
		return cmdResolveUnknown(rest, deps)
	default:
		writeCLIError(deps.stderr, &safety.SafetyError{
			Code:     "USAGE_ERROR",
			Message:  fmt.Sprintf("unknown subcommand %q", sub),
			NextStep: "run nbrowse skill to list supported commands",
		})
		return exitUsage
	}
}

func newFlagSet(name string, deps cliDeps) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(deps.stderr)
	return fs
}

func resolveSessionFlag(explicit string, deps cliDeps) (string, error) {
	if s := strings.TrimSpace(explicit); s != "" {
		return s, nil
	}
	if s := strings.TrimSpace(deps.lookupEnv("NBROWSE_SESSION")); s != "" {
		return s, nil
	}
	return "", errors.New("--session <id> or NBROWSE_SESSION is required")
}

func resolveRunDir(explicit string, deps cliDeps) (string, error) {
	if s := strings.TrimSpace(explicit); s != "" {
		return s, nil
	}
	return deps.runDirFn()
}

func agentSockPath(runDir string) string { return filepath.Join(runDir, agentSocketName) }
func adminSockPath(runDir string) string { return filepath.Join(runDir, adminSocketName) }

func writeCLIJSON(w io.Writer, raw json.RawMessage) {
	_, _ = w.Write(raw)
	if len(raw) == 0 || raw[len(raw)-1] != '\n' {
		_, _ = w.Write([]byte("\n"))
	}
}

func writeCLIError(w io.Writer, err error) {
	se := toSafetyError(err)
	b, _ := json.Marshal(cliErrorEnvelope{Error: se})
	_, _ = w.Write(append(b, '\n'))
}

func failUsage(deps cliDeps, err error) int {
	writeCLIError(deps.stderr, &safety.SafetyError{
		Code:     "USAGE_ERROR",
		Message:  sanitizeSingleLine(err.Error(), 240),
		NextStep: "fix CLI flags/arguments and retry",
	})
	return exitUsage
}

func failIPC(deps cliDeps, err error) int {
	writeCLIError(deps.stderr, err)
	return ExitCodeForError(err)
}

func cmdInternalDaemon(ctx context.Context, args []string, deps cliDeps) int {
	fs := newFlagSet("_daemon", deps)
	runDirFlag := fs.String("run-dir", "", "runtime directory")
	auditDirFlag := fs.String("audit-dir", "", "audit log base directory")
	exitIdleFlag := fs.Duration("exit-after-idle", defaultDaemonExitAfterIdle, "daemon idle exit duration (0 disables)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	rd, err := resolveRunDir(*runDirFlag, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	if err := serveDaemonUnixWithAudit(ctx, rd, *auditDirFlag, *exitIdleFlag, deps.openManaged); err != nil {
		writeCLIError(deps.stderr, err)
		return exitSessionBrowser
	}
	return exitOK
}

func cmdDoctor(ctx context.Context, args []string, deps cliDeps) int {
	fs := newFlagSet("doctor", deps)
	execPath := fs.String("exec-path", "", "path to chromium binary")
	noSandbox := fs.Bool("no-sandbox", false, "pass --no-sandbox (Termux/PRoot)")
	skipEgress := fs.Bool("skip-egress", false, "skip live egress prober check")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	rep := agent.Doctor(ctx, agent.DoctorOptions{
		ExecPath:   *execPath,
		NoSandbox:  *noSandbox,
		SkipEgress: *skipEgress,
	})
	b, _ := json.Marshal(rep)
	writeCLIJSON(deps.stdout, b)
	return exitOK
}

func cmdMCP(ctx context.Context, args []string, deps cliDeps) int {
	fs := newFlagSet("mcp", deps)
	auditDir := fs.String("audit-dir", "", "audit log base directory (0700; defaults to $XDG_STATE_HOME/nbrowse/mcp-audit)")
	defaultModeStr := fs.String("default-mode", string(safety.ModeInteractiveApproval), "default safety mode when browser_start omits mode (read-only|interactive-approval|auto-approved)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	mode, err := safety.ParseMode(strings.TrimSpace(*defaultModeStr))
	if err != nil {
		return failUsage(deps, err)
	}
	backend, err := mcp.NewManagedBackendWithConfig(mcp.ManagedBackendConfig{
		AuditDir:    *auditDir,
		DefaultMode: mode,
	})
	if err != nil {
		return failUsage(deps, err)
	}
	defer func() { _ = backend.Close() }()
	if mode == safety.ModeInteractiveApproval && !backend.HasHostApprover() {
		_, _ = fmt.Fprintln(deps.stderr, "nbrowse mcp notice: running in interactive-approval mode without a host Approver; APPROVAL_REQUIRED actions remain blocked standalone unless embedded with OnSessionOpen or run with --default-mode read-only")
	}
	srv, err := mcp.NewServer(mcp.Config{
		Backend: backend,
		Stderr:  deps.stderr,
	})
	if err != nil {
		writeCLIError(deps.stderr, err)
		return exitUsage
	}
	if err := srv.Serve(ctx, deps.stdin, deps.stdout); err != nil {
		writeCLIError(deps.stderr, err)
		return exitSessionBrowser
	}
	return exitOK
}

func cmdAudit(args []string, deps cliDeps) int {
	if len(args) == 0 || args[0] != "verify" {
		return failUsage(deps, errors.New("audit subcommand requires 'verify'"))
	}
	fs := newFlagSet("audit verify", deps)
	baseDir := defaultAuditBaseDir(deps)
	dirFlag := fs.String("dir", filepath.Join(baseDir, "logs"), "audit log directory")
	cpFlag := fs.String("checkpoint", filepath.Join(baseDir, "checkpoint.json"), "checkpoint file path")
	keysFlag := fs.String("keys", filepath.Join(baseDir, "keys.json"), "audit HMAC key file path")
	if err := fs.Parse(args[1:]); err != nil {
		return exitUsage
	}
	keys, err := audit.LoadKeys(*keysFlag)
	if err != nil {
		writeCLIError(deps.stderr, err)
		return exitUsage
	}
	res, err := audit.Verify(*dirFlag, *cpFlag, keys)
	if err != nil {
		b, _ := json.Marshal(map[string]any{
			"ok":     false,
			"error":  err.Error(),
			"result": res,
		})
		_, _ = deps.stderr.Write(append(b, '\n'))
		return exitUsage
	}
	b, _ := json.Marshal(map[string]any{
		"ok":                 true,
		"files":              res.Files,
		"records":            res.Records,
		"last_seq":           res.LastSeq,
		"last_mac":           res.LastMAC,
		"checkpoint_seq":     res.CheckpointSeq,
		"checkpoint_matched": res.CheckpointMatched,
		"unanchored_records": res.UnanchoredRecords,
	})
	writeCLIJSON(deps.stdout, b)
	return exitOK
}

func defaultAuditBaseDir(deps cliDeps) string {
	if s := strings.TrimSpace(deps.lookupEnv("NBROWSE_AUDIT_DIR")); s != "" {
		return filepath.Clean(s)
	}
	if s := strings.TrimSpace(deps.lookupEnv("XDG_STATE_HOME")); s != "" {
		return filepath.Join(s, "nbrowse", "audit")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "audit"
	}
	return filepath.Join(home, ".local", "state", "nbrowse", "audit")
}

func cmdStart(args []string, deps cliDeps) int {
	fs := newFlagSet("start", deps)
	runDir := fs.String("run-dir", "", "runtime socket directory")
	auditDir := fs.String("audit-dir", "", "audit log base directory (daemon only)")
	mode := fs.String("mode", string(safety.ModeInteractiveApproval), "safety mode")
	profile := fs.String("profile", agent.ProfileEphemeral, "profile mode (ephemeral|persistent)")
	userDataDir := fs.String("user-data-dir", "", "user data directory when profile=persistent")
	idleTimeout := fs.Duration("idle-timeout", 10*time.Minute, "session idle timeout (session.idle_timeout)")
	exitAfterIdle := fs.Duration("exit-after-idle", defaultDaemonExitAfterIdle, "daemon idle exit after zero sessions (0 disables)")
	execPath := fs.String("exec-path", "", "chromium executable path")
	noSandbox := fs.Bool("no-sandbox", false, "pass --no-sandbox")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	rd, err := resolveRunDir(*runDir, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	if strings.TrimSpace(*auditDir) != "" && deps.ensureDaemonAudit != nil {
		err = deps.ensureDaemonAudit(rd, *auditDir, *exitAfterIdle)
	} else {
		err = deps.ensureDaemon(rd, *exitAfterIdle)
	}
	if err != nil {
		return failIPC(deps, err)
	}
	raw, err := deps.sendIPC(agentSockPath(rd), "start", map[string]any{
		"mode":          *mode,
		"profile":       *profile,
		"user_data_dir": *userDataDir,
		"idle_timeout":  idleTimeout.String(),
		"exec_path":     *execPath,
		"no_sandbox":    *noSandbox,
	})
	if err != nil {
		return failIPC(deps, err)
	}
	writeCLIJSON(deps.stdout, raw)
	return exitOK
}

func cmdClose(args []string, deps cliDeps) int {
	fs := newFlagSet("close", deps)
	runDir := fs.String("run-dir", "", "runtime socket directory")
	sessionFlag := fs.String("session", "", "session ID")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	sid, err := resolveSessionFlag(*sessionFlag, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	rd, err := resolveRunDir(*runDir, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	raw, err := deps.sendIPC(agentSockPath(rd), "close", map[string]any{"session_id": sid})
	if err != nil {
		return failIPC(deps, err)
	}
	writeCLIJSON(deps.stdout, raw)
	return exitOK
}

func cmdGoto(args []string, deps cliDeps) int {
	fs := newFlagSet("goto", deps)
	runDir := fs.String("run-dir", "", "runtime socket directory")
	sessionFlag := fs.String("session", "", "session ID")
	approvalID := fs.String("approval-id", "", "human approval ID")
	intent := fs.String("intent", "", "agent intent claim")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	sid, err := resolveSessionFlag(*sessionFlag, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	if fs.NArg() != 1 {
		return failUsage(deps, errors.New("goto requires <url>"))
	}
	rd, err := resolveRunDir(*runDir, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	raw, err := deps.sendIPC(agentSockPath(rd), "goto", map[string]any{
		"session_id": sid, "url": fs.Arg(0), "approval_id": *approvalID, "intent": *intent,
	})
	if err != nil {
		return failIPC(deps, err)
	}
	writeCLIJSON(deps.stdout, raw)
	return exitOK
}

func cmdSnapshot(args []string, deps cliDeps) int {
	fs := newFlagSet("snapshot", deps)
	runDir := fs.String("run-dir", "", "runtime socket directory")
	sessionFlag := fs.String("session", "", "session ID")
	formatFlag := fs.String("format", "json", "output format (json|text)")
	interactiveOnly := fs.Bool("interactive-only", false, "include only interactive controls")
	fs.BoolVar(interactiveOnly, "i", false, "include only interactive controls")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	sid, err := resolveSessionFlag(*sessionFlag, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	rd, err := resolveRunDir(*runDir, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	raw, err := deps.sendIPC(agentSockPath(rd), "snapshot", map[string]any{
		"session_id":       sid,
		"interactive_only": *interactiveOnly,
	})
	if err != nil {
		return failIPC(deps, err)
	}
	switch strings.ToLower(strings.TrimSpace(*formatFlag)) {
	case "json", "":
		writeCLIJSON(deps.stdout, raw)
	case "text":
		var snap agent.Snapshot
		if err := json.Unmarshal(raw, &snap); err != nil {
			return failIPC(deps, err)
		}
		_, _ = io.WriteString(deps.stdout, agent.FormatHumanText(&snap))
	default:
		return failUsage(deps, fmt.Errorf("unsupported --format %q", *formatFlag))
	}
	return exitOK
}

func cmdExtract(args []string, deps cliDeps) int {
	fs := newFlagSet("extract", deps)
	runDir := fs.String("run-dir", "", "runtime socket directory")
	sessionFlag := fs.String("session", "", "session ID")
	mdFlag := fs.Bool("markdown", false, "extract readable content as Markdown")
	formatFlag := fs.String("format", "", "extract format (text|markdown)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	fmtStr := strings.ToLower(strings.TrimSpace(*formatFlag))
	if *mdFlag {
		if fmtStr != "" && fmtStr != string(agent.ExtractFormatMarkdown) {
			return failUsage(deps, errors.New("--markdown conflicts with --format="+*formatFlag))
		}
		fmtStr = string(agent.ExtractFormatMarkdown)
	} else if fmtStr == "" {
		fmtStr = string(agent.ExtractFormatText)
	}
	if fmtStr != string(agent.ExtractFormatText) && fmtStr != string(agent.ExtractFormatMarkdown) {
		return failUsage(deps, fmt.Errorf("unsupported extract format %q (expected text or markdown)", fmtStr))
	}
	sid, err := resolveSessionFlag(*sessionFlag, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	rd, err := resolveRunDir(*runDir, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	raw, err := deps.sendIPC(agentSockPath(rd), "extract", map[string]any{
		"session_id": sid,
		"format":     fmtStr,
	})
	if err != nil {
		return failIPC(deps, err)
	}
	writeCLIJSON(deps.stdout, raw)
	return exitOK
}

func cmdClick(args []string, deps cliDeps) int {
	fs := newFlagSet("click", deps)
	runDir := fs.String("run-dir", "", "runtime socket directory")
	sessionFlag := fs.String("session", "", "session ID")
	snapFlag := fs.String("snapshot", "", "snapshot ID")
	approvalID := fs.String("approval-id", "", "human approval ID")
	intent := fs.String("intent", "", "agent intent claim")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	sid, err := resolveSessionFlag(*sessionFlag, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	if strings.TrimSpace(*snapFlag) == "" || fs.NArg() != 1 {
		return failUsage(deps, errors.New("click requires --snapshot <id> and <ref>"))
	}
	ref, err := parsePositiveRef(fs.Arg(0))
	if err != nil {
		return failUsage(deps, err)
	}
	rd, err := resolveRunDir(*runDir, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	raw, err := deps.sendIPC(agentSockPath(rd), "click", map[string]any{
		"session_id": sid, "snapshot_id": *snapFlag, "ref": ref, "approval_id": *approvalID, "intent": *intent,
	})
	if err != nil {
		return failIPC(deps, err)
	}
	writeCLIJSON(deps.stdout, raw)
	return exitOK
}

func cmdFill(args []string, deps cliDeps) int {
	fs := newFlagSet("fill", deps)
	runDir := fs.String("run-dir", "", "runtime socket directory")
	sessionFlag := fs.String("session", "", "session ID")
	snapFlag := fs.String("snapshot", "", "snapshot ID")
	useStdin := fs.Bool("stdin", false, "read value from stdin")
	fdFlag := fs.Int("fd", -1, "read value from file descriptor")
	secretRef := fs.String("secret-ref", "", "read value from configured secret_ref")
	inlineTrap := fs.String("value", "", "FORBIDDEN: inline CLI value leaks secrets")
	approvalID := fs.String("approval-id", "", "human approval ID")
	intent := fs.String("intent", "", "agent intent claim")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if *inlineTrap != "" || fs.NArg() > 1 {
		return failIPC(deps, safety.NewPolicyDenied("CLI_ARG_SECRET_FORBIDDEN", "passing fill values on CLI arguments is forbidden; use --stdin, --fd, or --secret-ref"))
	}
	sid, err := resolveSessionFlag(*sessionFlag, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	if strings.TrimSpace(*snapFlag) == "" || fs.NArg() != 1 {
		return failUsage(deps, errors.New("fill requires --snapshot <id> and <ref>"))
	}
	ref, err := parsePositiveRef(fs.Arg(0))
	if err != nil {
		return failUsage(deps, err)
	}
	val, err := readSecretFromSourceWithEnv(*useStdin, *fdFlag, *secretRef, deps.stdin, deps.lookupEnv)
	if err != nil {
		return failIPC(deps, err)
	}
	rd, err := resolveRunDir(*runDir, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	raw, err := deps.sendIPC(agentSockPath(rd), "fill", map[string]any{
		"session_id": sid, "snapshot_id": *snapFlag, "ref": ref, "value": val, "inline_value": false, "approval_id": *approvalID, "intent": *intent,
	})
	if err != nil {
		return failIPC(deps, err)
	}
	writeCLIJSON(deps.stdout, raw)
	return exitOK
}

func cmdFillForm(args []string, deps cliDeps) int {
	fs := newFlagSet("fill-form", deps)
	runDir := fs.String("run-dir", "", "runtime socket directory")
	sessionFlag := fs.String("session", "", "session ID")
	snapFlag := fs.String("snapshot", "", "snapshot ID")
	useStdin := fs.Bool("stdin", false, "read JSON fields array from stdin")
	fdFlag := fs.Int("fd", -1, "read JSON fields array from file descriptor")
	approvalID := fs.String("approval-id", "", "human approval ID")
	intent := fs.String("intent", "", "agent intent claim")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() > 0 {
		return failIPC(deps, safety.NewPolicyDenied("CLI_ARG_SECRET_FORBIDDEN", "fill-form values must be passed via --stdin or --fd JSON, not CLI arguments"))
	}
	sid, err := resolveSessionFlag(*sessionFlag, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	if strings.TrimSpace(*snapFlag) == "" {
		return failUsage(deps, errors.New("fill-form requires --snapshot <id>"))
	}
	rawJSON, err := readSecretFromSource(*useStdin, *fdFlag, "", deps.stdin)
	if err != nil {
		return failIPC(deps, err)
	}
	var fields []struct {
		Ref       int     `json:"ref"`
		Value     *string `json:"value"`
		SecretRef *string `json:"secret_ref"`
	}
	if err := json.Unmarshal([]byte(rawJSON), &fields); err != nil || len(fields) == 0 {
		return failUsage(deps, errors.New("fill-form expects non-empty JSON array [{ref, value|secret_ref}]"))
	}
	boolPtr := func(b bool) *bool { return &b }
	resolved := make([]ipcFillFormField, len(fields))
	for i, f := range fields {
		if f.Ref < 1 {
			return failUsage(deps, fmt.Errorf("fill-form field %d: ref must be >= 1", i))
		}
		hasVal := f.Value != nil
		hasRef := f.SecretRef != nil
		if hasVal == hasRef {
			return failUsage(deps, fmt.Errorf("fill-form field %d: exactly one of value or secret_ref must be provided", i))
		}
		if hasRef {
			refName := strings.TrimSpace(*f.SecretRef)
			if refName == "" {
				return failUsage(deps, fmt.Errorf("fill-form field %d: secret_ref must not be empty", i))
			}
			sv, serr := resolveSecretRefWithEnv(refName, deps.lookupEnv)
			if serr != nil {
				return failIPC(deps, serr)
			}
			resolved[i] = ipcFillFormField{Ref: f.Ref, Value: sv, InlineValue: boolPtr(false)}
			continue
		}
		resolved[i] = ipcFillFormField{Ref: f.Ref, Value: *f.Value, InlineValue: boolPtr(true)}
	}
	rd, err := resolveRunDir(*runDir, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	raw, err := deps.sendIPC(agentSockPath(rd), "fill-form", map[string]any{
		"session_id": sid, "snapshot_id": *snapFlag, "fields": resolved, "approval_id": *approvalID, "intent": *intent,
	})
	if err != nil {
		return failIPC(deps, err)
	}
	writeCLIJSON(deps.stdout, raw)
	return exitOK
}

func cmdSelect(args []string, deps cliDeps) int {
	fs := newFlagSet("select", deps)
	runDir := fs.String("run-dir", "", "runtime socket directory")
	sessionFlag := fs.String("session", "", "session ID")
	snapFlag := fs.String("snapshot", "", "snapshot ID")
	approvalID := fs.String("approval-id", "", "human approval ID")
	intent := fs.String("intent", "", "agent intent claim")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	sid, err := resolveSessionFlag(*sessionFlag, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	if strings.TrimSpace(*snapFlag) == "" || fs.NArg() != 2 {
		return failUsage(deps, errors.New("select requires --snapshot <id> <ref> <option>"))
	}
	ref, err := parsePositiveRef(fs.Arg(0))
	if err != nil {
		return failUsage(deps, err)
	}
	rd, err := resolveRunDir(*runDir, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	raw, err := deps.sendIPC(agentSockPath(rd), "select", map[string]any{
		"session_id": sid, "snapshot_id": *snapFlag, "ref": ref, "option": fs.Arg(1), "approval_id": *approvalID, "intent": *intent,
	})
	if err != nil {
		return failIPC(deps, err)
	}
	writeCLIJSON(deps.stdout, raw)
	return exitOK
}

func cmdPress(args []string, deps cliDeps) int {
	fs := newFlagSet("press", deps)
	runDir := fs.String("run-dir", "", "runtime socket directory")
	sessionFlag := fs.String("session", "", "session ID")
	snapFlag := fs.String("snapshot", "", "snapshot ID")
	approvalID := fs.String("approval-id", "", "human approval ID")
	intent := fs.String("intent", "", "agent intent claim")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	sid, err := resolveSessionFlag(*sessionFlag, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	if strings.TrimSpace(*snapFlag) == "" || fs.NArg() != 2 {
		return failUsage(deps, errors.New("press requires --snapshot <id> <ref> <key>"))
	}
	ref, err := parsePositiveRef(fs.Arg(0))
	if err != nil {
		return failUsage(deps, err)
	}
	rd, err := resolveRunDir(*runDir, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	raw, err := deps.sendIPC(agentSockPath(rd), "press", map[string]any{
		"session_id": sid, "snapshot_id": *snapFlag, "ref": ref, "key": fs.Arg(1), "approval_id": *approvalID, "intent": *intent,
	})
	if err != nil {
		return failIPC(deps, err)
	}
	writeCLIJSON(deps.stdout, raw)
	return exitOK
}

func cmdScroll(args []string, deps cliDeps) int {
	fs := newFlagSet("scroll", deps)
	runDir := fs.String("run-dir", "", "runtime socket directory")
	sessionFlag := fs.String("session", "", "session ID")
	snapFlag := fs.String("snapshot", "", "snapshot ID")
	intent := fs.String("intent", "", "agent intent claim")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	sid, err := resolveSessionFlag(*sessionFlag, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	if strings.TrimSpace(*snapFlag) == "" {
		return failUsage(deps, errors.New("scroll requires --snapshot <id>"))
	}
	var ref int
	var dir string
	switch fs.NArg() {
	case 1:
		dir = fs.Arg(0)
	case 2:
		r, err := parsePositiveRef(fs.Arg(0))
		if err != nil {
			return failUsage(deps, err)
		}
		ref = r
		dir = fs.Arg(1)
	default:
		return failUsage(deps, errors.New("scroll requires [<ref>] <direction>"))
	}
	rd, err := resolveRunDir(*runDir, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	raw, err := deps.sendIPC(agentSockPath(rd), "scroll", map[string]any{
		"session_id": sid, "snapshot_id": *snapFlag, "ref": ref, "direction": dir, "intent": *intent,
	})
	if err != nil {
		return failIPC(deps, err)
	}
	writeCLIJSON(deps.stdout, raw)
	return exitOK
}

func cmdScreenshot(args []string, deps cliDeps) int {
	fs := newFlagSet("screenshot", deps)
	runDir := fs.String("run-dir", "", "runtime socket directory")
	sessionFlag := fs.String("session", "", "session ID")
	outPath := fs.String("out", "", "write PNG bytes to output file")
	approvalID := fs.String("approval-id", "", "human approval ID")
	intent := fs.String("intent", "", "agent intent claim")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	sid, err := resolveSessionFlag(*sessionFlag, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	rd, err := resolveRunDir(*runDir, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	raw, err := deps.sendIPC(agentSockPath(rd), "screenshot", map[string]any{
		"session_id": sid, "approval_id": *approvalID, "intent": *intent,
	})
	if err != nil {
		return failIPC(deps, err)
	}
	if strings.TrimSpace(*outPath) != "" {
		var res agent.ScreenshotResult
		if err := json.Unmarshal(raw, &res); err != nil {
			return failIPC(deps, err)
		}
		if err := os.WriteFile(*outPath, res.PNG, 0o600); err != nil {
			return failIPC(deps, err)
		}
		b, _ := json.Marshal(map[string]any{
			"ok":             true,
			"out":            *outPath,
			"mime_type":      res.MimeType,
			"untrusted_data": res.UntrustedData,
		})
		writeCLIJSON(deps.stdout, b)
		return exitOK
	}
	writeCLIJSON(deps.stdout, raw)
	return exitOK
}

func cmdApproveOrReject(args []string, op string, deps cliDeps) int {
	fs := newFlagSet(op, deps)
	runDir := fs.String("run-dir", "", "runtime socket directory")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() != 1 {
		return failUsage(deps, fmt.Errorf("%s requires <approval_id>", op))
	}
	approvalID := strings.TrimSpace(fs.Arg(0))
	rd, err := resolveRunDir(*runDir, deps)
	if err != nil {
		return failUsage(deps, err)
	}

	// Inspect pending approval strictly via admin.sock (never agent.sock).
	sumRaw, err := deps.sendIPC(adminSockPath(rd), "inspect_approval", map[string]any{"approval_id": approvalID})
	if err != nil {
		return failIPC(deps, err)
	}
	var sum struct {
		safety.Summary
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(sumRaw, &sum); err != nil {
		return failIPC(deps, err)
	}
	challenge := strings.TrimSpace(sum.Challenge)
	if challenge == "" {
		return failIPC(deps, safety.NewPolicyDenied("ADMIN_CHALLENGE_MISSING", "daemon did not issue an out-of-band confirmation challenge"))
	}
	prompt := FormatApprovalPromptOneLine(sum.Action, sum.Origin, sum.Role, sum.Name, sum.AgentIntent, approvalID, challenge)
	if err := deps.confirmTTY(prompt); err != nil {
		return failIPC(deps, safety.NewPolicyDenied("TTY_APPROVAL_FAILED", err.Error()))
	}
	raw, err := deps.sendIPC(adminSockPath(rd), op, map[string]any{"approval_id": approvalID, "challenge": challenge})
	if err != nil {
		return failIPC(deps, err)
	}
	writeCLIJSON(deps.stdout, raw)
	return exitOK
}

func cmdResolveUnknown(args []string, deps cliDeps) int {
	fs := newFlagSet("resolve-unknown", deps)
	runDir := fs.String("run-dir", "", "runtime socket directory")
	sessionFlag := fs.String("session", "", "session ID")
	resolvedBy := fs.String("resolved-by", "human-tty", "human resolver identity")
	note := fs.String("note", "", "verification note explaining inspected state")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	sid, err := resolveSessionFlag(*sessionFlag, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	if strings.TrimSpace(*note) == "" {
		return failUsage(deps, errors.New("resolve-unknown requires non-empty --note"))
	}
	rd, err := resolveRunDir(*runDir, deps)
	if err != nil {
		return failUsage(deps, err)
	}
	beginRaw, err := deps.sendIPC(adminSockPath(rd), "begin_resolve_unknown", map[string]any{"session_id": sid})
	if err != nil {
		return failIPC(deps, err)
	}
	var beginResp struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(beginRaw, &beginResp); err != nil {
		return failIPC(deps, err)
	}
	challenge := strings.TrimSpace(beginResp.Challenge)
	if challenge == "" {
		return failIPC(deps, safety.NewPolicyDenied("ADMIN_CHALLENGE_MISSING", "daemon did not issue an out-of-band confirmation challenge"))
	}
	prompt := FormatApprovalPromptOneLine("resolve_unknown_outcome", sid, "session", *resolvedBy, *note, sid, challenge)
	if err := deps.confirmTTY(prompt); err != nil {
		return failIPC(deps, safety.NewPolicyDenied("TTY_RESOLVE_FAILED", err.Error()))
	}
	raw, err := deps.sendIPC(adminSockPath(rd), "resolve_unknown", map[string]any{
		"session_id":  sid,
		"resolved_by": *resolvedBy,
		"note":        *note,
		"challenge":   challenge,
	})
	if err != nil {
		return failIPC(deps, err)
	}
	writeCLIJSON(deps.stdout, raw)
	return exitOK
}
