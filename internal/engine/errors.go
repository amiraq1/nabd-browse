package engine

import (
	"errors"
	"fmt"
	"strings"

	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

var (
	// ErrInvalidConfig indicates malformed, unreadable, or unknown engine configuration.
	ErrInvalidConfig = errors.New("engine: invalid configuration")
	// ErrUnsupported indicates a requested engine or CDP capability is unsupported.
	ErrUnsupported = errors.New("engine: unsupported capability")
	// ErrUnavailable indicates a requested engine binary is missing or invalid.
	ErrUnavailable = errors.New("engine: binary unavailable")
	// ErrCrashed indicates the supervised engine process exited unexpectedly.
	ErrCrashed = errors.New("engine: process crashed")
)

// ConfigError describes an invalid engine configuration value or file.
type ConfigError struct {
	Field  string
	Value  string
	Detail string
	Err    error
}

func (e *ConfigError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("engine: invalid config %s (%q): %s", e.Field, e.Value, e.Detail)
	}
	if e.Err != nil {
		return fmt.Sprintf("engine: invalid config %s (%q): %v", e.Field, e.Value, e.Err)
	}
	return fmt.Sprintf("engine: invalid config %s (%q)", e.Field, e.Value)
}

func (e *ConfigError) Unwrap() error {
	if e.Err != nil {
		return errors.Join(ErrInvalidConfig, e.Err)
	}
	return ErrInvalidConfig
}

// UnsupportedError reports an engine or CDP capability that is unavailable.
type UnsupportedError struct {
	Engine      Kind
	Method      string
	Detail      string
	Remediation string
}

func (e *UnsupportedError) Error() string {
	parts := []string{fmt.Sprintf("engine %q unsupported", e.Engine)}
	if e.Method != "" {
		parts = append(parts, "method "+e.Method)
	}
	if e.Detail != "" {
		parts = append(parts, e.Detail)
	}
	if e.Remediation != "" {
		parts = append(parts, e.Remediation)
	}
	return strings.Join(parts, ": ")
}

func (e *UnsupportedError) Unwrap() error { return ErrUnsupported }

// UnavailableError reports a missing, unreadable, or wrong-ABI engine binary.
type UnavailableError struct {
	Engine Kind
	Path   string
	Reason string
	Cause  error
}

func (e *UnavailableError) Error() string {
	if e.Path != "" {
		return fmt.Sprintf("engine %q unavailable (%s): %s", e.Engine, e.Path, e.Reason)
	}
	return fmt.Sprintf("engine %q unavailable: %s", e.Engine, e.Reason)
}

func (e *UnavailableError) Unwrap() error {
	if e.Cause != nil {
		return errors.Join(ErrUnavailable, e.Cause)
	}
	return ErrUnavailable
}

// CrashedError reports an unexpected engine exit along with bounded, redacted stderr.
type CrashedError struct {
	Engine     Kind
	StderrTail string
	Cause      error
}

func (e *CrashedError) Error() string {
	if e.StderrTail != "" {
		return fmt.Sprintf("engine %q crashed: %v (stderr: %s)", e.Engine, e.Cause, e.StderrTail)
	}
	return fmt.Sprintf("engine %q crashed: %v", e.Engine, e.Cause)
}

func (e *CrashedError) Unwrap() error {
	if e.Cause != nil {
		return errors.Join(ErrCrashed, e.Cause)
	}
	return ErrCrashed
}

// NormalizeCDPError converts CDP protocol -32601 ("method not found") errors
// into typed UnsupportedError values without hiding non-capability errors.
func NormalizeCDPError(eng Kind, method string, err error) error {
	if err == nil {
		return nil
	}
	var cdpErr *cdp.Error
	if errors.As(err, &cdpErr) && cdpErr.Code == -32601 {
		m := method
		if m == "" {
			m = cdpErr.Method
		}
		return &UnsupportedError{
			Engine:      eng,
			Method:      m,
			Detail:      cdpErr.Message,
			Remediation: "method unsupported by active engine; select chromium or omit unsupported operation",
		}
	}
	return err
}

// ToSafetyError maps typed engine errors to structured safety.SafetyError values
// while keeping system diagnostics safe for API and MCP consumers.
func ToSafetyError(err error) error {
	if err == nil {
		return nil
	}
	var se *safety.SafetyError
	if errors.As(err, &se) {
		return err
	}
	var cfgErr *ConfigError
	if errors.As(err, &cfgErr) {
		return safety.NewPolicyDenied("INVALID_ENGINE_CONFIG", cfgErr.Error())
	}
	var unsup *UnsupportedError
	if errors.As(err, &unsup) {
		details := map[string]any{
			"engine": string(unsup.Engine),
		}
		if unsup.Method != "" {
			details["method"] = unsup.Method
		}
		if unsup.Detail != "" {
			details["detail"] = unsup.Detail
		}
		if unsup.Remediation != "" {
			details["remediation"] = unsup.Remediation
		}
		nextStep := unsup.Remediation
		if nextStep == "" {
			nextStep = "select a supported browser engine or omit unsupported capability calls"
		}
		return safety.NewError(
			safety.ErrCodePolicyDenied,
			"UNSUPPORTED_ENGINE_CAPABILITY",
			unsup.Error(),
			nextStep,
			false,
			details,
		)
	}
	var unavail *UnavailableError
	if errors.As(err, &unavail) {
		details := map[string]any{
			"engine": string(unavail.Engine),
		}
		if unavail.Path != "" {
			details["path"] = unavail.Path
		}
		return safety.NewError(
			safety.ErrCodePolicyDenied,
			"ENGINE_UNAVAILABLE",
			unavail.Error(),
			"install the configured engine binary or update NABD_BROWSER_ENGINE / NABD_CHROME / NABD_LIGHTPANDA",
			false,
			details,
		)
	}
	var crashed *CrashedError
	if errors.As(err, &crashed) {
		return safety.NewError(
			safety.ErrCodeSessionDead,
			"ENGINE_CRASH",
			crashed.Error(),
			"open a new browser session explicitly",
			false,
			map[string]any{"engine": string(crashed.Engine)},
		)
	}
	return err
}
