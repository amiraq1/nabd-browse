package engine

import (
	"context"

	"github.com/amiraq1/nabd-browse/internal/safety"
)

// LightpandaStub is the Phase B placeholder before the Phase C Lightpanda adapter lands.
type LightpandaStub struct{}

// NewLightpandaStub constructs the placeholder Lightpanda engine entry.
func NewLightpandaStub() *LightpandaStub { return &LightpandaStub{} }

// Name returns KindLightpanda.
func (l *LightpandaStub) Name() Kind { return KindLightpanda }

func (l *LightpandaStub) unsupportedErr(method string) error {
	return &UnsupportedError{
		Engine:      KindLightpanda,
		Method:      method,
		Detail:      "lightpanda adapter is not implemented yet (scheduled for Phase C)",
		Remediation: "use chromium or auto (which selects chromium in Phase B)",
	}
}

// ProbeBinary fails explicitly until Phase C implements discovery and validation.
func (l *LightpandaStub) ProbeBinary(_ context.Context, _ ResolvedConfig) (string, error) {
	return "", l.unsupportedErr("engine.ProbeBinary")
}

// Launch fails explicitly until Phase C implements the supervised WebSocket launcher.
func (l *LightpandaStub) Launch(_ context.Context, _ LaunchOptions) (Process, error) {
	return nil, l.unsupportedErr("engine.Launch")
}

// Probe fails explicitly until Phase C/D implement Lightpanda capability probing.
func (l *LightpandaStub) Probe(_ context.Context, _ safety.CDPConn) (Capabilities, error) {
	return Capabilities{Engine: KindLightpanda}, l.unsupportedErr("engine.Probe")
}
