package agent

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/engine"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

type mockDriverConn struct {
	fn func(ctx context.Context, sessionID, method string, params, result any) error
}

func (m *mockDriverConn) Call(ctx context.Context, sessionID, method string, params, result any) error {
	return m.fn(ctx, sessionID, method, params, result)
}

func (m *mockDriverConn) Subscribe(string) (<-chan cdp.Event, func()) {
	ch := make(chan cdp.Event)
	close(ch)
	return ch, func() {}
}

func TestLightpandaPageInfoFallbackAndUnsupportedCapabilityMapping(t *testing.T) {
	evalCalled := false
	conn := &mockDriverConn{
		fn: func(_ context.Context, _, method string, params, result any) error {
			switch method {
			case "Page.getNavigationHistory":
				b, _ := json.Marshal(map[string]any{
					"currentIndex": 0,
					"entries":      []map[string]any{{"url": "https://example.test/ar", "title": ""}},
				})
				return json.Unmarshal(b, result)
			case "Runtime.evaluate":
				evalCalled = true
				b, _ := json.Marshal(map[string]any{
					"result": map[string]any{"value": "عنوان عربي"},
				})
				return json.Unmarshal(b, result)
			case "Page.captureScreenshot":
				return &cdp.Error{Method: "Page.captureScreenshot", Code: -32601, Message: "Method not found"}
			}
			return nil
		},
	}

	client := &cdpClient{
		conn: conn,
		caps: engine.Capabilities{
			Engine:             engine.KindLightpanda,
			HasNavigationTitle: false,
			HasScreenshot:      true, // simulate runtime -32601 discovery even when statically enabled
		},
	}

	u, title, err := client.PageInfo(context.Background(), "SID-1")
	if err != nil {
		t.Fatal(err)
	}
	if !evalCalled || u != "https://example.test/ar" || title != "عنوان عربي" {
		t.Fatalf("unexpected PageInfo fallback: eval=%v url=%q title=%q", evalCalled, u, title)
	}

	// Chromium capability skips extra Runtime.evaluate call.
	evalCalled = false
	chromClient := &cdpClient{
		conn: conn,
		caps: engine.Capabilities{
			Engine:             engine.KindChromium,
			HasNavigationTitle: true,
		},
	}
	_, titleC, err := chromClient.PageInfo(context.Background(), "SID-1")
	if err != nil || evalCalled || titleC != "" {
		t.Fatalf("chromium must not invoke document.title fallback: eval=%v title=%q err=%v", evalCalled, titleC, err)
	}

	// CDP -32601 on Screenshot surfaces structured UNSUPPORTED_ENGINE_CAPABILITY.
	_, err = client.Screenshot(context.Background(), "SID-1")
	var se *safety.SafetyError
	if !errors.As(err, &se) || se.Code != safety.ErrCodePolicyDenied || se.Reason != "UNSUPPORTED_ENGINE_CAPABILITY" {
		t.Fatalf("expected UNSUPPORTED_ENGINE_CAPABILITY on -32601 Screenshot, got %v", err)
	}
	if se.Details["engine"] != "lightpanda" || se.Details["method"] != "Page.captureScreenshot" {
		t.Fatalf("unexpected SafetyError details: %+v", se.Details)
	}

	// Capability flag HasScreenshot=false short-circuits cleanly without fabricated PNG.
	clientNoShot := &cdpClient{
		conn: conn,
		caps: engine.Capabilities{Engine: engine.KindLightpanda, HasScreenshot: false},
	}
	_, err = clientNoShot.Screenshot(context.Background(), "SID-1")
	if !errors.As(err, &se) || se.Reason != "UNSUPPORTED_ENGINE_CAPABILITY" {
		t.Fatalf("expected UNSUPPORTED_ENGINE_CAPABILITY when HasScreenshot=false, got %v", err)
	}
}
