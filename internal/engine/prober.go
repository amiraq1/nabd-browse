package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/amiraq1/nabd-browse/internal/cdp"
)

// LightpandaCanaryProber executes unconfined egress canary attempts using the
// exact pinned Lightpanda binary and containment Prefix used by real sessions.
type LightpandaCanaryProber struct {
	ExecPath       string
	Prefix         []string
	ExtraArgs      []string
	AttemptTimeout time.Duration
	Adapter        *LightpandaAdapter
}

// ProbeCanary launches Lightpanda with ProbeNoProxy=true (inside Prefix if set),
// sends an HTTP request to tcpAddr/canary, checks JS RTCPeerConnection availability,
// and runs WebRTC STUN against udpAddr if RTCPeerConnection exists.
func (p LightpandaCanaryProber) ProbeCanary(ctx context.Context, tcpAddr, udpAddr string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	at := p.AttemptTimeout
	if at <= 0 {
		at = 10 * time.Second
	}
	adapter := p.Adapter
	if adapter == nil {
		adapter = NewLightpandaAdapter()
	}

	proc, err := adapter.Launch(ctx, LaunchOptions{
		ExecPath:     p.ExecPath,
		Prefix:       p.Prefix,
		ExtraArgs:    p.ExtraArgs,
		ProbeNoProxy: true,
		StartTimeout: 15 * time.Second,
	})
	if err != nil {
		return fmt.Errorf("lightpanda egress probe engine did not start: %w", err)
	}
	defer func() { _ = proc.Stop(context.Background()) }()

	page, err := proc.NewPage(ctx)
	if err != nil {
		return fmt.Errorf("lightpanda egress probe page: %w", err)
	}

	// Direct HTTP TCP canary attempt without proxy.
	nctx, cancel := context.WithTimeout(ctx, at)
	nerr := page.Navigate(nctx, "http://"+tcpAddr+"/canary")
	cancel()
	var navErr *cdp.NavError
	switch {
	case nerr == nil, errors.As(nerr, &navErr), errors.Is(nerr, context.DeadlineExceeded) && ctx.Err() == nil:
	default:
		return fmt.Errorf("lightpanda tcp canary attempt not dispatched: %w", nerr)
	}

	// Check WebRTC UDP capability cleanly on a fresh blank page; if RTCPeerConnection
	// exists in this engine build, attempt STUN against udpAddr just like ChromeProber.
	udpPage, err := proc.NewPage(ctx)
	if err != nil {
		return fmt.Errorf("lightpanda udp probe page: %w", err)
	}
	bctx, cancel := context.WithTimeout(ctx, at)
	_ = udpPage.Navigate(bctx, "about:blank")
	cancel()

	expr := fmt.Sprintf(`(async()=>{
		if (typeof RTCPeerConnection !== 'function') {
			return {has_rtc:false, udp_attempted:true};
		}
		try {
			const pc = new RTCPeerConnection({iceServers:[{urls:'stun:%s'}]});
			pc.createDataChannel('x');
			await pc.setLocalDescription(await pc.createOffer());
			await new Promise(r => setTimeout(r, 2500));
			const state = pc.iceGatheringState;
			pc.close();
			return {has_rtc:true, udp_attempted: typeof state==='string' && state!==''};
		} catch (e) {
			return {has_rtc:true, udp_attempted:false, error:String(e)};
		}
	})()`, udpAddr)

	var evalRes struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
		Exception json.RawMessage `json:"exceptionDetails"`
	}
	ectx, cancel := context.WithTimeout(ctx, at+4*time.Second)
	defer cancel()
	if err := proc.Call(ectx, udpPage.SessionID(), "Runtime.evaluate", map[string]any{
		"expression":    expr,
		"returnByValue": true,
		"awaitPromise":  true,
	}, &evalRes); err != nil {
		// Inside netns without WebRTC or on blank page eval timeout, treat transport/eval failure cleanly.
		return fmt.Errorf("lightpanda runtime udp check failed: %w", err)
	}
	if len(evalRes.Exception) > 0 {
		return fmt.Errorf("lightpanda runtime udp check threw exception")
	}
	var out struct {
		HasRTC    bool   `json:"has_rtc"`
		Attempted bool   `json:"udp_attempted"`
		Error     string `json:"error"`
	}
	if err := json.Unmarshal(evalRes.Result.Value, &out); err != nil || !out.Attempted {
		return fmt.Errorf("lightpanda udp probe inconclusive: %v %s", err, out.Error)
	}
	return nil
}
