package egress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/amiraq1/nabd-browse/internal/cdp"
	"github.com/amiraq1/nabd-browse/internal/engine"
)

// ChromeProber runs the real engine WITHOUT any proxy or network-hardening
// flag (cdp.Options.ProbeNoProxy) and makes it try the canaries directly: an
// HTTP navigation (TCP) and an RTCPeerConnection with a STUN server (UDP).
//
// Options must carry the same ExecPath, NoSandbox and Prefix (the confinement
// wrapper) as a real session; otherwise the probe says nothing about it.
type ChromeProber struct {
	Options cdp.Options
	// AttemptTimeout bounds each attempt. A timed-out attempt still counts as
	// dispatched (a packet-dropping confinement makes connections hang);
	// the verdict then rests on the canary counters. Default 10s.
	AttemptTimeout time.Duration
}

const probeUDPJS = `(async()=>{
 try{
  const pc=new RTCPeerConnection({iceServers:[{urls:'stun:%s'}]});
  pc.createDataChannel('x');
  await pc.setLocalDescription(await pc.createOffer());
  await new Promise(r=>setTimeout(r,3500));
  const state=pc.iceGatheringState;
  pc.close();
  return {udp_attempted:typeof state==='string'&&state!=='',gathering_state:state};
 }catch(e){return {udp_attempted:false,error:String(e)}}
})()`

func probeOptions(o cdp.Options) cdp.Options {
	o.ProbeNoProxy = true
	o.ProxyAddr = ""
	o.UserDataDir = ""
	return o
}

// Probe implements Prober.
func (p ChromeProber) Probe(ctx context.Context, t Target) error {
	o := probeOptions(p.Options)
	at := p.AttemptTimeout
	if at <= 0 {
		at = 10 * time.Second
	}
	// The canary probe must exercise the SAME engine a real session would use.
	b, _, err := engine.Launch(ctx, o)
	if err != nil {
		return fmt.Errorf("probe engine did not start: %w", err)
	}
	defer b.Close()
	page, err := b.NewPage(ctx)
	if err != nil {
		return fmt.Errorf("probe page: %w", err)
	}

	// TCP: التنقل المباشر إلى الكناري. فشل التنقل (ERR_*) أو انتهاء مهلته نتيجة صالحة؛
	// تعذّر إرسال الأمر نفسه ليس كذلك.
	nctx, cancel := context.WithTimeout(ctx, at)
	nerr := page.Navigate(nctx, "http://"+t.TCPAddr+"/canary")
	cancel()
	var navErr *cdp.NavError
	switch {
	case nerr == nil, errors.As(nerr, &navErr), errors.Is(nerr, context.DeadlineExceeded) && ctx.Err() == nil:
	default:
		return fmt.Errorf("tcp attempt was not dispatched: %w", nerr)
	}

	// UDP: هدف منفصل على about:blank بعد اكتمال تحميله حتى لا يتقاطع تنقّل TCP
	// (أو صفحة خطأ المتصفح اللاحقة) مع Runtime.evaluate.
	udpPage, err := b.NewPage(ctx)
	if err != nil {
		return fmt.Errorf("udp probe page: %w", err)
	}
	bctx, cancel := context.WithTimeout(ctx, at)
	berr := udpPage.Navigate(bctx, "about:blank")
	cancel()
	if berr != nil {
		return fmt.Errorf("udp probe about:blank: %w", berr)
	}

	// STUN إلى الكناري عبر WebRTC (لا اتصال مباشر ما لم تُعطَّل السياسة).
	ectx, cancel := context.WithTimeout(ctx, at+5*time.Second)
	defer cancel()
	v, err := udpPage.Eval(ectx, fmt.Sprintf(probeUDPJS, t.UDPAddr))
	if err != nil {
		return fmt.Errorf("udp attempt was not dispatched: %w", err)
	}
	var out struct {
		Attempted bool   `json:"udp_attempted"`
		Error     string `json:"error"`
	}
	if err := json.Unmarshal(v, &out); err != nil || !out.Attempted {
		return fmt.Errorf("udp attempt did not run (WebRTC unavailable?): %v %s", err, out.Error)
	}
	return nil
}
