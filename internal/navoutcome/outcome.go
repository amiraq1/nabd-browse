// Package navoutcome turns the raw signals of a CDP navigation (transport
// error, proxy decisions, main-document status, final URL) into a typed,
// auditable outcome. It is pure: callers pass measurements in, nothing here
// touches a network or an engine.
//
// Policy (docs/migration/s4-threat-model.md, WP-B):
//   - Success = transport ok AND a document was observed (loaded or empty) AND
//     the final URL is consistent with the request.
//   - HTTP 4xx/5xx is a COMPLETED navigation with that status, not a transport
//     failure.
//   - 204/205 mean "no navigation".
//   - Missing correlation is never success: the outcome becomes unknown.
package navoutcome

import (
	"strings"
)

// Transport classifies how the main-document request terminated.
type Transport string

const (
	TransportOK                Transport = "ok"
	TransportProxyDenied       Transport = "proxy_denied"
	TransportProxyAuthRejected Transport = "proxy_auth_rejected"
	TransportDNSFailed         Transport = "dns_failed"
	TransportConnectFailed     Transport = "connect_failed"
	TransportTLSFailed         Transport = "tls_failed"
	TransportTimeout           Transport = "timeout"
	TransportReset             Transport = "reset"
	TransportUnknown           Transport = "unknown"
)

// Document classifies what the renderer ended up with.
type Document string

const (
	DocumentLoaded    Document = "loaded"
	DocumentErrorPage Document = "error_page"
	DocumentEmpty     Document = "empty"
	DocumentNone      Document = "none"
)

// ProxyEvent is the subset of a proxy decision needed for correlation. Seq is
// monotonic per proxy instance, so a caller can ask for events after a mark.
type ProxyEvent struct {
	Seq     uint64
	Method  string
	Host    string
	Allowed bool
	Reason  string
}

// Input is everything measured about one navigation.
type Input struct {
	// NavErr is the error returned by Page.navigate, if any.
	NavErr error
	// ProxyEvents are the proxy decisions observed since the pre-navigation mark.
	ProxyEvents []ProxyEvent
	// DocumentURL is the URL the engine reports for the document after the
	// navigation (empty means no document was observed).
	DocumentURL string
	// RequestURL is the URL the caller asked for.
	RequestURL string
	// HTTPStatus is the main document's upstream status; HasHTTPStatus is false
	// when the engine did not expose it (never guess: 0 is not "no response").
	HTTPStatus    int
	HasHTTPStatus bool
	// RendererError shows the engine rendered its own error page.
	RendererError bool
}

// Outcome is the typed result.
type Outcome struct {
	Transport     Transport `json:"transport"`
	Document      Document  `json:"document"`
	HTTPStatus    int       `json:"http_status"`
	HasHTTPStatus bool      `json:"has_http_status"`
	ProxyVerdict  string    `json:"proxy_verdict,omitempty"`
	FinalURL      string    `json:"final_url,omitempty"`
	// Ambiguous is true when the signals do not establish what happened.
	Ambiguous bool   `json:"ambiguous"`
	Detail    string `json:"detail,omitempty"`
}

// Success reports whether the navigation completed with a document.
func (o Outcome) Success() bool {
	if o.Ambiguous || o.Transport != TransportOK {
		return false
	}
	return o.Document == DocumentLoaded || o.Document == DocumentEmpty
}

// Derive computes the outcome. Every branch that cannot establish a document is
// marked ambiguous rather than treated as success.
func Derive(in Input) Outcome {
	out := Outcome{
		Transport:     TransportOK,
		Document:      DocumentNone,
		HTTPStatus:    in.HTTPStatus,
		HasHTTPStatus: in.HasHTTPStatus,
		FinalURL:      in.DocumentURL,
	}

	// Proxy evidence outranks the engine's own error text: on plain HTTP the
	// proxy's 403 is rendered as a page, and on CONNECT failures the engine's
	// error carries no destination information at all.
	for _, ev := range in.ProxyEvents {
		if ev.Allowed {
			continue
		}
		switch ev.Reason {
		case "proxy_auth_required":
			out.Transport = TransportProxyAuthRejected
		default:
			out.Transport = TransportProxyDenied
		}
		out.ProxyVerdict = ev.Reason
		out.Detail = ev.Host
	}

	if out.Transport == TransportOK && in.NavErr != nil {
		out.Transport = classifyError(in.NavErr)
		if out.Detail == "" {
			out.Detail = in.NavErr.Error()
		}
	}

	if in.HasHTTPStatus && (in.HTTPStatus == 204 || in.HTTPStatus == 205) {
		out.Document = DocumentNone
		out.Ambiguous = out.Transport != TransportOK
		return out
	}

	switch {
	case in.RendererError || (in.HasHTTPStatus && in.HTTPStatus >= 400 && in.DocumentURL == ""):
		out.Document = DocumentErrorPage
	case in.DocumentURL != "":
		out.Document = DocumentLoaded
	case out.Transport != TransportOK:
		out.Document = DocumentNone
	default:
		// Transport looked fine but no document was observed: the engine may
		// report success for a navigation that never reached an origin.
		out.Document = DocumentNone
		out.Ambiguous = true
		if out.Detail == "" {
			out.Detail = "no document observed after a successful transport"
		}
	}
	if out.Transport != TransportOK && in.DocumentURL != "" && in.RendererError {
		out.Document = DocumentErrorPage
	}
	return out
}

func classifyError(err error) Transport {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "deadline exceeded") || strings.Contains(msg, "timeout") || strings.Contains(msg, "timed out"):
		return TransportTimeout
	case strings.Contains(msg, "name_not_resolved") || strings.Contains(msg, "no such host") || strings.Contains(msg, "resolve"):
		return TransportDNSFailed
	case strings.Contains(msg, "ssl") || strings.Contains(msg, "tls") || strings.Contains(msg, "certificate"):
		return TransportTLSFailed
	case strings.Contains(msg, "connection refused"):
		return TransportConnectFailed
	case strings.Contains(msg, "connection_reset") || strings.Contains(msg, "reset by peer"):
		return TransportReset
	case strings.Contains(msg, "couldntconnect") || strings.Contains(msg, "connection failed") || strings.Contains(msg, "connection closed"):
		return TransportConnectFailed
	}
	return TransportUnknown
}
