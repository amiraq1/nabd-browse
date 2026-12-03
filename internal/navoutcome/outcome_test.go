package navoutcome

// WP-B unit evidence: the outcome model never turns missing or contradictory
// signals into success. Every rejection case is paired with the matching
// positive control of the same class.

import (
	"context"
	"errors"
	"testing"
)

func TestDeriveSuccessCases(t *testing.T) {
	cases := []struct {
		name string
		in   Input
		want Outcome
	}{
		{
			name: "200 with document",
			in: Input{
				RequestURL: "http://fixture.test/a", DocumentURL: "http://fixture.test/a",
				HTTPStatus: 200, HasHTTPStatus: true,
			},
			want: Outcome{Transport: TransportOK, Document: DocumentLoaded, HTTPStatus: 200, HasHTTPStatus: true, FinalURL: "http://fixture.test/a"},
		},
		{
			name: "404 is a completed navigation",
			in: Input{
				RequestURL: "http://fixture.test/missing", DocumentURL: "http://fixture.test/missing",
				HTTPStatus: 404, HasHTTPStatus: true,
			},
			want: Outcome{Transport: TransportOK, Document: DocumentLoaded, HTTPStatus: 404, HasHTTPStatus: true, FinalURL: "http://fixture.test/missing"},
		},
		{
			name: "500 is a completed navigation",
			in: Input{
				RequestURL: "http://fixture.test/boom", DocumentURL: "http://fixture.test/boom",
				HTTPStatus: 500, HasHTTPStatus: true,
			},
			want: Outcome{Transport: TransportOK, Document: DocumentLoaded, HTTPStatus: 500, HasHTTPStatus: true, FinalURL: "http://fixture.test/boom"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Derive(c.in)
			if got != c.want {
				t.Fatalf("Derive = %+v, want %+v", got, c.want)
			}
			if !got.Success() {
				t.Fatalf("outcome %+v should be a success", got)
			}
		})
	}
}

func TestDeriveFailureCases(t *testing.T) {
	cases := []struct {
		name          string
		in            Input
		wantTransport Transport
		wantDocument  Document
	}{
		{
			name:          "proxy denied loopback",
			in:            Input{RequestURL: "http://127.0.0.1/x", ProxyEvents: []ProxyEvent{{Seq: 1, Method: "GET", Host: "127.0.0.1", Allowed: false, Reason: "loopback destination"}}},
			wantTransport: TransportProxyDenied,
			wantDocument:  DocumentNone,
		},
		{
			name:          "proxy policy denied private range",
			in:            Input{RequestURL: "http://10.0.0.1/x", ProxyEvents: []ProxyEvent{{Seq: 2, Method: "GET", Host: "10.0.0.1", Allowed: false, Reason: "private destination"}}},
			wantTransport: TransportProxyDenied,
			wantDocument:  DocumentNone,
		},
		{
			name:          "proxy auth rejected",
			in:            Input{RequestURL: "http://fixture.test/x", ProxyEvents: []ProxyEvent{{Seq: 3, Method: "GET", Host: "fixture.test", Allowed: false, Reason: "proxy_auth_required"}}},
			wantTransport: TransportProxyAuthRejected,
			wantDocument:  DocumentNone,
		},
		{
			name:          "dns failure",
			in:            Input{RequestURL: "http://nope.invalid/x", NavErr: errors.New("net error: ERR_NAME_NOT_RESOLVED")},
			wantTransport: TransportDNSFailed,
			wantDocument:  DocumentNone,
		},
		{
			name:          "connection refused",
			in:            Input{RequestURL: "http://fixture.test/x", NavErr: errors.New("dial tcp 203.0.113.5:80: connect: connection refused")},
			wantTransport: TransportConnectFailed,
			wantDocument:  DocumentNone,
		},
		{
			name:          "tls handshake failure",
			in:            Input{RequestURL: "https://fixture.test/x", NavErr: errors.New("SSL handshake failed")},
			wantTransport: TransportTLSFailed,
			wantDocument:  DocumentNone,
		},
		{
			name:          "timeout",
			in:            Input{RequestURL: "http://fixture.test/slow", NavErr: context.DeadlineExceeded},
			wantTransport: TransportTimeout,
			wantDocument:  DocumentNone,
		},
		{
			name:          "connection reset",
			in:            Input{RequestURL: "http://fixture.test/x", NavErr: errors.New("read: connection reset by peer")},
			wantTransport: TransportReset,
			wantDocument:  DocumentNone,
		},
		{
			name:          "204 means no navigation",
			in:            Input{RequestURL: "http://fixture.test/empty", HTTPStatus: 204, HasHTTPStatus: true},
			wantTransport: TransportOK,
			wantDocument:  DocumentNone,
		},
		{
			name:          "engine error page",
			in:            Input{RequestURL: "http://fixture.test/x", DocumentURL: "about:blank", RendererError: true},
			wantTransport: TransportOK,
			wantDocument:  DocumentErrorPage,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Derive(c.in)
			if got.Transport != c.wantTransport || got.Document != c.wantDocument {
				t.Fatalf("Derive = %+v, want transport=%s document=%s", got, c.wantTransport, c.wantDocument)
			}
			if got.Success() {
				t.Fatalf("outcome %+v must not be a success", got)
			}
		})
	}
}

// The false-success regression: the engine reports no error and no document.
// That is ambiguous, never success.
func TestDeriveMissingDocumentIsAmbiguousNotSuccess(t *testing.T) {
	got := Derive(Input{RequestURL: "http://fixture.test/page"})
	if got.Ambiguous != true {
		t.Fatalf("outcome = %+v, want Ambiguous", got)
	}
	if got.Success() {
		t.Fatalf("outcome = %+v, must not be success", got)
	}
	// Negative control: the same input with a document IS a success, so the
	// assertion above is about the missing signal and not about the helper.
	ok := Derive(Input{RequestURL: "http://fixture.test/page", DocumentURL: "http://fixture.test/page"})
	if !ok.Success() || ok.Ambiguous {
		t.Fatalf("control outcome = %+v, want success", ok)
	}
}

// A denied proxy event outranks a nil engine error even when the engine claims
// a document, because the document would be the proxy's own error page.
func TestProxyEvidenceOutranksEngineSuccess(t *testing.T) {
	got := Derive(Input{
		RequestURL:  "http://169.254.169.254/latest/meta-data",
		DocumentURL: "http://169.254.169.254/latest/meta-data",
		ProxyEvents: []ProxyEvent{{Seq: 9, Method: "GET", Host: "169.254.169.254", Allowed: false, Reason: "link-local destination"}},
	})
	if got.Transport != TransportProxyDenied || got.Success() {
		t.Fatalf("outcome = %+v, want proxy_denied and not success", got)
	}
}
