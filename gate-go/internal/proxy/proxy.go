package proxy

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"

	"sentinelmesh/gate-go/internal/gate"
)

// NewHandler returns an HTTP handler that checks each request body with the
// gate and forwards allowed requests to toolURL. Blocked requests get 403.
func NewHandler(toolURL string) http.Handler {
	target, err := url.Parse(toolURL)
	if err != nil {
		panic(err) // misconfiguration at startup, fail loudly
	}
	rp := httputil.NewSingleHostReverseProxy(target)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "cannot read body", http.StatusBadRequest)
			return
		}
		res := gate.Check(gate.Request{Tool: r.URL.Path, URL: toolURL, Body: string(body)})
		if res.Decision != "ALLOW" {
			http.Error(w, "blocked: "+res.Reason, http.StatusForbidden)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		rp.ServeHTTP(w, r)
	})
}
