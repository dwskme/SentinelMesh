package proxy

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"

	"sentinelmesh/gate-go/internal/gate"
)

const (
	chunkSize = 4 << 10 // 4 KB reads
	tailSize  = 128     // overlap kept between chunks
)

// scanStream reads r in chunks and checks a sliding window of
// (previous tail + current chunk). It stops at the first match.
// It returns the bytes it has read, whether it found a match, and the reason.
func scanStream(r io.Reader) (buf []byte, blocked bool, reason string, err error) {
	var tail []byte
	chunk := make([]byte, chunkSize)
	for {
		n, readErr := r.Read(chunk)
		if n > 0 {
			buf = append(buf, chunk[:n]...)
			window := append(append([]byte{}, tail...), chunk[:n]...)
			res := gate.Check(gate.Request{Body: string(window)})
			if res.Decision != "ALLOW" {
				return buf, true, res.Reason, nil
			}
			if len(window) > tailSize {
				tail = window[len(window)-tailSize:]
			} else {
				tail = window
			}
		}
		if readErr == io.EOF {
			return buf, false, "", nil
		}
		if readErr != nil {
			return buf, false, "", readErr
		}
	}
}

// NewHandler returns an HTTP handler that streams the request body through
// the gate and forwards allowed requests to toolURL. Blocked requests get 403.
func NewHandler(toolURL string) http.Handler {
	target, err := url.Parse(toolURL)
	if err != nil {
		panic(err)
	}
	rp := httputil.NewSingleHostReverseProxy(target)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf, blocked, reason, err := scanStream(r.Body)
		if err != nil {
			http.Error(w, "cannot read body", http.StatusBadRequest)
			return
		}
		if blocked {
			http.Error(w, "blocked: "+reason, http.StatusForbidden)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(buf))
		r.ContentLength = int64(len(buf))
		rp.ServeHTTP(w, r)
	})
}
