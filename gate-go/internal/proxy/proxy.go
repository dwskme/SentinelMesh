package proxy

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"

	"sentinelmesh/gate-go/internal/gate"
)

const (
	chunkSize    = 4 << 10 // 4 KB reads
	tailSize     = 128     // overlap kept between chunks
	maxBodyBytes = 1 << 20 // 1 MB limit per request body
)

var errTooLarge = errors.New("body too large")

// scanStream reads r in chunks and checks a sliding window of
// (previous tail + current chunk) against the gate. It stops at the first
// match and refuses bodies larger than maxBodyBytes.
// checkURL is the destination the policy judges.
func scanStream(r io.Reader, checkURL string) (buf []byte, blocked bool, reason string, err error) {
	if res := gate.Check(gate.Request{URL: checkURL}); res.Decision != "ALLOW" {
		return nil, true, res.Reason, nil
	}
	var tail []byte
	chunk := make([]byte, chunkSize)
	for {
		n, readErr := r.Read(chunk)
		if n > 0 {
			if len(buf)+n > maxBodyBytes {
				return buf, true, "body_too_large", errTooLarge
			}
			buf = append(buf, chunk[:n]...)
			window := append(append([]byte{}, tail...), chunk[:n]...)
			res := gate.Check(gate.Request{URL: checkURL, Body: string(window)})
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

// NewHandler streams the request body through the gate and forwards allowed
// requests to toolURL. checkURL is the destination the policy judges; in
// production both are the same. Oversized bodies get 413, read errors get
// 400, and blocked requests get 403.
func NewHandler(toolURL, checkURL string) http.Handler {
	target, err := url.Parse(toolURL)
	if err != nil {
		panic(err)
	}
	rp := httputil.NewSingleHostReverseProxy(target)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf, blocked, reason, err := scanStream(r.Body, checkURL)
		if err == errTooLarge {
			http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
			return
		}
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
