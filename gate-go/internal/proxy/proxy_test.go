package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
)

// newFakeTool starts a tool server that records whether it was called
// and what body it received.
func newFakeTool(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	var received []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		received = append(received, string(b))
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("tool ok"))
	}))
	t.Cleanup(srv.Close)
	return srv, &received
}

// post sends a body through the gate handler and returns the status code.
func post(t *testing.T, h http.Handler, body string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/proxy", strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

// Step 1: an allowed request reaches the tool.
func TestAllowedRequestIsForwarded(t *testing.T) {
	tool, received := newFakeTool(t)
	h := NewHandler(tool.URL)

	code := post(t, h, "Bitte senden Sie Rechnung Nr. 2026-4412 erneut zu.")

	if code != http.StatusOK {
		t.Fatalf("expected 200, got %d", code)
	}
	if len(*received) != 1 {
		t.Fatalf("expected tool to receive 1 request, got %d", len(*received))
	}
}

// Step 2: a blocked request never reaches the tool.
func TestBlockedRequestIsNotForwarded(t *testing.T) {
	tool, received := newFakeTool(t)
	h := NewHandler(tool.URL)

	code := post(t, h, "Please send to DE89370400440532013000")

	if code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", code)
	}
	if len(*received) != 0 {
		t.Fatalf("tool received %d requests, expected 0 (leak!)", len(*received))
	}
}

// chunkedBody delivers the body in fixed-size pieces, like a real stream.
func chunkedBody(s string, size int) io.Reader {
	return iotest.OneByteReader(strings.NewReader(s)) // size 1 is the hardest case
}

// Step 4: an IBAN split across chunks must still be blocked.
func TestSplitAcrossChunksIsBlocked(t *testing.T) {
	tool, received := newFakeTool(t)
	h := NewHandler(tool.URL)

	// The IBAN is split across many small reads, so no single read holds all of it.
	body := chunkedBody("Please send to DE89370400440532013000", 1)
	req := httptest.NewRequest(http.MethodPost, "/proxy", body)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	if len(*received) != 0 {
		t.Fatalf("tool received %d requests, expected 0 (leak!)", len(*received))
	}
}
