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

// countingReader records how many bytes the handler has pulled from the body.
type countingReader struct {
	r     io.Reader
	count int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.count += n
	return n, err
}

// The IBAN is at the start of a 1 MB body. A streaming gate should stop
// reading once it has found a match, not consume the whole body first.
func TestStreamStopsEarlyOnMatch(t *testing.T) {
	tool, received := newFakeTool(t)
	h := NewHandler(tool.URL)

	body := "Please send to DE89370400440532013000" + strings.Repeat("A", 1<<20)
	cr := &countingReader{r: strings.NewReader(body)}
	req := httptest.NewRequest(http.MethodPost, "/proxy", cr)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	if len(*received) != 0 {
		t.Fatalf("tool received %d requests, expected 0", len(*received))
	}
	const maxRead = 64 * 1024
	if cr.count > maxRead {
		t.Fatalf("read %d bytes before blocking, expected at most %d", cr.count, maxRead)
	}
}

// An oversized body must be refused, not buffered in full.
func TestOversizedBodyIsBlocked(t *testing.T) {
	tool, received := newFakeTool(t)
	h := NewHandler(tool.URL)

	body := strings.Repeat("A", maxBodyBytes+1)
	req := httptest.NewRequest(http.MethodPost, "/proxy", strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", rec.Code)
	}
	if len(*received) != 0 {
		t.Fatalf("tool received %d requests, expected 0", len(*received))
	}
}

// A body that fails mid-read must be blocked, not forwarded.
type failingReader struct{}

func (failingReader) Read(p []byte) (int, error) {
	return 0, io.ErrUnexpectedEOF
}

func TestReadErrorIsBlocked(t *testing.T) {
	tool, received := newFakeTool(t)
	h := NewHandler(tool.URL)

	req := httptest.NewRequest(http.MethodPost, "/proxy", failingReader{})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code == http.StatusOK {
		t.Fatalf("expected a non-200 status, got %d", rec.Code)
	}
	if len(*received) != 0 {
		t.Fatalf("tool received %d requests, expected 0", len(*received))
	}
}

// An IBAN placed across the 4 KB read boundary must be caught by the
// sliding-window tail, not by either chunk alone.
func TestIBANAcrossChunkBoundaryIsBlocked(t *testing.T) {
	tool, received := newFakeTool(t)
	h := NewHandler(tool.URL)

	iban := "DE89370400440532013000"
	// Split the IBAN: 10 characters end the first 4 KB chunk, 12 start the next.
	prefix := strings.Repeat("A", chunkSize-10)
	body := prefix + iban + strings.Repeat("B", 100)

	req := httptest.NewRequest(http.MethodPost, "/proxy", strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	if len(*received) != 0 {
		t.Fatalf("tool received %d requests, expected 0", len(*received))
	}
}
