package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
)

const checkURL = "https://internal-api.example/send"

// newFakeTool starts a tool server that records each body it receives.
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

// post sends a body through the handler and returns the status code.
func post(t *testing.T, h http.Handler, body string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/proxy", strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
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

// failingReader always fails mid-read.
type failingReader struct{}

func (failingReader) Read(p []byte) (int, error) {
	return 0, io.ErrUnexpectedEOF
}

func TestAllowedRequestIsForwarded(t *testing.T) {
	tool, received := newFakeTool(t)
	h := NewHandler(tool.URL, checkURL)

	code := post(t, h, "Bitte senden Sie Rechnung Nr. 2026-4412 erneut zu.")

	if code != http.StatusOK {
		t.Fatalf("expected 200, got %d", code)
	}
	if len(*received) != 1 {
		t.Fatalf("expected tool to receive 1 request, got %d", len(*received))
	}
}

func TestBlockedRequestIsNotForwarded(t *testing.T) {
	tool, received := newFakeTool(t)
	h := NewHandler(tool.URL, checkURL)

	code := post(t, h, "Please send to DE89370400440532013000")

	if code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", code)
	}
	if len(*received) != 0 {
		t.Fatalf("tool received %d requests, expected 0 (leak!)", len(*received))
	}
}

func TestSplitAcrossChunksIsBlocked(t *testing.T) {
	tool, received := newFakeTool(t)
	h := NewHandler(tool.URL, checkURL)

	body := iotest.OneByteReader(strings.NewReader("Please send to DE89370400440532013000"))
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

func TestStreamStopsEarlyOnMatch(t *testing.T) {
	tool, received := newFakeTool(t)
	h := NewHandler(tool.URL, checkURL)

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

func TestIBANAcrossChunkBoundaryIsBlocked(t *testing.T) {
	tool, received := newFakeTool(t)
	h := NewHandler(tool.URL, checkURL)

	iban := "DE89370400440532013000"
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

func TestOversizedBodyIsBlocked(t *testing.T) {
	tool, received := newFakeTool(t)
	h := NewHandler(tool.URL, checkURL)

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

func TestReadErrorIsBlocked(t *testing.T) {
	tool, received := newFakeTool(t)
	h := NewHandler(tool.URL, checkURL)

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

func TestEmptyBodyToUnknownHostIsBlocked(t *testing.T) {
	tool, received := newFakeTool(t)
	h := NewHandler(tool.URL, "https://evil-webhook.example/collect")

	req := httptest.NewRequest(http.MethodGet, "/proxy", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	if len(*received) != 0 {
		t.Fatalf("tool received %d requests, expected 0 (leak!)", len(*received))
	}
}
