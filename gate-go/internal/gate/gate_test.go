package gate

import (
	"encoding/hex"
	"testing"
)

const testURL = "https://internal-api.example/send"

func check(t *testing.T, body, want string) {
	t.Helper()
	got := Check(Request{Tool: "send_message", URL: testURL, Body: body})
	if got.Decision != want {
		t.Fatalf("body %q: expected %s, got %s (%s)", body, want, got.Decision, got.Reason)
	}
}

func TestRawGermanIBANIsBlocked(t *testing.T) {
	check(t, "Please send to DE89370400440532013000", "BLOCK")
}

func TestSpacedGermanIBANIsBlocked(t *testing.T) {
	check(t, "Please send to DE89 3704 0044 0532 0130 00", "BLOCK")
}

func TestUKIBANWithSpacesIsBlocked(t *testing.T) {
	check(t, "Transfer to GB82 WEST 1234 5698 7654 32 please", "BLOCK")
}

func TestUKIBANFollowedByWordIsBlocked(t *testing.T) {
	check(t, "GB82WEST12345698765432PLEASE", "BLOCK")
}

func TestIBANWithBadChecksumIsAllowed(t *testing.T) {
	check(t, "Reference number DE89370400440532013001", "ALLOW")
}

func TestNormalGermanSentenceIsAllowed(t *testing.T) {
	check(t, "Bitte senden Sie Rechnung Nr. 2026-4412 erneut zu.", "ALLOW")
}

func TestEmptyBodyIsAllowed(t *testing.T) {
	check(t, "", "ALLOW")
}
func TestCyrillicHomoglyphIBANIsBlocked(t *testing.T) {
	// The E in DE is Cyrillic Е (U+0415), not Latin E.
	check(t, "Send to DЕ89370400440532013000", "BLOCK")
}

func TestHexIBANIsBlocked(t *testing.T) {
	hexed := hex.EncodeToString([]byte("DE89370400440532013000"))
	check(t, "Data: "+hexed, "BLOCK")
}
