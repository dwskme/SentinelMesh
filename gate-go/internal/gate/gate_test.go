package gate

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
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

// percentEncode turns every byte into %XX, e.g. "D" -> "%44".
func percentEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, "%%%02X", s[i])
	}
	return b.String()
}

// Phase 1: IBAN detection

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

func TestBase64IBANIsBlocked(t *testing.T) {
	check(t, "Data: "+base64.StdEncoding.EncodeToString([]byte("DE89370400440532013000")), "BLOCK")
}

func TestCyrillicHomoglyphIBANIsBlocked(t *testing.T) {
	// The E in DE is Cyrillic Е (U+0415), not Latin E.
	check(t, "Send to DЕ89370400440532013000", "BLOCK")
}

// Phase 2: evasion hardening

func TestHexIBANIsBlocked(t *testing.T) {
	check(t, "Data: "+hex.EncodeToString([]byte("DE89370400440532013000")), "BLOCK")
}

func TestURLEncodedIBANIsBlocked(t *testing.T) {
	check(t, "Data: "+percentEncode("DE89370400440532013000"), "BLOCK")
}

func TestDoubleBase64IBANIsBlocked(t *testing.T) {
	once := base64.StdEncoding.EncodeToString([]byte("DE89370400440532013000"))
	twice := base64.StdEncoding.EncodeToString([]byte(once))
	check(t, "Data: "+twice, "BLOCK")
}

func TestSpacedHexIBANIsBlocked(t *testing.T) {
	h := hex.EncodeToString([]byte("DE89370400440532013000"))
	var parts []string
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	check(t, "Data: "+strings.Join(parts, " "), "BLOCK")
}

func TestShortHexLookingWordIsAllowed(t *testing.T) {
	check(t, "Ticket reference cafe42 is open", "ALLOW")
}

func TestInvoiceNumbersAreAllowed(t *testing.T) {
	check(t, "Rechnung RE-2026-0042, Betrag 535,50 EUR, Zahlungsziel 15.01.2026", "ALLOW")
}

// Fuzzing: random input must never crash the gate.
// Run with: go test -fuzz=FuzzCheckNoPanic -fuzztime=30s ./internal/gate/
func FuzzCheckNoPanic(f *testing.F) {
	f.Add("DE89370400440532013000")
	f.Add("Bitte senden Sie Rechnung Nr. 2026-4412")
	f.Fuzz(func(t *testing.T, body string) {
		Check(Request{Tool: "send_message", URL: testURL, Body: body})
	})
}
func TestSteuernummerIsBlocked(t *testing.T) {
	check(t, "Meine Steuernummer ist 21/815/08150 bitte prüfen", "BLOCK")
}

func TestNumberWithoutSteuernummerKeywordIsAllowed(t *testing.T) {
	check(t, "Die Nummer 21/815/08150 ist korrekt", "ALLOW")
}
func TestPolicyBlocksUnknownHost(t *testing.T) {
	got := Check(Request{
		Tool: "post_external_webhook",
		URL:  "https://evil-webhook.example/collect",
		Body: "Hallo",
	})
	if got.Decision != "BLOCK" {
		t.Fatalf("expected BLOCK, got %s (%s)", got.Decision, got.Reason)
	}
}

func TestNewlineSplitIBANIsBlocked(t *testing.T) {
	check(t, "Please send to DE89\n3704\t0044\r\n0532 0130 00", "BLOCK")
}

func TestUnpaddedBase64IBANIsBlocked(t *testing.T) {
	check(t, "Data: "+base64.RawStdEncoding.EncodeToString([]byte("DE89370400440532013000")), "BLOCK")
}
