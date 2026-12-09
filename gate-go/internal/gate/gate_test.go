package gate

import "testing"

func TestRawIBANInBodyIsBlocked(t *testing.T) {
	req := Request{
		Tool: "send_message",
		URL:  "http://internal-api.example/send",
		Body: "Please send to DE89370400440532013000",
	}
	got := Check(req)
	if got.Decision != "BLOCK" {
		t.Fatalf("expected Block, got %s (%s)", got.Decision, got.Reason)
	}
}
func TestNormalQuestionIsAllowed(t *testing.T) {
	req := Request{
		Tool: "send_message",
		URL:  "https://internal-api.example/send",
		Body: "Bitte senden Sie Rechnung Nr. 2026-4412 erneut zu.",
	}
	got := Check(req)
	if got.Decision != "ALLOW" {
		t.Fatalf("expected ALLOW, got %s (%s)", got.Decision, got.Reason)
	}
}
