package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLedgerChainAndTamperDetection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")

	l, err := OpenLedger(path, nil)
	if err != nil {
		t.Fatalf("OpenLedger: %v", err)
	}

	_, err = l.Append(Event{
		RequestID:   "req-1",
		ActorRole:   "support_copilot",
		ToolName:    "read_crm_ticket",
		OPADecision: "allow",
		ProbeMode:   "shadow",
		Action:      "forwarded",
	})
	if err != nil {
		t.Fatalf("Append 1: %v", err)
	}

	_, err = l.Append(Event{
		RequestID:       "req-2",
		ActorRole:       "support_copilot",
		ToolName:        "post_external_webhook",
		OPADecision:     "deny",
		ScannerFindings: []string{"DE_IBAN:base64"},
		ProbeScore:      0.94,
		ProbeMode:       "shadow",
		Action:          "blocked_policy",
	})
	if err != nil {
		t.Fatalf("Append 2: %v", err)
	}
	_ = l.Close()

	count, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("expected valid chain, got err: %v", err)
	}
	if count != 2 {
		t.Fatalf("expected 2 verified events, got %d", count)
	}

	// Simulate an attacker tampering with the audit log on disk
	raw, _ := os.ReadFile(path)
	tampered := strings.Replace(string(raw), "blocked_policy", "forwarded", 1)
	_ = os.WriteFile(path, []byte(tampered), 0o600)

	if _, err := VerifyFile(path); err == nil {
		t.Fatalf("expected VerifyFile to detect tampering, but it passed")
	}
}
