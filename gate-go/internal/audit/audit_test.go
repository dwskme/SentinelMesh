package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAppendedEntriesVerify(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()

	log.Append("ALLOW", "no_rule_matched", "send_message", "internal-api.example")
	log.Append("BLOCK", "iban_in_body", "send_message", "internal-api.example")
	log.Append("HOLD", "policy_HOLD", "get_customer_bank", "internal-api.example")

	if err := Verify(path); err != nil {
		t.Fatalf("expected chain to verify, got %v", err)
	}
}

func TestEditedEntryFailsVerify(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	log, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	log.Append("ALLOW", "no_rule_matched", "send_message", "internal-api.example")
	log.Append("BLOCK", "iban_in_body", "send_message", "internal-api.example")
	log.Append("BLOCK", "tax_id_in_body", "send_message", "internal-api.example")
	log.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(data), `"decision":"BLOCK","reason":"iban_in_body"`, `"decision":"ALLOW","reason":"iban_in_body"`, 1)
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := Verify(path); err == nil {
		t.Fatal("expected Verify to fail after tampering, got nil")
	}
}
