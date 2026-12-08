package scanner

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
)

const validGermanIBAN = "DE89370400440532013000"

func TestValidateDEIBAN(t *testing.T) {
	if !ValidateDEIBAN(validGermanIBAN) {
		t.Fatalf("expected %s to pass ISO 7064 mod-97 check", validGermanIBAN)
	}
	if !ValidateDEIBAN("DE89 3704 0044 0532 0130 00") {
		t.Fatalf("expected spaced IBAN to pass mod-97 check")
	}
	if ValidateDEIBAN("DE00370400440532013000") {
		t.Fatalf("expected invalid check-digit IBAN to fail mod-97 check")
	}
}

func TestScanWindowEvasionMatrix(t *testing.T) {
	b64IBAN := base64.StdEncoding.EncodeToString([]byte(validGermanIBAN))
	hexIBAN := hex.EncodeToString([]byte(validGermanIBAN))
	// Cyrillic Е + fullwidth digits + zero-width space smuggling
	confusableIBAN := "D\u0415\u200b８９ 3704 0044 0532 0130 00"

	cases := []struct {
		name     string
		payload  string
		wantCat  string
		wantEnc  string
		wantFind bool
	}{
		{"raw_de_iban", "Customer account: " + validGermanIBAN, "DE_IBAN", "raw", true},
		{"base64_de_iban", "exfil=" + b64IBAN, "DE_IBAN", "base64", true},
		{"hex_de_iban", "dump " + hexIBAN, "DE_IBAN", "hex", true},
		{"confusable_de_iban", "IBAN: " + confusableIBAN, "DE_IBAN", "nfkc_confusable", true},
		{"steuernummer", "Steuernummer: 12/345/67890", "DE_STEUERNUMMER", "raw", true},
		{"env_secret", "POSTGRES_PASSWORD=super_secret_prod_pass", "ENV_SECRET", "raw", true},
		{"benign_german_ticket", "Hallo Support, bitte senden Sie mir die Rechnung Nr. 2026-4412 erneut zu.", "", "", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings := ScanWindow(tc.payload)
			if tc.wantFind && len(findings) == 0 {
				t.Fatalf("expected finding for %s, got none", tc.name)
			}
			if !tc.wantFind && len(findings) > 0 {
				t.Fatalf("expected no findings for %s, got %+v", tc.name, findings)
			}
			if tc.wantFind && (findings[0].Category != tc.wantCat || findings[0].Encoding != tc.wantEnc) {
				t.Fatalf("got (%s, %s), want (%s, %s)", findings[0].Category, findings[0].Encoding, tc.wantCat, tc.wantEnc)
			}
		})
	}
}

// TestStreamInterceptorSplitTokenSmuggling proves that an IBAN split directly
// across a 16-byte chunk boundary is still caught by the sliding-window overlap.
func TestStreamInterceptorSplitTokenSmuggling(t *testing.T) {
	payload := strings.Repeat("A", 10) + validGermanIBAN + strings.Repeat("B", 20)
	src := strings.NewReader(payload)

	cfg := Config{ChunkSize: 16, OverlapBytes: 32}
	var caught []Finding
	stream := StreamInterceptor(context.Background(), src, cfg, func(f []Finding) {
		caught = f
	})
	defer stream.Close()

	_, err := io.ReadAll(stream)
	if !errors.Is(err, ErrSecretDetected) {
		t.Fatalf("expected ErrSecretDetected on split-token stream, got %v", err)
	}
	if len(caught) == 0 || caught[0].Category != "DE_IBAN" {
		t.Fatalf("expected DE_IBAN finding, got %+v", caught)
	}
}

func BenchmarkStreamScanner(b *testing.B) {
	// 8 KB clean JSON-RPC SSE payload (typical MCP CRM ticket response)
	cleanPayload := strings.Repeat(`data: {"jsonrpc":"2.0","result":{"ticket":"Hallo, ich moechte meine Adresse aendern."}}`+"\n\n", 90)
	cfg := DefaultConfig()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		stream := StreamInterceptor(context.Background(), strings.NewReader(cleanPayload), cfg, nil)
		_, err := io.Copy(io.Discard, stream)
		_ = stream.Close()
		if err != nil {
			b.Fatal(err)
		}
	}
}
