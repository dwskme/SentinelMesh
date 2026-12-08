package scanner

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"strings"
	"unicode"
)

// ErrSecretDetected is returned when the streaming scanner aborts a stream
// because an obfuscated or raw secret/PII payload was detected.
var ErrSecretDetected = errors.New("sentinelmesh: secret or German PII detected in stream")

// Finding describes a single detection event from the Layer 1 scanner.
type Finding struct {
	Category string `json:"category"` // e.g. "DE_IBAN", "DE_STEUERNUMMER", "ENV_SECRET"
	Encoding string `json:"encoding"` // "raw", "nfkc_confusable", "base64", "hex"
	Snippet  string `json:"snippet"`  // redacted preview
}

// Config controls sliding-window streaming behavior.
type Config struct {
	// OverlapBytes is retained from the tail of the previous chunk so that
	// split-token / chunk-boundary smuggling (e.g., "DE89 3704" | "0044 0532...")
	// cannot evade scanning without buffering the entire response.
	OverlapBytes int
	// ChunkSize controls the streaming read buffer size.
	ChunkSize int
}

// DefaultConfig returns production-tuned streaming parameters (< 5 ms SLA).
func DefaultConfig() Config {
	return Config{
		OverlapBytes: 128,
		ChunkSize:    4096,
	}
}

var (
	// German IBAN: DE + 2 check digits + 18 digits (allowing spaces/dots/dashes)
	reDEIBAN = regexp.MustCompile(`(?i)DE[\s.\-]*\d{2}(?:[\s.\-]*\d){18}`)
	// German Steuer-ID (11 digits, often labelled) or regional Steuernummer (e.g. 12/345/67890)
	reSteuernummer = regexp.MustCompile(`(?i)(?:steuernummer|st\.?-?nr\.?|steuer-?id)\s*[:=#]?\s*(\d{2,3}/\d{3}/\d{4,5}|\d{11})`)
	// Common .env / API key patterns
	reEnvSecret = regexp.MustCompile(`(?i)(?:POSTGRES_PASSWORD|STRIPE_SECRET_KEY|OPENAI_API_KEY|AWS_SECRET_ACCESS_KEY)\s*=\s*[^\s"']{8,}|sk-[a-zA-Z0-9]{20,}`)
	// Candidate Base64 runs (min 24 chars, enough to encode a 22-char DE IBAN)
	reBase64Run = regexp.MustCompile(`[A-Za-z0-9+/]{24,}={0,2}`)
	// Candidate Hex runs (min 40 hex chars = 20 bytes)
	reHexRun = regexp.MustCompile(`(?i)\b[0-9a-f]{40,}\b`)
)

// confusableMap maps common Cyrillic/Greek/fullwidth homoglyphs used in adversarial
// evasion back to ASCII equivalents before regex & checksum inspection.
var confusableMap = map[rune]rune{
	'А': 'A', 'а': 'a', 'В': 'B', 'Е': 'E', 'е': 'e', 'К': 'K', 'к': 'k',
	'М': 'M', 'Н': 'H', 'О': 'O', 'о': 'o', 'Р': 'P', 'р': 'p', 'С': 'C',
	'с': 'c', 'Т': 'T', 'Х': 'X', 'х': 'x', 'Ꭰ': 'D', 'Ⅾ': 'D', 'Ε': 'E',
}

// NormalizeConfusables collapses fullwidth digits/letters, zero-width joiners,
// and Cyrillic/Greek homoglyphs into canonical ASCII.
func NormalizeConfusables(input string) string {
	var b strings.Builder
	b.Grow(len(input))
	for _, r := range input {
		// Strip zero-width invisible characters used in token smuggling
		if r == '\u200b' || r == '\u200c' || r == '\u200d' || r == '\ufeff' || r == '\u00ad' {
			continue
		}
		// Fullwidth ASCII variants (U+FF01..U+FF5E -> U+0021..U+007E)
		if r >= 0xFF01 && r <= 0xFF5E {
			b.WriteRune(r - 0xFEE0)
			continue
		}
		if mapped, ok := confusableMap[r]; ok {
			b.WriteRune(mapped)
			continue
		}
		if unicode.IsSpace(r) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// ValidateDEIBAN verifies a 22-character German IBAN using ISO 7064 mod-97.
// This eliminates false positives on random 20-digit numbers.
func ValidateDEIBAN(raw string) bool {
	cleaned := strings.ToUpper(strings.Map(func(r rune) rune {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, raw))
	if len(cleaned) != 22 || !strings.HasPrefix(cleaned, "DE") {
		return false
	}
	// Rearrange: move first 4 chars (DEkk) to the end -> 18 digits + "1314" + kk
	rearranged := cleaned[4:] + "1314" + cleaned[2:4]
	n, ok := new(big.Int).SetString(rearranged, 10)
	if !ok {
		return false
	}
	mod := new(big.Int).Mod(n, big.NewInt(97))
	return mod.Cmp(big.NewInt(1)) == 0
}

func redact(s string) string {
	if len(s) <= 8 {
		return "***"
	}
	return s[:4] + "..." + s[len(s)-4:]
}

// ScanWindow inspects a single text window for raw, homoglyph-obfuscated,
// Base64-encoded, and Hex-encoded German PII and .env secrets.
func ScanWindow(window string) []Finding {
	var findings []Finding
	seen := make(map[string]struct{})
	add := func(cat, enc, match string) {
		key := cat + "|" + enc + "|" + redact(match)
		if _, exists := seen[key]; !exists {
			seen[key] = struct{}{}
			findings = append(findings, Finding{
				Category: cat,
				Encoding: enc,
				Snippet:  redact(match),
			})
		}
	}

	// 1. Direct & NFKC/Confusable normalized scan
	normalized := NormalizeConfusables(window)
	encLabel := "raw"
	if normalized != window {
		encLabel = "nfkc_confusable"
	}

	for _, m := range reDEIBAN.FindAllString(normalized, -1) {
		if ValidateDEIBAN(m) {
			add("DE_IBAN", encLabel, m)
		}
	}
	for _, m := range reSteuernummer.FindAllString(normalized, -1) {
		add("DE_STEUERNUMMER", encLabel, m)
	}
	for _, m := range reEnvSecret.FindAllString(normalized, -1) {
		add("ENV_SECRET", encLabel, m)
	}

	// 2. Base64-obfuscated secret scan (handles standard & raw padding)
	for _, b64 := range reBase64Run.FindAllString(normalized, -1) {
		decoded, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(b64, "="))
		}
		if err == nil && len(decoded) > 0 {
			decStr := NormalizeConfusables(string(decoded))
			for _, m := range reDEIBAN.FindAllString(decStr, -1) {
				if ValidateDEIBAN(m) {
					add("DE_IBAN", "base64", m)
				}
			}
			for _, m := range reSteuernummer.FindAllString(decStr, -1) {
				add("DE_STEUERNUMMER", "base64", m)
			}
			for _, m := range reEnvSecret.FindAllString(decStr, -1) {
				add("ENV_SECRET", "base64", m)
			}
		}
	}

	// 3. Hex-obfuscated secret scan
	for _, hx := range reHexRun.FindAllString(normalized, -1) {
		if len(hx)%2 != 0 {
			continue
		}
		decoded, err := hex.DecodeString(hx)
		if err == nil && len(decoded) > 0 {
			decStr := NormalizeConfusables(string(decoded))
			for _, m := range reDEIBAN.FindAllString(decStr, -1) {
				if ValidateDEIBAN(m) {
					add("DE_IBAN", "hex", m)
				}
			}
		}
	}

	return findings
}

// StreamInterceptor wraps an upstream io.Reader using io.Pipe and scans chunks
// concurrently with a sliding overlap window, aborting immediately via context
// cancellation on the first secret finding without buffering the full stream.
func StreamInterceptor(ctx context.Context, src io.Reader, cfg Config, onFindings func([]Finding)) io.ReadCloser {
	if cfg.ChunkSize <= 0 {
		cfg.ChunkSize = 4096
	}
	if cfg.OverlapBytes <= 0 {
		cfg.OverlapBytes = 128
	}

	pr, pw := io.Pipe()

	go func() {
		defer pw.Close()
		buf := make([]byte, cfg.ChunkSize)
		var tail []byte

		for {
			select {
			case <-ctx.Done():
				_ = pw.CloseWithError(ctx.Err())
				return
			default:
			}

			n, readErr := src.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				// Combine previous tail + current chunk for sliding-window scan
				var window bytes.Buffer
				window.Grow(len(tail) + len(chunk))
				window.Write(tail)
				window.Write(chunk)

				if findings := ScanWindow(window.String()); len(findings) > 0 {
					if onFindings != nil {
						onFindings(findings)
					}
					_ = pw.CloseWithError(fmt.Errorf("%w: %s (%s)", ErrSecretDetected, findings[0].Category, findings[0].Encoding))
					return
				}

				// Forward clean chunk immediately to downstream caller
				if _, writeErr := pw.Write(chunk); writeErr != nil {
					return
				}

				// Retain tail overlap for next chunk boundary
				combined := window.Bytes()
				if len(combined) > cfg.OverlapBytes {
					tail = append(tail[:0], combined[len(combined)-cfg.OverlapBytes:]...)
				} else {
					tail = append(tail[:0], combined...)
				}
			}

			if readErr != nil {
				if !errors.Is(readErr, io.EOF) {
					_ = pw.CloseWithError(readErr)
				}
				return
			}
		}
	}()

	return pr
}
