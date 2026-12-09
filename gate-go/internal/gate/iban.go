package gate

import (
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"

	"github.com/go-pascal/iban"
)

// ibanLengths: fixed IBAN length per country (subset). Add countries as needed.
var ibanLengths = map[string]int{
	"DE": 22, "GB": 22, "FR": 27, "AT": 20,
	"CH": 21, "NL": 18, "ES": 24, "IT": 27,
}

// b64Run: a run of 16+ Base64 characters (standard or URL-safe). Case-sensitive, so it runs on the raw body.
var b64Run = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)

// hexRun: 8+ hex byte pairs, optionally separated by single spaces.
var hexRun = regexp.MustCompile(`(?:[0-9A-Fa-f]{2}(?: [0-9A-Fa-f]{2}){7,}|(?:[0-9A-Fa-f]{2}){8,})`)

// decodeBase64Runs finds Base64-looking runs, decodes them, and returns the text.
// Supports padded, unpadded, and URL-safe Base64. Runs that aren't valid Base64 are skipped.
func decodeBase64Runs(s string) []string {
	var out []string
	for _, run := range b64Run.FindAllString(s, -1) {
		trimmed := strings.TrimRight(run, "=")
		if b, err := base64.RawStdEncoding.DecodeString(trimmed); err == nil {
			out = append(out, string(b))
			continue
		}
		if b, err := base64.RawURLEncoding.DecodeString(trimmed); err == nil {
			out = append(out, string(b))
		}
	}
	return out
}

// decodeBase64Deep decodes Base64 recursively, up to depth levels,
// so double-encoded payloads are also found.
func decodeBase64Deep(s string, depth int) []string {
	if depth == 0 {
		return nil
	}
	var out []string
	for _, d := range decodeBase64Runs(s) {
		out = append(out, d)
		out = append(out, decodeBase64Deep(d, depth-1)...)
	}
	return out
}

// decodeHexRuns finds hex-looking runs, strips spaces, decodes them,
// and returns the text. Runs that aren't valid hex are skipped.
func decodeHexRuns(s string) []string {
	var out []string
	for _, run := range hexRun.FindAllString(s, -1) {
		clean := strings.ReplaceAll(run, " ", "")
		if b, err := hex.DecodeString(clean); err == nil {
			out = append(out, string(b))
		}
	}
	return out
}

// validIBAN asks the library whether a string is a correct IBAN.
func validIBAN(s string) bool {
	ok, _, err := iban.IsCorrectIban(s, false)
	return err == nil && ok
}

// isIBANStart checks for the 2 letters + 2 digits prefix, e.g. "GB82".
func isIBANStart(s string) bool {
	return s[0] >= 'A' && s[0] <= 'Z' &&
		s[1] >= 'A' && s[1] <= 'Z' &&
		s[2] >= '0' && s[2] <= '9' &&
		s[3] >= '0' && s[3] <= '9'
}

// findValidIBANs scans uppercase, space-free text.
// For each IBAN-shaped prefix, it checks only the known length for that country.
func findValidIBANs(s string) []string {
	var found []string
	for i := 0; i+4 <= len(s); i++ {
		if !isIBANStart(s[i : i+4]) {
			continue
		}
		n, ok := ibanLengths[s[i:i+2]]
		if !ok || i+n > len(s) {
			continue
		}
		if validIBAN(s[i : i+n]) {
			found = append(found, s[i:i+n])
			i += n - 1
		}
	}
	return found
}
