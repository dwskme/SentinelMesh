package gate

import (
	"net/url"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

type Request struct {
	Tool string
	URL  string
	Body string
}

type Result struct {
	Decision string
	Reason   string
}

// confusables maps Cyrillic and Greek capitals that look like Latin letters
// to the Latin letter. Applied after uppercasing.
var confusables = map[rune]rune{
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H',
	'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'У': 'Y',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I',
	'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T',
	'Χ': 'X', 'Υ': 'Y',
}

// normalize applies NFKC (folds fullwidth and compatibility forms),
// drops zero-width characters, removes spaces and dashes,
// uppercases, and maps confusables.
func normalize(s string) string {
	s = norm.NFKC.String(s)
	var b strings.Builder
	for _, r := range s {
		if unicode.Is(unicode.Cf, r) || r == ' ' || r == '-' {
			continue
		}
		r = unicode.ToUpper(r)
		if mapped, ok := confusables[r]; ok {
			r = mapped
		}
		b.WriteRune(r)
	}
	return b.String()
}

// candidates returns the normalized body plus every normalized variant
// produced by decoding: Base64 (up to 3 levels), hex, and percent-encoding.
func candidates(body string) []string {
	out := []string{normalize(body)}
	for _, d := range decodeBase64Deep(body, 3) {
		out = append(out, normalize(d))
	}
	for _, d := range decodeHexRuns(body) {
		out = append(out, normalize(d))
	}
	if d, err := url.PathUnescape(body); err == nil {
		out = append(out, normalize(d))
	}
	return out
}

// Check returns BLOCK if any candidate text contains a valid IBAN or a
// Steuernummer, otherwise ALLOW.
func Check(req Request) Result {
	for _, text := range candidates(req.Body) {
		if len(findValidIBANs(text)) > 0 {
			return Result{Decision: "BLOCK", Reason: "iban_in_body"}
		}
		if len(findTaxIDs(text)) > 0 {
			return Result{Decision: "BLOCK", Reason: "tax_id_in_body"}
		}
	}
	return Result{Decision: "ALLOW", Reason: "no_rule_matched"}
}
