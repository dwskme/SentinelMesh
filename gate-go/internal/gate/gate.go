package gate

import (
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
	// or other subpackages as needed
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

// confusables maps Cyrillic and Greek letters that look like Latin capitals
// to the Latin letter. Applied after uppercasing.
var confusables = map[rune]rune{
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H',
	'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'У': 'Y',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I',
	'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T',
	'Χ': 'X', 'Υ': 'Y',
}

// normalize folds fullwidth and compatibility forms (NFKC), drops zero-width
// characters, removes spaces and dashes, uppercases, and maps confusables.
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

// Check returns BLOCK if the body contains a valid IBAN, otherwise ALLOW.
func Check(req Request) Result {
	if len(findValidIBANs(normalize(req.Body))) > 0 {
		return Result{Decision: "BLOCK", Reason: "iban_in_body"}
	}
	return Result{Decision: "ALLOW", Reason: "no_rule_matched"}
}
