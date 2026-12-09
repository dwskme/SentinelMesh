package gate

import "github.com/go-pascal/iban"

// ibanLengths holds the fixed IBAN length per country (subset).
// Add a country here before we expect to detect its IBANs.
var ibanLengths = map[string]int{
	"DE": 22, "GB": 22, "FR": 27, "AT": 20,
	"CH": 21, "NL": 18, "ES": 24, "IT": 27,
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
