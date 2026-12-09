package gate

import (
	"regexp"
	"strings"
)

// taxIDRun matches the keyword STEUERNUMMER (already uppercased and with
// spaces removed by normalize), up to 10 letters such as "IST" or "IS",
// an optional colon, then 10 to 16 digits and slashes.
var taxIDRun = regexp.MustCompile(`STEUERNUMMER[A-Z]{0,10}:?([0-9/]{10,16})`)

// findTaxIDs returns matches whose digit count is 10 or 11,
// the lengths German Steuernummern use across states.
func findTaxIDs(s string) []string {
	var found []string
	for _, m := range taxIDRun.FindAllStringSubmatch(s, -1) {
		digits := strings.ReplaceAll(m[1], "/", "")
		if len(digits) == 10 || len(digits) == 11 {
			found = append(found, m[1])
		}
	}
	return found
}
