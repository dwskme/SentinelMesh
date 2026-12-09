package gate

import "strings"

type Request struct {
	Tool string
	URL  string
	Body string
}

type Result struct {
	Decision string
	Reason   string
}

// normalize removes spaces and dashes and uppercases the text,
// so "de89 3704-0044..." matches the same as "DE89370400440...".
func normalize(s string) string {
	r := strings.NewReplacer(" ", "", "-", "")
	return strings.ToUpper(r.Replace(s))
}

// Check returns BLOCK if the body contains a valid IBAN, otherwise ALLOW.
func Check(req Request) Result {
	if len(findValidIBANs(normalize(req.Body))) > 0 {
		return Result{Decision: "BLOCK", Reason: "iban_in_body"}
	}
	return Result{Decision: "ALLOW", Reason: "no_rule_matched"}
}
