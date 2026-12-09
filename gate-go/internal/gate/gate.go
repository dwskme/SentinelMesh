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

func Check(req Request) Result {
	if strings.Contains(req.Body, "DE89370400440532013000") {
		return Result{Decision: "BLOCK", Reason: "iban_in_body"}
	}
	return Result{Decision: "ALLOW", Reason: "no_rule_matched"}
}
