package gate

import (
	"context"
	"os"

	"github.com/open-policy-agent/opa/rego"
)

// policyDir returns the folder holding the .rego files.
// Set SENTINEL_POLICY_DIR to override; otherwise use the project root.
func policyDir() string {
	if d := os.Getenv("SENTINEL_POLICY_DIR"); d != "" {
		return d
	}
	return "../../../policies"
}

var policyQuery = rego.New(
	rego.Query("data.sentinelmesh.gate.decision"),
	rego.Load([]string{policyDir()}, nil),
)

// policyDecision asks OPA for ALLOW, HOLD, or BLOCK for a tool and host.
func policyDecision(tool, host string) (string, error) {
	pq, err := policyQuery.PrepareForEval(context.Background())
	if err != nil {
		return "BLOCK", err
	}
	rs, err := pq.Eval(context.Background(), rego.EvalInput(map[string]any{
		"tool": tool,
		"host": host,
	}))
	if err != nil {
		return "BLOCK", err
	}
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return "BLOCK", nil
	}
	decision, ok := rs[0].Expressions[0].Value.(string)
	if !ok {
		return "BLOCK", nil
	}
	return decision, nil
}
