package gate

import (
	"context"
	"os"
	"sync"

	"github.com/open-policy-agent/opa/rego"
)

// policyDir returns the folder holding the .rego files.
func policyDir() string {
	return os.Getenv("SENTINEL_POLICY_DIR")
}

var (
	policyOnce     sync.Once
	preparedPolicy rego.PreparedEvalQuery
	policyErr      error
)

func getPreparedPolicy() (rego.PreparedEvalQuery, error) {
	policyOnce.Do(func() {
		r := rego.New(
			rego.Query("data.sentinelmesh.gate.decision"),
			rego.Load([]string{policyDir()}, nil),
		)
		preparedPolicy, policyErr = r.PrepareForEval(context.Background())
	})
	return preparedPolicy, policyErr
}

// policyDecision asks OPA for ALLOW, HOLD, or BLOCK for a tool and host.
func policyDecision(tool, host string) (string, error) {
	pq, err := getPreparedPolicy()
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
