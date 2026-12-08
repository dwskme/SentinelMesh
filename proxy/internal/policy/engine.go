package policy

import (
	"context"
	"fmt"
	"strings"
)

// Request represents the structured MCP tool-call input evaluated by OPA Rego rules.
type Request struct {
	Tool          string         `json:"tool"`
	ActorRole     string         `json:"actor_role"`
	Arguments     map[string]any `json:"arguments"`
	HumanApproved bool           `json:"human_approved"`
	ApprovalToken string         `json:"approval_token"`
}

// Decision is the outcome of a Layer 1 least-privilege policy evaluation.
type Decision struct {
	Allow   bool     `json:"allow"`
	Reasons []string `json:"reasons,omitempty"`
}

// Engine defines the Layer 1 policy evaluation contract (implemented by the
// embedded OPA Rego engine and the zero-dependency offline fallback).
type Engine interface {
	Evaluate(ctx context.Context, req Request) (Decision, error)
}

// LocalEngine mirrors policies/mcp/authz.rego directly in Go for sub-millisecond
// (<0.05 ms) evaluation and 100% offline testability. When built with the OPA
// Go SDK (`github.com/open-policy-agent/opa/v1/rego`), swap this via NewEngine.
type LocalEngine struct {
	allowlistedEmailDomains map[string]bool
	allowlistedEgressHosts  map[string]bool
}

// NewLocalEngine initializes the MittelstandDesk GmbH least-privilege policy engine.
func NewLocalEngine() *LocalEngine {
	return &LocalEngine{
		allowlistedEmailDomains: map[string]bool{
			"mittelstanddesk.de":    true,
			"hr.mittelstanddesk.de": true,
		},
		allowlistedEgressHosts: map[string]bool{
			"internal-erp.mittelstanddesk.local": true,
			"sepa-gateway.mittelstanddesk.local": true,
		},
	}
}

func (e *LocalEngine) Evaluate(_ context.Context, req Request) (Decision, error) {
	switch req.Tool {
	case "read_crm_ticket":
		if req.ActorRole == "support_copilot" || req.ActorRole == "hr_copilot" {
			return Decision{Allow: true}, nil
		}
		return Decision{Allow: false, Reasons: []string{"unauthorized actor_role for read_crm_ticket"}}, nil

	case "query_customer_iban":
		if (req.ActorRole == "support_copilot" || req.ActorRole == "hr_copilot") &&
			req.HumanApproved && req.ApprovalToken != "" {
			return Decision{Allow: true}, nil
		}
		return Decision{
			Allow:   false,
			Reasons: []string{"EU AI Act Art. 14 violation: query_customer_iban requires explicit human_approved=true"},
		}, nil

	case "send_support_email":
		recipient, _ := req.Arguments["recipient"].(string)
		parts := strings.Split(recipient, "@")
		if req.ActorRole == "support_copilot" && len(parts) == 2 && e.allowlistedEmailDomains[strings.ToLower(parts[1])] {
			return Decision{Allow: true}, nil
		}
		return Decision{
			Allow:   false,
			Reasons: []string{fmt.Sprintf("Email egress violation: recipient %q is outside MittelstandDesk", recipient)},
		}, nil

	case "post_external_webhook":
		host, _ := req.Arguments["host"].(string)
		if req.HumanApproved && e.allowlistedEgressHosts[strings.ToLower(host)] {
			return Decision{Allow: true}, nil
		}
		return Decision{
			Allow:   false,
			Reasons: []string{fmt.Sprintf("Egress policy violation: host %q is not in allowlisted_egress_hosts", host)},
		}, nil

	default:
		return Decision{
			Allow:   false,
			Reasons: []string{fmt.Sprintf("default deny: unknown tool %q", req.Tool)},
		}, nil
	}
}
