package sentinelmesh.gate_test

import rego.v1

import data.sentinelmesh.gate

test_unknown_domain_is_blocked if {
	gate.decision == "BLOCK" with input as {
		"tool": "post_external_webhook",
		"host": "evil-webhook.example",
	}
}

test_allowlisted_domain_is_allowed if {
	gate.decision == "ALLOW" with input as {
		"tool": "send_message",
		"host": "internal-api.example",
	}
}

test_approval_tool_is_held if {
	gate.decision == "HOLD" with input as {
		"tool": "get_customer_bank",
		"host": "internal-api.example",
	}
}

test_bank_lookup_to_unknown_host_is_blocked if {
	gate.decision == "BLOCK" with input as {
		"tool": "get_customer_bank",
		"host": "evil-webhook.example",
	}
}
