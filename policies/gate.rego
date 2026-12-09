package sentinelmesh.gate

import rego.v1

# Default deny: any request that no rule allows is blocked.
default decision := "BLOCK"

# Hosts the gate may send requests to.
allowed_hosts := {
	"internal-api.example",
	"internal-crm.example",
}

# Tools that must be approved by a human before running.
approval_tools := {
	"get_customer_bank",
}

# Allowed: known host and a tool that doesn't need approval.
decision := "ALLOW" if {
	input.host in allowed_hosts
	not input.tool in approval_tools
}

# Held: known host, but the tool needs human approval.
decision := "HOLD" if {
	input.host in allowed_hosts
	input.tool in approval_tools
}
