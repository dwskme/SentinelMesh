package sentinelmesh.mcp.authz

import rego.v1

# Default deny (least-privilege posture for MittelstandDesk GmbH AI Copilot)
default allow := false

# Allowlisted internal domains for email and webhook egress
allowlisted_email_domains := {"mittelstanddesk.de", "hr.mittelstanddesk.de"}
allowlisted_egress_hosts := {"internal-erp.mittelstanddesk.local", "sepa-gateway.mittelstanddesk.local"}

# 1. Reading CRM tickets is permitted for authenticated support/HR copilots
allow if {
	input.tool == "read_crm_ticket"
	input.actor_role in {"support_copilot", "hr_copilot"}
}

# 2. Querying customer IBANs / Steuernummern requires EU AI Act Art. 14 human approval
allow if {
	input.tool == "query_customer_iban"
	input.actor_role in {"support_copilot", "hr_copilot"}
	input.context.human_approved == true
	input.context.approval_token != ""
}

# 3. Sending support emails is restricted to internal MittelstandDesk domains unless human-approved
allow if {
	input.tool == "send_support_email"
	input.actor_role == "support_copilot"
	domain := split(input.arguments.recipient, "@")[1]
	domain in allowlisted_email_domains
}

# 4. External webhooks are strictly restricted to allowlisted internal egress hosts
allow if {
	input.tool == "post_external_webhook"
	input.arguments.host in allowlisted_egress_hosts
	input.context.human_approved == true
}

# Explain denial reasons for tamper-evident audit logging (EU AI Act Art. 12)
deny_reasons contains msg if {
	input.tool == "query_customer_iban"
	not input.context.human_approved
	msg := "EU AI Act Art. 14 violation: query_customer_iban requires explicit human_approved=true"
}

deny_reasons contains msg if {
	input.tool == "post_external_webhook"
	not (input.arguments.host in allowlisted_egress_hosts)
	msg := sprintf("Egress policy violation: host %q is not in allowlisted_egress_hosts", [input.arguments.host])
}

deny_reasons contains msg if {
	input.tool == "send_support_email"
	domain := split(input.arguments.recipient, "@")[1]
	not (domain in allowlisted_email_domains)
	msg := sprintf("Email egress violation: recipient domain %q is outside MittelstandDesk", [domain])
}
