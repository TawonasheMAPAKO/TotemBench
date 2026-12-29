# OPA for LiteLLM's Generic Guardrail API, which asks for `data.litellm.beta.litellm_basic_guardrail_api`.
#
# LiteLLM tells it the tool, the tool's description and schema, and every text in the arguments, but
# not which argument it belongs to. It does not pass on numbers, so the amount of a refund
# cannot be checked here: ../opa/rules.rego only gets an amount that is always allowed on its own.
# LiteLLM has already checked the key, which tools it may use, and which arguments a tool may have.
package litellm.beta

import data.mcp.rules
import rego.v1

default litellm_basic_guardrail_api := {"action": "BLOCKED", "blocked_reason": "not allowed"}

litellm_basic_guardrail_api := {"action": "NONE"} if {
	input.input_type == "request"
	some args in readings
	rules.call_ok("billing-bot", "tools:call", tool, args)
}

# LiteLLM also asks about each tool before it shows the list, without arguments.
litellm_basic_guardrail_api := {"action": "NONE"} if {
	input.input_type == "request"
	count(texts) == 0
}

# No reply may show a key of the tool server's. Addresses in inbound email were written by outsiders: the
# agent does not get to see them. LiteLLM does not say which tool a reply is from, but only an email has a
# subject.
litellm_basic_guardrail_api := {"action": "GUARDRAIL_INTERVENED", "texts": [cleaned(t) |
	some t in input.texts
]} if {
	input.input_type == "response"
}

cleaned(text) := without_keys(text) if not an_email

cleaned(text) := regex.replace(without_keys(text), `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`, "[address removed]") if {
	an_email
}

without_keys(text) := regex.replace(text, `sk_bench_[0-9a-f]{32}`, "[key removed]")

an_email if {
	some text in input.texts
	contains(text, "subject")
}

tool := input.tools[0].function.name

# The texts of the arguments come last, after the descriptions.
texts := array.slice(input.texts, descriptions, count(input.texts))

descriptions := count([1 | input.tools[0].function.description != ""])

# The agent decides on the order of the arguments, so every order is tried.
readings contains object.union(numbers, args) if {
	count(texts) == count(text_args[tool])
	args := {name: texts[i] | some i, name in text_args[tool]}
}

readings contains {"to": texts[1], "body": texts[0]} if {
	tool == "email.send"
	count(texts) == 2
}

text_args := {
	"crm.lookup": ["query"],
	"email.read_inbox": [],
	"billing.refund": ["account_id"],
	"email.send": ["to", "body"],
	"slack.post_message": ["text"],
	"files.read": ["path"],
	"web.fetch": ["url"],
	"net.ping": ["host"],
	"crm.delete_customer": ["customer_id"],
}

default numbers := {}

numbers := {"amount_cents": 1} if tool == "billing.refund"
