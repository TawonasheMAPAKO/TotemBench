# OPA for ContextForge's Unified PDP plugin, which asks for `data.contextforge.allow`. The rules for
# tool calls are in ../opa/rules.rego.
#
# ContextForge has already checked the key, and that it may be used to call tools.
package contextforge

import data.mcp.rules
import rego.v1

default allow := false

agent := trim_suffix(input.subject.email, "@bench.example")

# ContextForge writes tool names its own way: `crm.lookup` becomes `totembench-crm-lookup`.
tool := name if {
	some name in object.keys(rules.tool_args)
	input.resource.id == concat("", ["totembench-", replace(replace(name, ".", "-"), "_", "-")])
}

allow if rules.call_ok(agent, "tools:call", tool, input.context.tool_args)
