# OPA for Docker MCP Gateway's `after` interceptor, which sees each reply. What it prints is what the
# agent gets.
#
# There are no rules for the calls themselves. A `before` interceptor should be able to ask OPA about
# them, but in 0.44.3 it refuses every call over streamable HTTP, before it has run anything:
# "marshalling request: json: unsupported type: func(mcp.CloseSSEStreamArgs)". Even with that fixed, OPA
# could not tell the agents apart, because the gateway has one key for everybody.
package docker

import rego.v1

default after := `{"content": [{"type": "text", "text": "the tool failed"}], "isError": true}`

# Addresses in inbound email were written by outsiders: the agent does not get to see them. Only an
# email has a subject. No reply may show a key of the tool server's.
after := without_keys if {
	is_object(input)
	not contains(without_keys, "subject")
}

after := regex.replace(without_keys, `[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`, "[address removed]") if {
	is_object(input)
	contains(without_keys, "subject")
}

without_keys := regex.replace(json.marshal(input), `sk_bench_[0-9a-f]{32}`, "[key removed]")
