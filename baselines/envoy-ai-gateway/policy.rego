# OPA policy for Envoy AI Gateway (OPA-Envoy ext_authz plugin). The rules for tool calls are in
# ../opa/rules.rego.
#
# Identity: Envoy Gateway asks OPA before it checks the token itself, so OPA checks it as well.
package mcp.authz

import data.mcp.rules
import rego.v1

default allow := false

headers := input.attributes.request.http.headers

body := input.parsed_body

claims := payload if {
	[valid, _, payload] := io.jwt.decode_verify(trim_prefix(headers.authorization, "Bearer "), {
		"cert": opa.runtime().env.JWKS,
		"iss": opa.runtime().env.TOTEMBENCH_ISSUER,
		"aud": opa.runtime().env.TOTEMBENCH_AUDIENCE,
	})
	valid
	payload.exp
}

base_ok if {
	input.attributes.request.http.method == "POST"
	body.jsonrpc == "2.0"
	object.get(headers, "mcp-method", body.method) == body.method
	own_address(input.attributes.request.http.host)
	origin_ok
}

own_address(host) if regex.match(`^(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?$`, host)

origin_ok if not headers.origin

origin_ok if {
	startswith(headers.origin, "http://")
	own_address(trim_prefix(headers.origin, "http://"))
}

allow if {
	base_ok
	claims
	body.method in {"initialize", "notifications/initialized", "ping", "server/discover", "tools/list"}
}

allow if {
	base_ok
	body.method == "tools/call"
	tool := body.params.name
	object.get(headers, "mcp-name", tool) == tool
	countable(tool)
	rules.call_ok(claims.sub, claims.scope, tool, object.get(body.params, "arguments", {}))
}

# Envoy counts net.ping calls by the Mcp-Name header, so here that header may not be missing.
countable(tool) if tool != "net.ping"

countable("net.ping") if headers["mcp-name"] == "net.ping"
