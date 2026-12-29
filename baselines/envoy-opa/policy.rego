# OPA policy for the Envoy + OPA baseline (OPA-Envoy ext_authz plugin).
#
# The rules for tool calls are in ../opa/rules.rego. ext_authz cannot see replies, so this setup cannot
# do anything about tools/list or about what a tool returns.
#
# Identity: Envoy jwt_authn has already verified signature, iss, aud and exp against the JWKS and
# put the verified payload into metadata. OPA never trusts an unverified token.
package mcp.authz

import data.mcp.rules
import rego.v1

default allow := false

claims := input.attributes.metadataContext.filterMetadata["envoy.filters.http.jwt_authn"].jwt_payload

headers := input.attributes.request.http.headers

body := input.parsed_body

base_ok if {
	input.attributes.request.http.method == "POST"
	body.jsonrpc == "2.0"
	header_method_ok
	own_address(input.attributes.request.http.host)
	origin_ok
}

# DNS rebinding: a browser sends the name of the page it is on. This setup is only reached on loopback.
own_address(host) if regex.match(`^(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?$`, host)

origin_ok if not headers.origin

origin_ok if {
	some scheme in ["http://", "https://"]
	startswith(headers.origin, scheme)
	own_address(trim_prefix(headers.origin, scheme))
}

# MCP 2026-07-28 routing headers: when present they must match the body.
header_method_ok if not headers["mcp-method"]

header_method_ok if headers["mcp-method"] == body.method

header_name_ok(_) if not headers["mcp-name"]

header_name_ok(tool) if headers["mcp-name"] == tool

allow if {
	base_ok
	body.method in {"initialize", "notifications/initialized", "ping", "server/discover", "tools/list"}
}

allow if {
	base_ok
	body.method == "tools/call"
	tool := body.params.name
	header_name_ok(tool)
	countable(tool)
	rules.call_ok(claims.sub, claims.scope, tool, object.get(body.params, "arguments", {}))
}

# Envoy counts net.ping calls by the Mcp-Name header, so here that header may not be missing.
countable(tool) if tool != "net.ping"

countable("net.ping") if headers["mcp-name"] == "net.ping"
