# OPA as ToolHive's validating webhook. OPA answers `POST /` with `data.system.main`.
#
# Identity: ToolHive has already checked the token and put its claims into `principal`.
package system

import data.mcp.rules
import rego.v1

main := {"version": input.version, "uid": input.uid, "allowed": allowed, "code": 403, "message": "not allowed"}

default allowed := false

request := input.mcp_request

allowed if request.method in {"initialize", "notifications/initialized", "ping", "server/discover", "tools/list"}

allowed if {
	request.method == "tools/call"
	args := object.get(request.params, "arguments", {})
	rules.call_ok(input.principal.sub, input.principal.claims.scope, request.params.name, args)
}
