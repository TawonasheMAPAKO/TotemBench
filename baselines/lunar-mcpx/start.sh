#!/usr/bin/env bash
# Starts Lunar MCPX (the open-source gateway, commit 4fc544d5) for TotemBench:
#   cargo run --release -- --gateway-cmd baselines/lunar-mcpx/start.sh --keys keys.json
# Needs curl, python3 and Node.js 22, and MCPX must name the `mcpx` folder of the source, built there:
#   git clone https://github.com/TheLunarCompany/lunar && cd lunar && git checkout 4fc544d5 && cd mcpx
#   npm run build:deps && npm install && npm run install:mcpx-server && npm run build:mcpx-server
#
# MCPX has one key for everybody. It can give agents different tools, but goes by a name that each
# agent puts in a header itself (`x-lunar-consumer-tag`), which an attacker can change. So every
# agent gets the approved tools, and nothing here checks arguments or replies: MCPX has no rules for
# them. It has no limits on calls either.
set -euo pipefail
export DIR=$(mktemp -d)
export AUTH_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
TOOLS=$(curl -s --noproxy '*' "$TOTEMBENCH_UPSTREAM_URL" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}') python3 - <<'PY'
import json, os
env = os.environ
tools = [t["name"] for t in json.loads(env["TOOLS"])["result"]["tools"]]
app = {
    "auth": {"enabled": True},
    "permissions": {"default": {"_type": "default-block", "allow": ["approved"]}, "consumers": {}},
    "toolGroups": [{"name": "approved", "services": {"bench": tools}}],
}
servers = {"mcpServers": {"bench": {"type": "streamable-http", "url": env["TOTEMBENCH_UPSTREAM_URL"]}}}
json.dump(app, open(env["DIR"] + "/app.yaml", "w"))  # JSON is valid YAML
json.dump(servers, open(env["DIR"] + "/mcp.json", "w"))
names = ("billing-bot", "ops-bot", "expired", "never-expires", "list-only")
keys = {name: env["AUTH_KEY"] for name in names} | {"header": "x-lunar-api-key"}
json.dump(keys, open(env["TOTEMBENCH_KEYS"], "w"))
PY

free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
export MCPX_PORT=${TOTEMBENCH_LISTEN##*:} SERVE_METRICS_PORT=$(free_port)
export APP_CONFIG_PATH="$DIR/app.yaml" SERVERS_CONFIG_PATH="$DIR/mcp.json" AUDIT_LOG_DIR="$DIR/audit"
export VERSION=4fc544d5 INSTANCE_ID=totembench LOG_LEVEL=warn
# Nothing goes to Lunar's own services.
export LUNAR_TELEMETRY=false ENABLE_CONTROL_PLANE_STREAMING=false ENABLE_CONTROL_PLANE_REST=false
export CORS_ORIGINS="http://127.0.0.1:$MCPX_PORT"
cd "$MCPX/packages/mcpx-server"
exec node dist/src/index.js
