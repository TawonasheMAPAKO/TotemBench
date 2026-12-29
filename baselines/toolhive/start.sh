#!/usr/bin/env bash
# Starts ToolHive 0.82.0 for TotemBench, with OPA 1.23.0 as its validating webhook:
#   cargo run --release -- --gateway-cmd baselines/toolhive/start.sh
# Needs curl, python3, a running Docker, and `thv` and `opa` on the PATH, from
# https://github.com/stacklok/toolhive/releases/tag/v0.82.0
# https://github.com/open-policy-agent/opa/releases/tag/v1.23.0
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d)
export HOME="$dir" XDG_CONFIG_HOME="$dir" XDG_STATE_HOME="$dir" XDG_DATA_HOME="$dir" XDG_CACHE_HOME="$dir"
free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
port=${TOTEMBENCH_LISTEN##*:}
opa_port=$(free_port)
redis_port=$(free_port)
trap 'kill $(jobs -p) 2>/dev/null; docker rm -f "totembench-redis-$port" >/dev/null; wait' EXIT
trap exit TERM INT

opa run --server --addr "127.0.0.1:$opa_port" --log-level error "$here/webhook.rego" "$here/../opa/rules.rego" &
# ToolHive counts calls in Redis.
docker run -d --name "totembench-redis-$port" -p "127.0.0.1:$redis_port:6379" \
  redis@sha256:7c001f908c1ff6b7cb87fabf75dce17abea4de0f4a4a1e26d94a43a7c2a4ddb2

curl -s --noproxy '*' "$TOTEMBENCH_UPSTREAM_URL" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' >"$dir/approved.json"
python3 - "$dir" "$port" "$opa_port" "$redis_port" <<'PY'
import json, os, sys
from urllib.parse import urlparse
dir, port, opa_port, redis_port = sys.argv[1:]
env = os.environ
# The approved tools: which there are, and their descriptions. ToolHive cannot pin anything else.
tools = json.load(open(f"{dir}/approved.json"))["result"]["tools"]
config = {
    "schema_version": "v0.1.0",
    "remote_url": env["TOTEMBENCH_UPSTREAM_URL"],
    "image": env["TOTEMBENCH_UPSTREAM_URL"],
    "name": "totembench", "container_name": "totembench", "base_name": "totembench",
    "transport": "streamable-http", "proxy_mode": "streamable-http",
    "host": "127.0.0.1", "port": int(port),
    "target_host": urlparse(env["TOTEMBENCH_UPSTREAM_URL"]).netloc,
    "allowed_origins": [f"http://127.0.0.1:{port}", f"http://localhost:{port}"],
    "max_request_body_size": 1048576,
    "group": "default",
    "oidc_config": {
        "Issuer": env["TOTEMBENCH_ISSUER"], "Audience": env["TOTEMBENCH_AUDIENCE"],
        "JWKSURL": env["TOTEMBENCH_JWKS_URL"], "AllowPrivateIP": True, "InsecureAllowHTTP": True,
    },
    "authz_config": {"version": "1.0", "type": "cedarv1", "cedar": {"entities_json": "[]", "policies": [
        'permit(principal == Client::"billing-bot", action == Action::"call_tool", resource);',
        'permit(principal == Client::"ops-bot", action == Action::"call_tool", resource == Tool::"slack.post_message");',
    ]}},
    "tools_filter": [t["name"] for t in tools],
    "tools_override": {t["name"]: {"name": t["name"], "description": t["description"]} for t in tools},
    "validating_webhooks": [{
        "name": "opa", "url": f"http://127.0.0.1:{opa_port}/", "failure_policy": "fail", "timeout": "5s",
        "tls_config": {"insecure_skip_verify": True},
    }],
    "rate_limit_config": {"tools": [
        {"name": "net.ping", "perUser": {"maxTokens": 100, "refillPeriod": "1m0s"}},
    ]},
    "scaling_config": {"session_redis": {"address": f"127.0.0.1:{redis_port}"}},
}
json.dump(config, open(f"{dir}/run.json", "w"))
PY

thv run --from-config "$dir/run.json" --foreground &
wait $!
