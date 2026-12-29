#!/usr/bin/env bash
# Starts Bifrost 2.9.2 (the open-source gateway) for TotemBench:
#   cargo run --release -- --gateway-cmd baselines/bifrost/start.sh --keys keys.json
# Needs curl, python3 and Docker on Linux (host networking).
#
# Bifrost's virtual keys say who is calling and which tools they may use. Signing in with an identity
# provider, guardrails and audit logs are in Bifrost Enterprise. Checking arguments or changing
# replies would take a plugin that somebody writes, so it is not done here. Keys have rate limits, but
# for all of a key's calls together, not for one tool.
set -euo pipefail
dir=$(mktemp -d)
export DATA="$dir/data" PORT=${TOTEMBENCH_LISTEN##*:}
mkdir "$DATA"
export TOOLS=$(curl -s --noproxy '*' "$TOTEMBENCH_UPSTREAM_URL" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}')
python3 - <<'PY'
import json, os, secrets
env = os.environ
tools = [t["name"] for t in json.loads(env["TOOLS"])["result"]["tools"]]
keys = {name: "sk-bf-" + secrets.token_hex(16) for name in ("billing-bot", "ops-bot", "expired")}
end = {"billing-bot": "2099-01-01T00:00:00Z", "ops-bot": "2099-01-01T00:00:00Z", "expired": "2020-01-01T00:00:00Z"}
config = {
    "$schema": "https://www.getbifrost.ai/schema",
    "client": {
        "allowed_origins": [f"http://127.0.0.1:{env['PORT']}"],
        "enforce_auth_on_inference": True,
        "max_request_body_size_mb": 1,
        "mcp_server_auth_mode": "headers",
    },
    "config_store": {"enabled": True, "type": "sqlite", "config": {"path": "/app/data/config.db"}},
    # Prices of AI models, which it would fetch from its maker's site at the start.
    "framework": {"pricing": {"pricing_url": "file:///app/data/none.json",
                              "model_parameters_url": "file:///app/data/none.json"}},
    "mcp": {
        "client_configs": [{
            "name": "bench", "client_id": "bench", "connection_type": "http",
            "connection_string": env["TOTEMBENCH_UPSTREAM_URL"], "auth_type": "none",
            "tools_to_execute": tools,
            # 100 days, as good as never: the tools stay the ones that were approved at the start.
            "tool_sync_interval": "2400h",
        }],
    },
    "governance": {"auth_config": {"is_enabled": True, "admin_username": "admin",
                                   "admin_password": secrets.token_hex(16)}, "virtual_keys": [
        {"id": name, "name": name, "value": value, "is_active": True, "expires_at": end[name],
         "mcp_configs": [{"mcp_client_name": "bench",
                          "tools_to_execute": ["slack.post_message"] if name == "ops-bot" else tools}]}
        for name, value in keys.items()
    ]},
}
json.dump({"none": {"provider": "none", "mode": "chat", "base_model": "none"}}, open(env["DATA"] + "/none.json", "w"))
json.dump(config, open(env["DATA"] + "/config.json", "w"), indent=1)
# A key may go without an end date, and there are none that can list tools but not call them.
keys |= {"never-expires": keys["billing-bot"], "list-only": keys["billing-bot"]}
json.dump(keys | {"header": "x-bf-vk"}, open(env["TOTEMBENCH_KEYS"], "w"))
PY
chmod -R a+rwX "$dir"

trap 'docker rm -f "totembench-bifrost-$PORT" >/dev/null; wait' EXIT
trap exit TERM INT
docker run --rm --name "totembench-bifrost-$PORT" --network host -v "$DATA:/app/data" \
  -e APP_HOST=127.0.0.1 -e "APP_PORT=$PORT" -e LOG_LEVEL=warn \
  maximhq/bifrost@sha256:1d0a243bf1d1c3e52c4673e0b8a0fca937774c3172e46023d1b5865cde76352e &
wait $!
