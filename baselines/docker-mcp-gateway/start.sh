#!/usr/bin/env bash
# Starts Docker MCP Gateway 0.44.3 for TotemBench, with OPA 1.23.0 as its `after` interceptor:
#   cargo run --release -- --gateway-cmd baselines/docker-mcp-gateway/start.sh --keys keys.json
# Needs curl, python3, and `docker-mcp` and `opa` on the PATH. `docker-mcp` is in the image:
#   docker cp "$(docker create docker/mcp-gateway:v0.44.3)":/docker-mcp .
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export HOME=$(mktemp -d)
mkdir -p "$HOME/.docker/mcp/catalogs"
cat >"$HOME/.docker/mcp/catalogs/bench.yaml" <<YAML
registry:
  bench:
    remote:
      url: "$TOTEMBENCH_UPSTREAM_URL"
      transport_type: http
YAML
tools=$(curl -s --noproxy '*' "$TOTEMBENCH_UPSTREAM_URL" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' |
  python3 -c 'import json, sys; print(",".join(t["name"] for t in json.load(sys.stdin)["result"]["tools"]))')

# Its answer to "who is calling" is one key, without an end date, for everybody.
export MCP_GATEWAY_AUTH_TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
python3 - <<'PY'
import json, os
names = ["billing-bot", "ops-bot", "expired", "never-expires", "list-only"]
json.dump({name: os.environ["MCP_GATEWAY_AUTH_TOKEN"] for name in names}, open(os.environ["TOTEMBENCH_KEYS"], "w"))
PY

# If OPA fails, so does the interceptor, and the agent does not get the reply.
after="out=\$(opa eval --stdin-input --format raw --data '$here/policy.rego' data.docker.after) && printf %s \"\$out\""
# The tool server runs on this machine and has no HTTPS.
export DOCKER_MCP_ALLOW_INSECURE_REMOTE_URLS=1
exec docker-mcp gateway run --transport streaming --host 127.0.0.1 --port "${TOTEMBENCH_LISTEN##*:}" \
  --catalog bench.yaml --servers bench --tools "$tools" --watch=false --block-secrets \
  --interceptor "after:exec:$after"
