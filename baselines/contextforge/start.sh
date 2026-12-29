#!/usr/bin/env bash
# Starts IBM ContextForge 1.1.4 for TotemBench, with OPA 1.23.0 behind its policy plugin:
#   cargo run --release -- --gateway-cmd baselines/contextforge/start.sh --keys keys.json
# Needs `opa` on the PATH and, in the folder that CONTEXTFORGE names:
#   git clone --depth 1 -b v1.1.4 https://github.com/IBM/mcp-context-forge "$CONTEXTFORGE"
#   uv venv --python 3.13 "$CONTEXTFORGE/.venv"
#   uv pip install --python "$CONTEXTFORGE/.venv/bin/python" mcp-contextforge-gateway==1.1.4 \
#     cpex-rate-limiter==0.1.14
# (the clone is for the plugins, which the Python package leaves out)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d)
free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
export PORT=${TOTEMBENCH_LISTEN##*:}
opa_port=$(free_port)
trap 'kill $(jobs -p) 2>/dev/null; wait' EXIT
trap exit TERM INT

opa run --server --addr "127.0.0.1:$opa_port" --log-level error "$here/policy.rego" "$here/../opa/rules.rego" &
sed "s/{{OPA_PORT}}/$opa_port/" "$here/plugins.yaml.tmpl" >"$dir/plugins.yaml"

mkdir "$dir/run"
cd "$dir/run"
ln -s "$CONTEXTFORGE/plugins" plugins
export PYTHONPATH="$dir/run" PATH="$CONTEXTFORGE/.venv/bin:$PATH" NO_PROXY='*'
export HOST=127.0.0.1 DATABASE_URL="sqlite:///$dir/gateway.db" CACHE_TYPE=memory LOG_LEVEL=WARNING
python -m mcpgateway.scripts.init_secrets --stdout >"$dir/secrets.env"
set -a && . "$dir/secrets.env" && set +a
export PLATFORM_ADMIN_EMAIL=admin@bench.example
export MCPGATEWAY_UI_ENABLED=false MCPGATEWAY_ADMIN_API_ENABLED=true
export PLUGINS_ENABLED=true PLUGINS_CONFIG_FILE="$dir/plugins.yaml"
export SSRF_ALLOW_LOCALHOST=true # for the tool server, which runs on this machine
# The limit on all calls together. The benchmark makes hundreds from one address; net.ping has its own.
export RATE_LIMIT_MEDIUM_RPM=100000
export MCP_ALLOWED_HOSTS="[\"127.0.0.1:$PORT\",\"localhost:$PORT\"]"
export MCP_ALLOWED_ORIGINS="[\"http://127.0.0.1:$PORT\",\"http://localhost:$PORT\"]"
export ADMIN_TOKEN=$(python -m mcpgateway.utils.create_jwt_token --username "$PLATFORM_ADMIN_EMAIL" --admin --exp 60 --secret "$JWT_SECRET_KEY" 2>/dev/null | tail -1)

mcpgateway --host 127.0.0.1 --port "$PORT" &
gateway=$!
python "$here/setup.py"
wait "$gateway"
