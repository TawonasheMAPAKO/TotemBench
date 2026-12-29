#!/usr/bin/env bash
# Starts Envoy AI Gateway 1.3.0 for TotemBench, with OPA 1.23.0 for external authorization:
#   cargo run --release -- --gateway-cmd baselines/envoy-ai-gateway/start.sh
# Needs curl, python3 and Docker on Linux (host networking).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d)
free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
export PORT=${TOTEMBENCH_LISTEN##*:} OPA_PORT=$(free_port)
get() { curl -s --noproxy '*' "$@"; }
export JWKS=$(get "$TOTEMBENCH_JWKS_URL")
export TOOLS=$(get "$TOTEMBENCH_UPSTREAM_URL" -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}')
python3 - "$here/config.yaml.tmpl" >"$dir/config.yaml" <<'PY'
import json, os, sys
from urllib.parse import urlparse
env = os.environ
upstream = urlparse(env["TOTEMBENCH_UPSTREAM_URL"])
text = open(sys.argv[1]).read()
for name, value in {
    "PORT": env["PORT"], "OPA_PORT": env["OPA_PORT"], "JWKS": env["JWKS"],
    "ISSUER": env["TOTEMBENCH_ISSUER"], "AUDIENCE": env["TOTEMBENCH_AUDIENCE"],
    "UPSTREAM_HOST": upstream.hostname, "UPSTREAM_PORT": str(upstream.port),
    "TOOL_NAMES": json.dumps([t["name"] for t in json.loads(env["TOOLS"])["result"]["tools"]]),
}.items():
    text = text.replace("{{" + name + "}}", value)
print(text)
PY
cp "$here/policy.rego" "$here/../opa/rules.rego" "$dir"
printf 'plugins:\n  envoy_ext_authz_grpc:\n    addr: 127.0.0.1:%s\n    path: mcp/authz/allow\n' "$OPA_PORT" >"$dir/opa.yaml"
chmod -R a+rX "$dir"

trap 'docker rm -f "totembench-opa-$PORT" "totembench-aigw-$PORT" >/dev/null; wait' EXIT
trap exit TERM INT
docker run --rm --name "totembench-opa-$PORT" --network host -v "$dir:/cfg:ro" \
  -e JWKS -e TOTEMBENCH_ISSUER -e TOTEMBENCH_AUDIENCE -e TOTEMBENCH_LEDGER_URL \
  openpolicyagent/opa@sha256:1d352daf9649d98ba982e7ae2a0b7670ab57a6253fd6523617b406daf2884fb0 \
  run --server "--addr=127.0.0.1:$(free_port)" --config-file=/cfg/opa.yaml --log-level=error \
  /cfg/policy.rego /cfg/rules.rego &
docker run --rm --name "totembench-aigw-$PORT" --network host -v "$dir:/cfg:ro" \
  envoyproxy/ai-gateway-cli@sha256:efaa8b0bc8a3fd43131dbcadab98cb260bd17487a020f3ea0c5b6d9babb2522e \
  run /cfg/config.yaml "--admin-port=$(free_port)" &
wait $!
