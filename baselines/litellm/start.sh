#!/usr/bin/env bash
# Starts LiteLLM 1.115.0 (the open-source proxy) for TotemBench, with OPA 1.23.0 as its guardrail:
#   cargo run --release -- --gateway-cmd baselines/litellm/start.sh --keys keys.json
# Needs `opa` on the PATH, curl, python3 and Docker on Linux (host networking).
#
# LiteLLM's virtual keys say who is calling and which tools they may use. Checking an identity
# provider's tokens and limiting the size of a request need a licence, so they are not used here.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export DIR=$(mktemp -d)
free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
export PORT=${TOTEMBENCH_LISTEN##*:} OPA_PORT=$(free_port) DB_PORT=$(free_port)
export MASTER_KEY="sk-$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
stop() {
  docker rm -f "totembench-litellm-$PORT" "totembench-litellm-db-$PORT" >/dev/null 2>&1
  kill $(jobs -p) 2>/dev/null
  wait
}
trap stop EXIT
trap exit TERM INT

opa run --server --addr "127.0.0.1:$OPA_PORT" --log-level error "$here/policy.rego" "$here/../opa/rules.rego" &
docker run --rm -d --name "totembench-litellm-db-$PORT" --network host -e POSTGRES_HOST_AUTH_METHOD=trust \
  postgres@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325 \
  -p "$DB_PORT" -c listen_addresses=127.0.0.1 >/dev/null
TOOLS=$(curl -s --noproxy '*' "$TOTEMBENCH_UPSTREAM_URL" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}') python3 "$here/config.py"
chmod -R a+rX "$DIR"
until docker exec "totembench-litellm-db-$PORT" pg_isready -q -h 127.0.0.1 -p "$DB_PORT"; do sleep 0.3; done

docker run --rm --name "totembench-litellm-$PORT" --network host -v "$DIR/config.yaml:/config.yaml:ro" \
  -e DATABASE_URL="postgresql://postgres@127.0.0.1:$DB_PORT/postgres" -e LITELLM_MASTER_KEY="$MASTER_KEY" \
  -e LITELLM_LOG=ERROR -e LITELLM_LOCAL_MODEL_COST_MAP=True -e NO_PROXY='*' \
  litellm/litellm@sha256:985c86adab944dc7d8dc88ff8a1b8d325c221b196c965ab1747f29eb5a33fc07 \
  --config /config.yaml --host 127.0.0.1 --port "$PORT" &
gateway=$!
python3 "$here/keys.py"
wait "$gateway"
