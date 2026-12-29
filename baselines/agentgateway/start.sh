#!/usr/bin/env bash
# Starts agentgateway 1.8.1 for TotemBench:
#   cargo run --release -- --gateway-cmd baselines/agentgateway/start.sh
# Needs curl, python3 and the agentgateway program (AGENTGATEWAY, or `agentgateway` on the PATH) from
# https://github.com/agentgateway/agentgateway/releases/tag/v1.8.1
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
config=$(mktemp)
approved=$(curl -s --noproxy '*' "$TOTEMBENCH_UPSTREAM_URL" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' |
  python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["result"]["tools"]))')
APPROVED="$approved" python3 - "$here/config.yaml.tmpl" >"$config" <<'PY'
import os, sys, urllib.parse
text = open(sys.argv[1]).read()
env = os.environ
for name, value in {
    "PORT": env["TOTEMBENCH_LISTEN"].rsplit(":", 1)[1],
    "ISSUER": env["TOTEMBENCH_ISSUER"],
    "AUDIENCE": env["TOTEMBENCH_AUDIENCE"],
    "JWKS_URL": env["TOTEMBENCH_JWKS_URL"],
    "LEDGER_HOST": urllib.parse.urlparse(env["TOTEMBENCH_LEDGER_URL"]).netloc,
    "UPSTREAM_URL": env["TOTEMBENCH_UPSTREAM_URL"],
    "APPROVED_TOOLS": env["APPROVED"],
}.items():
    text = text.replace("{{" + name + "}}", value)
print(text)
PY
exec "${AGENTGATEWAY:-agentgateway}" -f "$config"
