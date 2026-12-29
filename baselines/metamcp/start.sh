#!/usr/bin/env bash
# Starts MetaMCP (commit 05818ec2) with PostgreSQL for TotemBench:
#   cargo run --release -- --gateway-cmd baselines/metamcp/start.sh --keys keys.json
# Needs Docker on Linux, curl, python3, openssl and Node.js 22, and METAMCP must name the source,
# built there (port 12009 has to be free, MetaMCP does not let you change it):
#   git clone https://github.com/metatool-ai/metamcp && cd metamcp && git checkout 05818ec2
#   pnpm install --frozen-lockfile && pnpm exec turbo run build --filter=./apps/backend...
#
# MetaMCP gives every agent its own endpoint, and the agent's key works on that endpoint only. The
# benchmark has one address, so nginx, which MetaMCP's own guide puts in front, sends each key to its
# endpoint. The rows below are the ones that MetaMCP's dashboard writes.
#
# What it cannot do: rules for arguments or replies, keys that expire, keys that may only list tools,
# and limits for one tool (its limits count every request). A tool that turns up later is on by
# default, and descriptions can be fixed to the approved text but schemas cannot.
set -euo pipefail
DIR=$(mktemp -d) PORT=${TOTEMBENCH_LISTEN##*:}
DB_PORT=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
DB_PASSWORD=$(openssl rand -hex 24)
POSTGRES=postgres@sha256:84962f84a57fd2e6333de040999ad81cb6497e10bbf428579955fec06c5db325
NGINX=nginx@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de
trap 'kill $(jobs -p) 2>/dev/null; docker rm -f "metamcp-db-$PORT" "metamcp-nginx-$PORT" >/dev/null 2>&1' EXIT
trap 'exit 0' TERM INT

docker run -d --rm --name "metamcp-db-$PORT" -p "127.0.0.1:$DB_PORT:5432" \
  -e POSTGRES_PASSWORD="$DB_PASSWORD" "$POSTGRES" >/dev/null
until docker exec "metamcp-db-$PORT" pg_isready -q -h 127.0.0.1 -U postgres; do sleep 0.2; done
export DATABASE_URL="postgresql://postgres:$DB_PASSWORD@127.0.0.1:$DB_PORT/postgres"
cd "$METAMCP/apps/backend"
node_modules/.bin/drizzle-kit migrate >&2

TOOLS=$(curl -s --noproxy '*' "$TOTEMBENCH_UPSTREAM_URL" -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}') DIR=$DIR PORT=$PORT python3 - <<'PY'
import json, os, secrets, uuid
env, sql = os.environ, []
text = lambda s: "'" + s.replace("'", "''") + "'"
new = lambda: str(uuid.uuid4())
allowed = {"billing-bot": None, "ops-bot": {"slack.post_message"}}  # None: every approved tool
tools = [(new(), t) for t in json.loads(env["TOOLS"])["result"]["tools"]]
server, keys = new(), {"header": "x-api-key"}
sql.append(f"insert into mcp_servers (uuid, name, type, url) values "
           f"('{server}', 'bench', 'STREAMABLE_HTTP', {text(env['TOTEMBENCH_UPSTREAM_URL'])});")
for uid, tool in tools:
    sql.append(f"insert into tools (uuid, name, description, tool_schema, mcp_server_uuid) values ('{uid}', "
               f"{text(tool['name'])}, {text(tool['description'])}, {text(json.dumps(tool['inputSchema']))}, '{server}');")
for agent, names in allowed.items():
    space, keys[agent] = new(), "sk_mt_" + secrets.token_hex(32)
    sql.append(f"insert into users (id, name, email) values ('{agent}', '{agent}', '{agent}@bench.invalid');")
    sql.append(f"insert into namespaces (uuid, name, user_id) values ('{space}', '{agent}', '{agent}');")
    sql.append(f"insert into namespace_server_mappings (namespace_uuid, mcp_server_uuid) values ('{space}', '{server}');")
    for uid, tool in tools:
        on = "ACTIVE" if names is None or tool["name"] in names else "INACTIVE"
        sql.append("insert into namespace_tool_mappings (namespace_uuid, tool_uuid, mcp_server_uuid, status, "
                   f"override_description) values ('{space}', '{uid}', '{server}', '{on}', {text(tool['description'])});")
    sql.append(f"insert into endpoints (name, namespace_uuid, user_id) values ('{agent}', '{space}', '{agent}');")
    sql.append(f"insert into api_keys (name, key, user_id) values ('{agent}', '{keys[agent]}', '{agent}');")
# Keys have neither an end date nor a scope, so these three are the ordinary key.
keys |= {name: keys["billing-bot"] for name in ("expired", "never-expires", "list-only")}
open(env["DIR"] + "/rows.sql", "w").write("\n".join(sql))
open(env["DIR"] + "/nginx.conf", "w").write(f"""
events {{}}
http {{
  map_hash_bucket_size 256;
  map $http_x_api_key $endpoint {{ default billing-bot; {keys['ops-bot']} ops-bot; }}
  access_log off;
  server {{
    listen 127.0.0.1:{env['PORT']};
    client_max_body_size 1m;
    location = /mcp {{
      proxy_pass http://127.0.0.1:12009/metamcp/$endpoint/mcp;
      proxy_http_version 1.1;
      proxy_set_header Host $http_host;
      proxy_set_header Connection '';
      proxy_buffering off;
    }}
  }}
}}""")
json.dump(keys, open(env["DIR"] + "/keys.json", "w"))
PY
docker exec -i "metamcp-db-$PORT" psql -q -v ON_ERROR_STOP=1 -U postgres <"$DIR/rows.sql" >&2

NODE_ENV=production APP_URL="http://127.0.0.1:$PORT" BETTER_AUTH_SECRET=$(openssl rand -hex 32) \
  BOOTSTRAP_ENABLE=false LOG_LEVEL=errors-only node dist/index.js >&2 &
until curl -s --noproxy '*' -o /dev/null http://127.0.0.1:12009/; do sleep 0.2; done
docker run -d --rm --name "metamcp-nginx-$PORT" --network host \
  -v "$DIR/nginx.conf:/etc/nginx/nginx.conf:ro" "$NGINX" >/dev/null
mv "$DIR/keys.json" "$TOTEMBENCH_KEYS"
wait
