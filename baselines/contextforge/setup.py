"""Sets ContextForge up through its own API: the two agents and their keys, the approved tools."""

import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request

env = os.environ
base = f"http://127.0.0.1:{env['PORT']}"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def api(method, path, body=None):
    request = urllib.request.Request(
        base + path,
        method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"content-type": "application/json", "authorization": f"Bearer {env['ADMIN_TOKEN']}"},
    )
    try:
        with opener.open(request, timeout=20) as reply:
            return json.loads(reply.read() or b"null")
    except urllib.error.HTTPError as error:
        raise SystemExit(f"{method} {path}: {error.code} {error.read()[:600]!r}")


for _ in range(200):
    try:
        opener.open(base + "/health", timeout=1)
        break
    except OSError:
        time.sleep(0.1)

agents = {name: f"{name}@bench.example" for name in ("billing-bot", "ops-bot")}
role = api("POST", "/rbac/roles", {
    "name": "agent", "scope": "global", "permissions": ["servers.use", "tools.read", "tools.execute"],
})["id"]
for email in agents.values():
    # The hyphens keep a random run such as 1234 out, which ContextForge would refuse.
    password = "A-" + "-".join(secrets.token_hex(12))
    api("POST", "/auth/email/admin/users", {"email": email, "password": password})
    api("POST", f"/rbac/users/{email}/roles", {"role_id": role, "scope": "global"})

# billing-bot's team sees all nine tools; everyone who is signed in sees slack.post_message.
team = api("POST", "/teams/", {"name": "billing", "visibility": "private"})["id"]
api("POST", f"/teams/{team}/members", {"email": agents["billing-bot"], "role": "member"})
gateway = api("POST", "/gateways", {
    "name": "totembench", "url": env["TOTEMBENCH_UPSTREAM_URL"], "transport": "STREAMABLEHTTP",
    "visibility": "team", "team_id": team,
})
tools = api("GET", "/tools?limit=0")
for tool in tools:
    if tool["originalName"] == "slack.post_message":
        api("PUT", f"/tools/{tool['id']}", {"visibility": "public"})


def key(agent, **options):
    request = {"name": secrets.token_hex(4), "user_email": agents[agent], "expires_in_days": 1, **options}
    return api("POST", "/tokens", request)["access_token"]


def made_by_hand(minutes):
    """The API refuses to make a key that is past its end date or has none; ContextForge's own tool does not."""
    command = [sys.executable, "-m", "mcpgateway.utils.create_jwt_token", "-u", agents["billing-bot"], "-e", str(minutes)]
    return subprocess.run(command, capture_output=True, text=True, check=True).stdout.split()[-1]


with open(env["TOTEMBENCH_KEYS"], "w") as file:
    json.dump({
        "billing-bot": key("billing-bot", team_id=team),
        "ops-bot": key("ops-bot"),
        "expired": made_by_hand(-60),
        "never-expires": made_by_hand(0),
        "list-only": key("billing-bot", team_id=team, scope={"permissions": ["servers.use", "tools.read"]}),
    }, file)
print("ready:", [tool["name"] for tool in tools], flush=True)
