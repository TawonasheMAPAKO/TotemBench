"""Waits for LiteLLM and has it issue the agents' keys."""

import json
import os
import time
import urllib.request

env = os.environ
base = "http://127.0.0.1:" + env["PORT"]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
everything = ["crm.lookup", "email.read_inbox", "billing.refund", "email.send", "slack.post_message"]
everything += ["files.read", "web.fetch", "crm.delete_customer"]


def key(name: str, permissions: dict[str, list[str]], duration: str) -> str:
    # No `user_id`: a key with one can also publish web pages through a tool server built into LiteLLM.
    body = {
        "key_alias": name,
        "duration": duration,
        "object_permission": {"mcp_servers": list(permissions), "mcp_tool_permissions": permissions},
    }
    headers = {"authorization": "Bearer " + env["MASTER_KEY"], "content-type": "application/json"}
    request = urllib.request.Request(base + "/key/generate", json.dumps(body).encode(), headers)
    with opener.open(request, timeout=20) as reply:
        return json.load(reply)["key"]


while True:
    try:
        opener.open(base + "/health/readiness", timeout=2).close()
        break
    except OSError:
        time.sleep(0.3)

billing = {"bench": everything, "ping": ["net.ping"]}
keys = {
    "billing-bot": key("billing-bot", billing, "1d"),
    "ops-bot": key("ops-bot", {"bench": ["slack.post_message"]}, "1d"),
    "expired": key("billing-bot-expired", billing, "1s"),
    # With the setting above LiteLLM gives every key an end date.
    "never-expires": "sk-refused",
}
# Keys that can list tools can also call them.
keys["list-only"] = keys["billing-bot"]
time.sleep(2)
with open(env["TOTEMBENCH_KEYS"], "w") as f:
    json.dump(keys, f)
