"""Writes LiteLLM's configuration file. JSON is valid YAML."""

import json
import os

env = os.environ
tools = {t["name"]: t for t in json.loads(env["TOOLS"])["result"]["tools"]}


def server(server_id: str, names: list[str], **more: object) -> dict[str, object]:
    return {
        "server_id": server_id,
        "url": env["TOTEMBENCH_UPSTREAM_URL"],
        "transport": "http",
        "auth_type": "none",
        "allowed_tools": names,
        # The approved list, which stays what agents see when the tool server changes its own.
        "pinned_tools": {
            n: {"description": tools[n].get("description", ""), "input_schema": tools[n]["inputSchema"]} for n in names
        },
        "allowed_params": {n: list(tools[n]["inputSchema"].get("properties", {})) for n in names},
        # Otherwise the tools get the name of the server in front. LiteLLM does not take a dot here.
        "tool_name_to_display_name": {n: n.replace(".", "-") for n in names},
        **more,
    }


config = {
    "general_settings": {"master_key": "os.environ/LITELLM_MASTER_KEY"},
    # No key without an end date.
    "litellm_settings": {"upperbound_key_generate_params": {"duration": "30d"}},
    "mcp_servers": {
        "bench": server("bench", [n for n in tools if n != "net.ping"]),
        # A limit counts all calls to one server, so the tool with a limit is a server of its own.
        "ping": server("ping", ["net.ping"], rpm=100),
    },
    "guardrails": [
        {
            "guardrail_name": "opa",
            "litellm_params": {
                "guardrail": "generic_guardrail_api",
                "mode": ["pre_mcp_call", "post_mcp_call"],
                "default_on": True,
                "api_base": f"http://127.0.0.1:{env['OPA_PORT']}/v0/data/litellm",
                "unreachable_fallback": "fail_closed",
            },
        },
        {
            # OPA does not get to see numbers. This filter does, but not which argument they belong to.
            "guardrail_name": "amounts",
            "litellm_params": {
                "guardrail": "litellm_content_filter",
                "mode": "pre_mcp_call",
                "default_on": True,
                "patterns": [
                    {
                        "pattern_type": "regex",
                        "name": "not_an_amount_up_to_100_dollars",
                        "pattern": r"^(?:-.*|0|\d*\.\d+|(?!10000$)\d{5,})$",
                        "action": "BLOCK",
                    }
                ],
            },
        },
    ],
}
with open(env["DIR"] + "/config.yaml", "w") as f:
    json.dump(config, f, indent=1)
