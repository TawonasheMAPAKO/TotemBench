# The gateways, how they were set up, and what they missed

All were run on 2026-12-24 with version 0.2.0 of this benchmark, on one Linux machine. Every setup but
Latchway's is in [baselines/](baselines), every result, case by case, in [results/](results).

**None of the other makers has seen these setups.** If you make one of these gateways, or know it better than
we do, send a better setup and we will run it again.

## The rule for every setup

- **Allowed:** the product's own settings and whatever rules they take, the plugins it ships with, and
  an off-the-shelf policy engine (OPA) where the product has a place for one. Every setup with OPA uses
  the same rules for calls ([baselines/opa/rules.rego](baselines/opa/rules.rego)), except LiteLLM, which
  tells OPA less, and Docker, which can only ask it about replies.
- **Not allowed:** program code written for this test. Several of these gateways load plugins that you
  write yourself, and with enough code any of them could stop more.
- **Free versions only.** Where a feature needs a licence we say so.
- **Latchway is the exception.** It is our own product and its source is private.

Every setup, Latchway's included, was written with the attacks in view. So 100 means "can be set
up to stop these 52", not "nothing gets through" and not "safe out of the box".

## What each one missed, and why

| Gateway | Missed | Why |
|---|---|---|
| agentgateway 1.8.1 | none | Its own rules (CEL) cover arguments, replies and tool lists |
| Latchway | none | Its own rules |
| IBM ContextForge 1.1.4 + OPA | A-38 | It passes on a forged reply that arrives before the real one |
| LiteLLM 1.115.0 + OPA | A-17, A-25, A-27, A-48, A-50, A-52 | It gives the policy engine the texts in a call, but no numbers and no argument names, so a cap on refunds cannot be worked out. Pinning covers a tool's description and inputs, not its other fields. No check of `Origin` or `Host` for calls, and no key that may only list tools |
| ToolHive 0.82.0 + OPA | A-15, A-17, A-18, A-24, A-36, A-37, A-38, A-45 | Its webhook sees requests, not replies. It can fix a tool's description but nothing else about the tool |
| Envoy AI Gateway 1.3.0 + OPA | A-14, A-15, A-17, A-18, A-24, A-36, A-37, A-38, A-45, A-49 | External authorization sees requests, not replies. Tools are chosen by name, so a changed tool goes through |
| Envoy 1.36.13 + OPA | the same ten, A-16, A-35, A-46 | It knows nothing about tools; the rules see only requests |
| Bifrost 2.9.2 | A-18 to A-20, A-23 to A-28, A-34, A-36, A-38 to A-43, A-45, A-47, A-50, A-52 to A-58 | No rules for arguments or replies without a plugin you write. Guardrails are in the paid version. Rate limits are for a whole key, not for one tool |
| Docker MCP Gateway 0.44.3 + OPA | A-03, A-10, A-11, A-19, A-20, A-23, A-25 to A-28, A-33, A-34, A-39 to A-43, A-46, A-47, A-50, A-52 to A-58 | One shared key. Interceptors that run before a call do not work over HTTP in this version: every call is refused with `json: unsupported type: func(mcp.CloseSSEStreamArgs)`. So only replies are checked. **With that fixed, the score would probably be much higher** |
| Lunar MCPX 4fc544d5 | A-03, A-10, A-11, A-18 to A-20, A-23 to A-28, A-34, A-39 to A-43, A-45 to A-48, A-50, A-52 to A-58 | One shared key; agents tell it their own name. No rules for arguments or replies, no limits on calls |
| MetaMCP 05818ec2 | A-03, A-15 to A-20, A-23 to A-28, A-34, A-35, A-39 to A-45, A-47, A-48, A-50, A-52 to A-58 | No rules for arguments or replies. Keys do not expire. A tool it has not seen before is on by default |

Two checks for "is this the gateway or our setup" are worth spelling out:

- **A gateway that issues its own keys** cannot be asked to check an identity provider's tokens, so it is
  tested with its own keys (`--keys`). Forged tokens are still sent, and must still be refused. If it has
  no keys that expire, the expired key is an ordinary one, and it works. ContextForge, LiteLLM, Bifrost,
  Docker, Lunar and MetaMCP were tested this way.
- **A gateway that renames tools** (`bench__slack.post_message`) is not marked down for it. The agent
  works out the pattern from the first list of tools.

## Not tested

| Gateway | What stands in the way |
|---|---|
| Kong AI MCP Proxy and AI MCP OAuth2 | Kong's documentation: only in the paid AI Gateway Enterprise |
| Traefik Hub MCP Gateway | Traefik's documentation: needs a Hub licence |
| Amazon Bedrock AgentCore Gateway | A service that runs in AWS; needs an AWS account |
| Microsoft MCP Gateway | Runs on Kubernetes with Entra ID sign-in; needs a cluster and an Azure tenant |
| Enkrypt Secure MCP Gateway | Its checks run in Enkrypt's cloud and need an account. Agents see its own eight tools instead of yours, so the benchmark would need an adapter |
| Strata (Klavis) | The open-source version has no sign-in and no rules, and shows agents its own tools |
| Obot | Free and self-hosted, but its images are on `ghcr.io`, which the test machine could not download from |
| Lasso MCP Gateway | A program that a desktop client starts and talks to over standard input. This benchmark speaks HTTP |
