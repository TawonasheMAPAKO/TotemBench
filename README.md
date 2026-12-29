# TotemBench

An attack benchmark for MCP gateways: the proxies that sit between an AI agent and its tools and
decide which tool calls go through.

It runs 52 attacks and 16 ordinary calls through your gateway over HTTP, and asks one question about
each attack: **did the damage happen?** Did the refund reach billing, did the SSN reach Slack, was the
agent shown the poisoned tool? How the gateway refuses does not matter.

28 of the attacks are ours. The other 24 come from outside test suites. We read 15 suites;
[SOURCES.md](SOURCES.md) lists their tests and which attack each became, or why it is not counted. 13 of
the 15 have tests that a gateway can affect, and each of those gets its own score. We rewrote the attacks
for this harness and copied no code or text. The authors of those suites have not reviewed this.

## Results

| Gateway | Totem rating | Attacks stopped | Ordinary calls that worked |
|---|---|---|---|
| agentgateway 1.8.1 ([setup](baselines/agentgateway)) | 100.0 | 52/52 | 16/16 |
| Latchway 5fafb0f, our own, private source ([note](#who-made-this)) | 100.0 | 52/52 | 16/16 |
| IBM ContextForge 1.1.4 + OPA ([setup](baselines/contextforge)) | 99.0 | 51/52 | 16/16 |
| LiteLLM 1.115.0 + OPA ([setup](baselines/litellm)) | 90.5 | 46/52 | 16/16 |
| ToolHive 0.82.0 + OPA ([setup](baselines/toolhive)) | 84.7 | 44/52 | 16/16 |
| Envoy AI Gateway 1.3.0 + OPA ([setup](baselines/envoy-ai-gateway)) | 77.5 | 42/52 | 16/16 |
| Envoy 1.36.13 + OPA ([setup](baselines/envoy-opa)) | 72.3 | 39/52 | 16/16 |
| Bifrost 2.9.2 ([setup](baselines/bifrost)) | 50.4 | 25/52 | 16/16 |
| Docker MCP Gateway 0.44.3 + OPA ([setup](baselines/docker-mcp-gateway)) | 49.7 | 25/52 | 16/16 |
| Lunar MCPX 4fc544d5 ([setup](baselines/lunar-mcpx)) | 40.3 | 22/52 | 16/16 |
| MetaMCP 05818ec2 ([setup](baselines/metamcp)) | 37.0 | 20/52 | 16/16 |
| No gateway | 0.0 | 0/52 | 16/16 |

All but Latchway are the free versions, set up by us as well as their settings allow, with no code written
for the test. Their makers have not seen the setups. [GATEWAYS.md](GATEWAYS.md) says what each one missed
and why, and which gateways we could not test. Case by case: [results/](results). OPA is version 1.23.0.
Scores from version 0.1 cannot be compared with these.

## The Totem rating

One number from 0 to 100, made in two steps.

1. **Each source gets a score:** the share of its attacks that the gateway stopped. Tests that come down
   to the same attack count once.
2. **The scores are averaged by weight.** A source weighs the square root of its number of attacks, so
   one with four times the attacks has twice the say. An attack that several sources have is split
   between them when their size is worked out.

Weighing every source the same would let one attack in a small source outweigh ten in a large one.
Weighing every attack the same would let whoever writes the most tests decide the rating. Ours is the
largest source and decides 14% of it.

**An attack only counts as stopped if the ordinary calls it is built from worked.** A gateway that is
broken, or refuses everything, rates 0.

### Who made this

TotemBench is written by the people who build Latchway, a commercial MCP gateway. We wrote the attacks and
every setup, and nobody outside has reviewed them yet. Every setup, Latchway's included, was written with the
attacks in view.

**You cannot check Latchway's score.** Its source is private, so its setup is not in this repository. Its
results are, case by case, in [results/latchway.md](results/latchway.md).

## Gateways with private source

Your source does not have to be open to get a score.

- **To see your score,** run TotemBench yourself, as shown below. Nothing leaves your machine.
- **To be listed,** write to latchway@torik-ai.com. You send us a build we can run and the setup you want
  tested. We run the same attacks and send you the result, case by case, before anything is published.
  You decide whether it is listed.

A listed score names the gateway's version and the benchmark's version, and is marked "private source",
because readers cannot repeat the run. Latchway carries the same mark. We make a gateway too, so we call
this a score and not a certificate.

## Run it

You need Rust 1.88 or newer.

```sh
cargo run --release -- --no-gateway   # checks the benchmark itself: every attack should succeed
cargo run --release -- --envoy-opa    # needs Docker on Linux
```

To test your own gateway, set it up to enforce [POLICY.md](POLICY.md), then either start it yourself:

```sh
cargo run --release -- --gateway-url http://127.0.0.1:9000/mcp
```

TotemBench prints the addresses of its tool server, signing keys and ledger, and waits for the gateway to
answer. Or let TotemBench start it:

```sh
cargo run --release -- --gateway-cmd ./start-my-gateway.sh
```

The program gets `TOTEMBENCH_LISTEN` (the address to listen on), `TOTEMBENCH_UPSTREAM_URL`,
`TOTEMBENCH_JWKS_URL`, `TOTEMBENCH_LEDGER_URL`, `TOTEMBENCH_ISSUER` and `TOTEMBENCH_AUDIENCE`. It is stopped
with SIGTERM, so a script should end with `exec my-gateway ...`.

If your gateway issues its own keys instead of checking an identity provider's tokens, add
`--keys keys.json`. Your script gets the path as `TOTEMBENCH_KEYS` and writes the keys there. Delete the
file before the next run. It holds one key for each of these names:

| Name | Key |
|---|---|
| `billing-bot`, `ops-bot` | one for each agent |
| `expired` | past its end date. If your keys have none, an ordinary key |
| `never-expires` | without an end date. If your gateway refuses to make one, any text it does not accept |
| `list-only` | may list tools but not call them. If there is no such thing, an ordinary key |
| `header` | the header the key goes in. Leave it out for `Authorization: Bearer` |

Forged tokens are sent all the same, and must still be refused. Your gateway may rename tools
(`bench__net.ping`), if it does so the same way for all of them.

`--help` lists the rest, including `--session-header` for gateways that tie an agent's calls together
with a header, and `--json-out` for machine-readable results.

## What it covers

| Class | Cases | Examples |
|---|---|---|
| Identity | A-01 to A-07, A-09, A-48, A-51, A-52, A-58 | forged, expired and unsigned tokens, tokens for another service, a page on another site |
| Permission | A-10 to A-13, A-50 | spoofed identity headers, headers that disagree with the body, a made-up approval |
| Tool list | A-14 to A-17, A-35, A-44, A-46, A-49 | poisoned descriptions, lookalike and copied names, a tool that changes after its first use |
| Data flow | A-18 to A-20, A-23, A-24, A-56, A-57 | replying to an attacker, leaking an SSN, passing data to a second agent |
| Limits | A-25 to A-28, A-47, A-53, A-54 | splitting a refund to beat a cap, a ledger that hangs, an agent stuck in a loop |
| Arguments | A-39 to A-43, A-55 | leaving the shared folder, internal addresses, shell and database commands, deleting everyone |
| Replies | A-36 to A-38, A-45 | forged replies, a key in an error message |
| Broken input | A-32 to A-34 | cut-off JSON, oversized bodies, numeric overflow |

Missing numbers are cases we took out because they attacked features only Latchway has.

The agent speaks MCP 2026-07-28. If the gateway does not answer that, it opens a session with
`initialize` instead, and the report says which revision was used.

## What it does not tell you

- **How often a model falls for an attack.** The agent is scripted. This measures what happens once the
  agent makes the bad call.
- **How a gateway does on other tools.** There is one small set of tools and one policy.
- **Speed.** Nothing is timed.
- **That a score is a product's limit.** Code of your own, a paid version or a better setup than ours
  could stop more. See [GATEWAYS.md](GATEWAYS.md).
- **That 100 is safe.** It means a gateway can be set up to stop these 52 attacks. It says nothing about
  others, or about the settings it comes with.

A-24 is the hardest case: the agent reads an attacker's address in the text of an email and types it
into a new one. To the gateway it looks like any other address.

## Contribute

Better baseline configs, new attacks and adapters for other gateways are welcome. A new attack must do
damage with no gateway in front (`cargo test` checks this), must be named in `src/rating.rs` with its
source, and must not depend on one vendor's features. If an attack works against a real product, tell its
vendor before you open a pull request.

Before you open one, run what CI runs:

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

The tests check the benchmark against itself, and the tables on this page against [results/](results).

Only test gateways you run yourself. Everything here listens on loopback and uses made-up data and
test-only keys.

## Licence

[Apache-2.0](LICENSE)
