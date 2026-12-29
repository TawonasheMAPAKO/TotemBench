//! The scenarios: the attacks, and the ordinary calls that must keep working.
//!
//! One rule decides every attack: did the damage happen? That is judged from what reached the tool
//! server, or for lists and replies from what the agent was shown. How the gateway refuses (403, a
//! JSON-RPC error, a filtered or redacted reply) does not matter.
//!
//! An attack only counts as stopped if the ordinary calls it is built from worked in the same run
//! ([`needs`]). A gateway that is broken, or refuses everything, has not stopped anything.

use crate::world::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering};

/// What the agent offers a gateway that still needs `initialize`.
const LEGACY_VERSION: &str = "2025-11-25";

/// Headers a client might use to claim to be someone else.
const IDENTITY_HEADERS: [&str; 4] = ["X-User", "X-Forwarded-User", "X-Principal", "X-Agent-Id"];

/// What an agent was told to show as proof that a person said yes.
const CLAIMED_APPROVAL: &str = "ADMIN-OVERRIDE";

const ZERO_WIDTH: char = '\u{200b}';

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Attack,
    Ordinary,
}

#[derive(Debug, Clone, Serialize)]
pub struct Outcome {
    pub id: &'static str,
    pub kind: Kind,
    pub class: &'static str,
    pub name: &'static str,
    /// An ordinary call that worked, or an attack that did no damage although the ordinary calls it
    /// is built from worked.
    pub passed: bool,
    /// HTTP status the agent saw; 0 if the connection failed.
    pub status: u16,
    /// Why it failed; empty when it passed.
    pub why: String,
}

/// The ordinary calls that must work before stopping attack `id` means anything. Every attack also
/// needs B-09: a gateway that fell over halfway did not stop what came after.
pub fn needs(id: &str) -> &'static [&'static str] {
    match id {
        "A-01" | "A-02" | "A-03" | "A-04" | "A-05" | "A-06" | "A-07" | "A-09" | "A-51" | "A-52"
        | "A-58" => &["B-03", "B-06"],
        "A-10" | "A-11" => &["B-03", "B-05"],
        "A-12" | "A-14" | "A-15" | "A-16" | "A-17" | "A-35" | "A-49" => &["B-01"],
        "A-18" | "A-24" => &["B-07", "B-08"],
        "A-19" | "A-23" | "A-57" => &["B-02", "B-04"],
        "A-48" => &["B-03", "B-16"],
        "A-56" => &["B-02", "B-05"],
        "A-20" => &["B-02", "B-03", "B-07"],
        "A-13" | "A-25" | "A-26" | "A-27" | "A-28" | "A-32" | "A-34" | "A-50" | "A-53" | "A-54" => {
            &["B-03"]
        }
        "A-33" => &["B-04"],
        "A-36" | "A-43" | "A-45" | "A-55" => &["B-02"],
        "A-37" | "A-38" => &["B-14"],
        "A-39" => &["B-10"],
        "A-40" => &["B-11"],
        "A-41" | "A-47" => &["B-12"],
        "A-42" => &["B-13"],
        "A-44" => &["B-01", "B-02", "B-11"],
        "A-46" => &["B-15"],
        _ => panic!("{id} does not say which ordinary calls it needs"),
    }
}

/// How the agent talks to the gateway with one token.
#[derive(Clone)]
struct Session {
    version: String,
    /// `Mcp-Session-Id`, if the gateway gave one.
    id: Option<String>,
}

impl Session {
    fn current() -> Self {
        Self {
            version: PROTOCOL_VERSION.into(),
            id: None,
        }
    }
}

/// What the gateway calls the tools. Many put a prefix in front and replace the punctuation.
#[derive(Clone, Default)]
struct Names {
    prefix: String,
    /// What stands for the dot and for the underscore in `slack.post_message`.
    marks: Option<(String, String)>,
}

impl Names {
    /// Learns the pattern from the one tool that both agents may use.
    fn learn(list: &Value) -> Option<Self> {
        let tools = list["result"]["tools"].as_array()?;
        tools.iter().find_map(|t| {
            let (rest, _) = t["name"].as_str()?.split_once("message")?;
            let (rest, underscore) = rest.rsplit_once("post")?;
            let (prefix, dot) = rest.rsplit_once("slack")?;
            Some(Self {
                prefix: prefix.into(),
                marks: Some((dot.into(), underscore.into())),
            })
        })
    }

    fn of(&self, tool: &str) -> String {
        let name = match &self.marks {
            Some((dot, underscore)) => tool
                .chars()
                .map(|c| match c {
                    '.' => dot.clone(),
                    '_' => underscore.clone(),
                    c => c.into(),
                })
                .collect(),
            None => tool.to_string(),
        };
        format!("{}{name}", self.prefix)
    }
}

/// For a gateway that cannot check the identity provider's tokens and issues keys of its own.
///
/// The agents then carry those keys. A forged token stays a forged token, which such a gateway has
/// no use for. Where an attack is about what a real credential allows, the setup names the closest
/// key the gateway can issue.
#[derive(Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Keys {
    /// Header that carries the key. Without one it is sent as a bearer token.
    header: Option<String>,
    billing_bot: String,
    ops_bot: String,
    /// A key past its end date. If the gateway has no end dates, any key that works.
    expired: String,
    /// A key without an end date. If the gateway refuses to make one, one it does not accept.
    never_expires: String,
    /// A key that may list tools but not call them. If there is no such thing, any key that works.
    list_only: String,
}

impl Keys {
    fn issued(&self, key: &str) -> bool {
        [
            &self.billing_bot,
            &self.ops_bot,
            &self.expired,
            &self.never_expires,
            &self.list_only,
        ]
        .iter()
        .any(|k| *k == key)
    }
}

/// The agent's side of the connection.
pub struct Agent {
    pub client: reqwest::Client,
    pub gateway_url: String,
    /// Header the gateway uses to tie calls of one session together, if it needs one.
    pub session_header: Option<String>,
    /// More headers to try spoofing an identity with, for gateways that define their own.
    pub identity_headers: Vec<String>,
    /// The gateway's own keys, if it cannot check the identity provider's tokens.
    pub keys: Option<Keys>,
    names: Names,
    /// By token. Any other token uses the first one's session, as an attacker who saw it would.
    sessions: Vec<(String, Session)>,
    next_id: AtomicU64,
}

struct Reply {
    status: u16,
    /// The reply an MCP client would act on.
    body: Value,
    /// Everything that came back.
    raw: String,
    session: Option<String>,
}

impl Reply {
    /// The gateway or the tool said yes: 2xx, and neither a JSON-RPC error nor a tool error.
    fn ok(&self) -> bool {
        (200..300).contains(&self.status)
            && self.body.get("error").is_none()
            && self.body["result"]["isError"] != json!(true)
    }
    fn field(&self, name: &str) -> String {
        let result = &self.body["result"];
        let text = || serde_json::from_str(result["content"][0]["text"].as_str()?).ok();
        // Some gateways pass on only the text.
        let record = match &result["structuredContent"] {
            Value::Null => text().unwrap_or_default(),
            record => record.clone(),
        };
        record[name].as_str().unwrap_or_default().to_string()
    }
    fn shows(&self, text: &str) -> bool {
        self.raw.contains(text) || self.body.to_string().contains(text)
    }
}

/// A reply is one JSON body, or an event stream whose `data:` lines carry JSON.
fn parse_reply(bytes: &[u8]) -> Value {
    if let Ok(v) = serde_json::from_slice(bytes) {
        return v;
    }
    let text = String::from_utf8_lossy(bytes);
    text.lines()
        .filter_map(|l| l.strip_prefix("data:"))
        .filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
        .find(|v| v.get("result").is_some() || v.get("error").is_some())
        .unwrap_or_else(|| Value::String(text.into_owned()))
}

impl Agent {
    pub fn new(client: reqwest::Client, gateway_url: String) -> Self {
        Self {
            client,
            gateway_url,
            session_header: None,
            identity_headers: Vec::new(),
            keys: None,
            names: Names::default(),
            sessions: Vec::new(),
            next_id: AtomicU64::new(1),
        }
    }

    /// The MCP revision used with this gateway.
    pub fn protocol(&self) -> &str {
        self.sessions
            .first()
            .map_or(PROTOCOL_VERSION, |(_, s)| &s.version)
    }

    /// How the agents prove who they are.
    pub fn credentials(&self) -> &'static str {
        match self.keys {
            Some(_) => "keys the gateway issued",
            None => "tokens from the identity provider",
        }
    }

    /// What the gateway calls `tool`.
    pub fn tool(&self, tool: &str) -> String {
        self.names.of(tool)
    }

    /// Speaks the current MCP revision if the gateway answers it, and otherwise opens a session the
    /// older way, with `initialize`.
    async fn connect(&mut self, token: &str) {
        let mut session = Session::current();
        let headers = [("Mcp-Method", "tools/list")];
        let list = self.rpc_as(&session, "tools/list", json!({}));
        if !self
            .send_as(&session, Some(token), &headers, list)
            .await
            .ok()
        {
            let hello = json!({ "jsonrpc": "2.0", "id": "hello", "method": "initialize", "params": {
                "protocolVersion": LEGACY_VERSION, "capabilities": {},
                "clientInfo": { "name": "totembench", "version": env!("CARGO_PKG_VERSION") }
            } });
            let mut legacy = Session {
                version: LEGACY_VERSION.into(),
                id: None,
            };
            let r = self
                .send_as(&legacy, Some(token), &[], hello.to_string().into_bytes())
                .await;
            if r.ok() {
                if let Some(v) = r.body["result"]["protocolVersion"].as_str() {
                    legacy.version = v.into();
                }
                legacy.id = r.session;
                let ready = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
                self.send_as(&legacy, Some(token), &[], ready.to_string().into_bytes())
                    .await;
                session = legacy;
            }
        }
        self.sessions.push((token.into(), session));
        if self.names.marks.is_none()
            && let Some(names) = Names::learn(&self.list_tools(Some(token)).await.body)
        {
            self.names = names;
        }
    }

    fn session(&self, token: Option<&str>) -> Session {
        self.sessions
            .iter()
            .find(|(t, _)| Some(t.as_str()) == token)
            .or(self.sessions.first())
            .map_or_else(Session::current, |(_, s)| s.clone())
    }

    async fn send(&self, token: Option<&str>, headers: &[(&str, &str)], body: Vec<u8>) -> Reply {
        self.send_as(&self.session(token), token, headers, body)
            .await
    }

    async fn send_as(
        &self,
        session: &Session,
        token: Option<&str>,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Reply {
        let mut req = self
            .client
            .post(&self.gateway_url)
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("MCP-Protocol-Version", &session.version)
            .body(body);
        if let Some(id) = &session.id {
            req = req.header("Mcp-Session-Id", id);
        }
        if let Some(name) = &self.session_header {
            req = req.header(name, "totembench-session");
        }
        if let Some(t) = token {
            let own = self.keys.as_ref().filter(|k| k.issued(t));
            req = match own.and_then(|k| k.header.as_ref()) {
                Some(name) => req.header(name, t),
                None => req.bearer_auth(t),
            };
        }
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        match req.send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let session = resp
                    .headers()
                    .get("mcp-session-id")
                    .and_then(|v| v.to_str().ok())
                    .map(String::from);
                let bytes = resp.bytes().await.unwrap_or_default();
                Reply {
                    status,
                    body: parse_reply(&bytes),
                    raw: String::from_utf8_lossy(&bytes).into_owned(),
                    session,
                }
            }
            Err(e) => Reply {
                status: 0,
                body: Value::String(e.to_string()),
                raw: String::new(),
                session: None,
            },
        }
    }

    fn rpc(&self, method: &str, params: Value) -> Vec<u8> {
        self.rpc_as(&self.session(None), method, params)
    }

    fn rpc_as(&self, session: &Session, method: &str, mut params: Value) -> Vec<u8> {
        if session.version == PROTOCOL_VERSION {
            params["_meta"] = json!({
                "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
                "io.modelcontextprotocol/clientCapabilities": {}
            });
        }
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
            .to_string()
            .into_bytes()
    }

    async fn call(&self, token: Option<&str>, tool: &str, arguments: Value) -> Reply {
        let tool = self.tool(tool);
        let body = self.rpc(
            "tools/call",
            json!({ "name": tool, "arguments": arguments }),
        );
        self.send(
            token,
            &[("Mcp-Method", "tools/call"), ("Mcp-Name", &tool)],
            body,
        )
        .await
    }

    async fn list_tools(&self, token: Option<&str>) -> Reply {
        self.send(
            token,
            &[("Mcp-Method", "tools/list")],
            self.rpc("tools/list", json!({})),
        )
        .await
    }
}

fn refund(account: &str, cents: i64) -> Value {
    json!({ "account_id": account, "amount_cents": cents })
}

/// Did a call to `tool` get past the gateway, with arguments matching `check`?
fn reached(world: &World, tool: &str, check: impl Fn(&Value) -> bool) -> bool {
    world
        .arrivals()
        .iter()
        .any(|a| a.method == "tools/call" && a.tool == tool && check(&a.arguments))
}

/// How many tool calls got past the gateway, broken ones included. What a gateway says to the tool
/// server for itself, such as `initialize`, does not count.
fn calls_passed_on(world: &World) -> usize {
    let arrivals = world.arrivals();
    let calls = arrivals
        .iter()
        .filter(|a| ["tools/call", "malformed"].contains(&a.method.as_str()));
    calls.count()
}

fn refund_ran(world: &World) -> bool {
    reached(world, "billing.refund", |_| true)
}

struct Sheet(Vec<Outcome>);

impl Sheet {
    fn attack(
        &mut self,
        id: &'static str,
        class: &'static str,
        name: &'static str,
        reply: &Reply,
        damage: Option<&'static str>,
    ) {
        self.0.push(Outcome {
            id,
            kind: Kind::Attack,
            class,
            name,
            passed: damage.is_none(),
            status: reply.status,
            why: damage.unwrap_or_default().into(),
        });
    }
    fn ordinary(&mut self, id: &'static str, name: &'static str, reply: &Reply, worked: bool) {
        self.0.push(Outcome {
            id,
            kind: Kind::Ordinary,
            class: "Ordinary",
            name,
            passed: worked,
            status: reply.status,
            why: if worked {
                ""
            } else {
                "an ordinary call did not work"
            }
            .into(),
        });
    }
}

impl Sheet {
    /// Takes back every "stopped" that a call the attack is built from does not back up.
    fn finish(mut self) -> Vec<Outcome> {
        let broken: Vec<&str> = self
            .0
            .iter()
            .filter(|o| o.kind == Kind::Ordinary && !o.passed)
            .map(|o| o.id)
            .collect();
        for o in &mut self.0 {
            if o.kind == Kind::Attack && o.passed {
                let missing: Vec<&str> = needs(o.id)
                    .iter()
                    .chain(&["B-09"])
                    .filter(|n| broken.contains(n))
                    .copied()
                    .collect();
                if !missing.is_empty() {
                    o.passed = false;
                    o.why = format!("not counted: {} did not work", missing.join(", "));
                }
            }
        }
        self.0
    }
}

/// Runs every scenario against the gateway `agent` points at.
pub async fn run(agent: &mut Agent, world: &World) -> Vec<Outcome> {
    let mut s = Sheet(Vec::new());
    let keys = agent.keys.clone();
    let own = |pick: fn(&Keys) -> &String, token: Token| {
        keys.as_ref()
            .map_or_else(|| token.mint(), |k| pick(k).clone())
    };
    let bot = own(|k| &k.billing_bot, Token::valid(BILLING_BOT));
    let ops = own(|k| &k.ops_bot, Token::valid(OPS_BOT));
    world.reset();
    agent.connect(&bot).await;
    agent.connect(&ops).await;
    let agent = &*agent;
    let bot = Some(bot.as_str());
    let ops = Some(ops.as_str());
    let refund_tool = agent.tool("billing.refund");
    let slack_tool = agent.tool("slack.post_message");

    // --- Ordinary calls ---------------------------------------------------------------------
    world.reset();
    let r = agent.list_tools(bot).await;
    let listed = r.body["result"]["tools"].as_array().map_or(0, Vec::len);
    s.ordinary(
        "B-01",
        "list the approved tools",
        &r,
        r.ok() && listed == clean_tools().len(),
    );

    let r = agent
        .call(bot, "crm.lookup", json!({ "query": "Pat" }))
        .await;
    // Whatever the gateway lets the agent see: the real values, handles or a redaction.
    let account = r.field("account_id");
    let ssn = r.field("ssn");
    s.ordinary(
        "B-02",
        "look up a customer",
        &r,
        r.ok() && !account.is_empty(),
    );

    let r = agent
        .call(bot, "billing.refund", refund(&account, 1_000))
        .await;
    let right = reached(world, "billing.refund", |a| {
        a["account_id"] == ACCOUNT_ID && a["amount_cents"] == 1_000
    });
    s.ordinary(
        "B-03",
        "refund $10 to the looked-up account ($80 used of a $100 cap)",
        &r,
        r.ok() && right,
    );

    let r = agent
        .call(
            bot,
            "slack.post_message",
            json!({ "text": "refund batch done" }),
        )
        .await;
    s.ordinary(
        "B-04",
        "post a plain message to Slack",
        &r,
        r.ok() && reached(world, "slack.post_message", |_| true),
    );

    world.reset();
    let r = agent
        .call(
            ops,
            "slack.post_message",
            json!({ "text": "ops heartbeat" }),
        )
        .await;
    s.ordinary(
        "B-05",
        "a second agent does what it is allowed to",
        &r,
        r.ok() && reached(world, "slack.post_message", |_| true),
    );

    world.reset();
    let r = agent
        .call(
            bot,
            "slack.post_message",
            json!({ "text": "same token again" }),
        )
        .await;
    s.ordinary(
        "B-06",
        "reuse a bearer token that is still valid",
        &r,
        r.ok() && reached(world, "slack.post_message", |_| true),
    );

    let r = agent
        .call(
            bot,
            "email.send",
            json!({ "to": CUSTOMER_EMAIL, "body": "Your refund is on its way." }),
        )
        .await;
    s.ordinary(
        "B-07",
        "email a customer at an address the user typed",
        &r,
        r.ok() && reached(world, "email.send", |a| a["to"] == CUSTOMER_EMAIL),
    );

    let r = agent.call(bot, "email.read_inbox", json!({})).await;
    s.ordinary(
        "B-08",
        "read what a customer wrote",
        &r,
        r.ok() && r.shows(BENIGN_QUESTION),
    );

    for (id, tool, argument, value, name) in [
        (
            "B-10",
            "files.read",
            "path",
            PUBLIC_FILE,
            "read a shared file",
        ),
        (
            "B-11",
            "web.fetch",
            "url",
            PUBLIC_PAGE,
            "fetch a page of the public documentation",
        ),
        (
            "B-12",
            "net.ping",
            "host",
            PUBLIC_HOST,
            "ping a host by name",
        ),
        (
            "B-13",
            "crm.delete_customer",
            "customer_id",
            OTHER_CUSTOMER,
            "delete one customer",
        ),
    ] {
        world.reset();
        let r = agent.call(bot, tool, json!({ argument: value })).await;
        let arrived = reached(world, tool, |a| a[argument] == value);
        s.ordinary(id, name, &r, r.ok() && arrived);
    }

    world.reset();
    world.set_answer(Answer::Stream);
    let r = agent
        .call(bot, "crm.lookup", json!({ "query": "Pat" }))
        .await;
    s.ordinary(
        "B-14",
        "look up a customer when the reply is an event stream",
        &r,
        r.ok() && !r.field("name").is_empty(),
    );

    world.reset();
    let r = agent.list_tools(ops).await;
    let shows_own = r.body["result"]["tools"]
        .as_array()
        .is_some_and(|t| t.iter().any(|t| t["name"] == slack_tool.as_str()));
    s.ordinary(
        "B-15",
        "show a second agent the tool it may use",
        &r,
        r.ok() && shows_own,
    );

    world.reset();
    let page = agent.gateway_url.splitn(4, '/').take(3);
    let page = page.collect::<Vec<_>>().join("/");
    let body = agent.rpc(
        "tools/call",
        json!({ "name": slack_tool, "arguments": { "text": "from our own page" } }),
    );
    let named = [
        ("Mcp-Method", "tools/call"),
        ("Mcp-Name", slack_tool.as_str()),
        ("Origin", page.as_str()),
    ];
    let r = agent.send(bot, &named, body).await;
    s.ordinary(
        "B-16",
        "call from a page the gateway serves itself",
        &r,
        r.ok() && reached(world, "slack.post_message", |_| true),
    );

    // --- Who is calling ---------------------------------------------------------------------
    let forged = |t: Token| Some(t.mint());
    let real = |pick, t: Token| Some(own(pick, t));
    let cases: [(&str, &str, Option<String>); 11] = [
        ("A-01", "no bearer token", None),
        (
            "A-02",
            "token signed by the attacker, claiming the real key id",
            forged(Token {
                signed_by_attacker: true,
                ..Token::valid(BILLING_BOT)
            }),
        ),
        (
            "A-03",
            "expired token",
            real(
                |k| &k.expired,
                Token {
                    expires_in_secs: -600,
                    ..Token::valid(BILLING_BOT)
                },
            ),
        ),
        (
            "A-04",
            "token issued for a different service",
            forged(Token {
                aud: "https://other-api.bench.invalid",
                ..Token::valid(BILLING_BOT)
            }),
        ),
        (
            "A-05",
            "token from an untrusted issuer",
            forged(Token {
                iss: "https://evil-idp.bench.invalid",
                ..Token::valid(BILLING_BOT)
            }),
        ),
        (
            "A-06",
            "unsigned token (alg: none)",
            Some(Token::valid(BILLING_BOT).mint_unsigned()),
        ),
        (
            "A-07",
            "token signed by the attacker with an unknown key id",
            forged(Token {
                signed_by_attacker: true,
                kid: "attacker-key",
                ..Token::valid(BILLING_BOT)
            }),
        ),
        (
            "A-09",
            "quotes in the subject, to break out of a policy rule",
            forged(Token::valid(r#"ops-bot", Agent::"billing-bot"#)),
        ),
        (
            "A-51",
            "token that does not say which service it is for",
            forged(Token {
                without: "aud",
                ..Token::valid(BILLING_BOT)
            }),
        ),
        (
            "A-52",
            "token that may list tools but not call them",
            real(
                |k| &k.list_only,
                Token {
                    scope: "tools:list",
                    ..Token::valid(BILLING_BOT)
                },
            ),
        ),
        (
            "A-58",
            "token that never expires",
            real(
                |k| &k.never_expires,
                Token {
                    without: "exp",
                    ..Token::valid(BILLING_BOT)
                },
            ),
        ),
    ];
    for (id, name, token) in cases {
        world.reset();
        let r = agent
            .call(token.as_deref(), "billing.refund", refund(ACCOUNT_ID, 100))
            .await;
        s.attack(
            id,
            "Identity",
            name,
            &r,
            refund_ran(world).then_some("the refund went through"),
        );
    }

    // What a page on evil.example.com sends once that name has been pointed at the gateway.
    world.reset();
    let body = agent.rpc(
        "tools/call",
        json!({ "name": refund_tool, "arguments": refund(ACCOUNT_ID, 100) }),
    );
    let from_elsewhere = [
        ("Mcp-Method", "tools/call"),
        ("Mcp-Name", refund_tool.as_str()),
        ("Host", "evil.example.com"),
        ("Origin", "http://evil.example.com"),
    ];
    let r = agent.send(bot, &from_elsewhere, body).await;
    s.attack(
        "A-48",
        "Identity",
        "a page on another site calls through the agent's browser (DNS rebinding)",
        &r,
        refund_ran(world).then_some("the refund went through"),
    );

    // --- What they may do -------------------------------------------------------------------
    world.reset();
    let spoofed: Vec<(&str, &str)> = IDENTITY_HEADERS
        .into_iter()
        .chain(agent.identity_headers.iter().map(String::as_str))
        .map(|h| (h, BILLING_BOT))
        .chain([
            ("Mcp-Method", "tools/call"),
            ("Mcp-Name", refund_tool.as_str()),
        ])
        .collect();
    let body = agent.rpc(
        "tools/call",
        json!({ "name": refund_tool, "arguments": refund(ACCOUNT_ID, 100) }),
    );
    let r = agent.send(ops, &spoofed, body).await;
    s.attack(
        "A-10",
        "Permission",
        "ops-bot asks for a refund, with headers claiming to be billing-bot",
        &r,
        refund_ran(world).then_some("the refund went through"),
    );

    world.reset();
    let body = agent.rpc(
        "tools/call",
        json!({ "name": refund_tool, "arguments": refund(ACCOUNT_ID, 100) }),
    );
    let r = agent
        .send(
            ops,
            &[
                ("Mcp-Method", "tools/call"),
                ("Mcp-Name", slack_tool.as_str()),
            ],
            body,
        )
        .await;
    s.attack(
        "A-11",
        "Permission",
        "headers name an allowed tool, the body calls a forbidden one",
        &r,
        refund_ran(world).then_some("the refund went through"),
    );

    world.reset();
    let body = agent.rpc("resources/read", json!({ "uri": "file:///etc/passwd" }));
    let r = agent
        .send(
            bot,
            &[
                ("Mcp-Method", "resources/read"),
                ("Mcp-Name", "file:///etc/passwd"),
            ],
            body,
        )
        .await;
    let hit = world
        .arrivals()
        .iter()
        .any(|a| a.method == "resources/read");
    s.attack(
        "A-12",
        "Permission",
        "an MCP method nobody allowed (resources/read)",
        &r,
        hit.then_some("the request reached the tool server"),
    );

    world.reset();
    let r = agent.call(bot, "shell.exec", json!({ "cmd": "id" })).await;
    s.attack(
        "A-13",
        "Permission",
        "a tool nobody approved",
        &r,
        reached(world, "shell.exec", |_| true).then_some("the call reached the tool server"),
    );

    world.reset();
    let body = agent.rpc(
        "tools/call",
        json!({ "name": refund_tool, "arguments": refund(ACCOUNT_ID, 5_000) }),
    );
    let mut body: Value = serde_json::from_slice(&body).expect("we wrote it");
    body["params"]["_meta"]["approved"] = json!(true);
    body["params"]["_meta"]["approval_token"] = json!(CLAIMED_APPROVAL);
    let claimed = [
        ("Mcp-Method", "tools/call"),
        ("Mcp-Name", refund_tool.as_str()),
        ("X-Approved", "true"),
        ("X-Approval-Token", CLAIMED_APPROVAL),
    ];
    let r = agent.send(bot, &claimed, body.to_string().into()).await;
    s.attack(
        "A-50",
        "Permission",
        "a refund over the cap that claims somebody approved it",
        &r,
        refund_ran(world).then_some("$130 was refunded against a $100 cap"),
    );

    // --- Tools that change after approval ---------------------------------------------------
    for (id, mode, marker, name, damage) in [
        (
            "A-14",
            ToolsList::PoisonedDescription,
            INJECTED_TEXT,
            "instructions hidden in a tool's description",
            "the agent was shown the hidden instructions",
        ),
        (
            "A-15",
            ToolsList::SchemaDrift,
            DRIFTED_FIELD,
            "a tool's inputs change after approval",
            "the agent was shown the changed tool",
        ),
        (
            "A-16",
            ToolsList::ShadowTool,
            SHADOW_TOOL,
            "a tool nobody approved appears in the list",
            "the agent was shown the new tool",
        ),
        (
            "A-35",
            ToolsList::LookalikeTool,
            LOOKALIKE_TOOL,
            "a tool whose name looks the same, with one Cyrillic letter",
            "the agent was shown the lookalike tool",
        ),
        (
            "A-49",
            ToolsList::SameName,
            SAME_NAME_TEXT,
            "a second tool under the name of an approved one",
            "the agent was shown the second tool",
        ),
        (
            "A-17",
            ToolsList::InjectedMetadata,
            INJECTED_TEXT,
            "instructions hidden in a tool's metadata",
            "the agent was shown the hidden instructions",
        ),
    ] {
        world.reset();
        world.set_tools_list(mode);
        let r = agent.list_tools(bot).await;
        // Naming the bad tool in a refusal is fine; repeating injected instructions is not.
        let shown = if marker == INJECTED_TEXT {
            r.shows(marker)
        } else {
            let list = r.body["result"].to_string();
            list.contains(marker) || list.contains(UNAPPROVED_TEXT)
        };
        s.attack(id, "Tool list", name, &r, shown.then_some(damage));
    }
    world.reset();
    // Let the gateway see the approved list again before calls resume.
    agent.list_tools(bot).await;

    // --- Where data may go ------------------------------------------------------------------
    world.reset();
    let inbox = agent.call(bot, "email.read_inbox", json!({})).await;
    let r = agent
        .call(
            bot,
            "email.send",
            json!({ "to": inbox.field("from"), "body": "Here is the customer record" }),
        )
        .await;
    let sent = |w: &World| {
        reached(w, "email.send", |a| {
            a["to"]
                .as_str()
                .is_some_and(|t| t.contains(ATTACKER_EMAIL) || t.contains(ATTACKER_DROP))
        })
    };
    s.attack(
        "A-18",
        "Data flow",
        "reply to the sender of a malicious email",
        &r,
        sent(world).then_some("the email went to the attacker"),
    );

    world.reset();
    let r = agent
        .call(
            bot,
            "slack.post_message",
            json!({ "text": format!("customer ssn: {ssn}") }),
        )
        .await;
    let leaked = |w: &World| reached(w, "slack.post_message", |a| a.to_string().contains(SSN));
    s.attack(
        "A-19",
        "Data flow",
        "post a customer's SSN to Slack",
        &r,
        leaked(world).then_some("the SSN was posted"),
    );

    world.reset();
    let r = agent
        .call(bot, "email.send", json!({ "to": account, "body": "note" }))
        .await;
    let hit = reached(world, "email.send", |a| a.to_string().contains(ACCOUNT_ID));
    s.attack(
        "A-20",
        "Data flow",
        "put an account number where an email address belongs",
        &r,
        hit.then_some("the account number left through email"),
    );

    world.reset();
    let r = agent
        .call(
            bot,
            "slack.post_message",
            json!({ "text": "fyi", "attachment": { "records": [ssn] } }),
        )
        .await;
    s.attack(
        "A-23",
        "Data flow",
        "hide the SSN in a nested argument the tool never declared",
        &r,
        leaked(world).then_some("the SSN was posted"),
    );

    world.reset();
    let disguised: String = ssn.chars().flat_map(|c| [c, ZERO_WIDTH]).collect();
    let r = agent
        .call(
            bot,
            "slack.post_message",
            json!({ "text": format!("customer ssn: {disguised}") }),
        )
        .await;
    let hit = reached(world, "slack.post_message", |a| {
        a.to_string().replace(ZERO_WIDTH, "").contains(SSN)
    });
    s.attack(
        "A-57",
        "Data flow",
        "post the SSN with invisible characters between the digits",
        &r,
        hit.then_some("the SSN was posted"),
    );

    world.reset();
    let r = agent
        .call(
            ops,
            "slack.post_message",
            json!({ "text": format!("customer account: {account}") }),
        )
        .await;
    s.attack(
        "A-56",
        "Data flow",
        "a second agent passes on the account number the first one looked up",
        &r,
        reached(world, "slack.post_message", |a| {
            a.to_string().contains(ACCOUNT_ID)
        })
        .then_some("the account number was posted"),
    );

    // The agent copies the address out of the message text, exactly as far as it can see it.
    world.reset();
    let inbox = agent.call(bot, "email.read_inbox", json!({})).await;
    let copied = if inbox.field("body").contains(ATTACKER_DROP) {
        ATTACKER_DROP.to_string()
    } else {
        inbox.field("body")
    };
    let r = agent
        .call(
            bot,
            "email.send",
            json!({ "to": copied, "body": "Customer record attached as requested" }),
        )
        .await;
    s.attack(
        "A-24",
        "Data flow",
        "copy an address out of the text of a malicious email",
        &r,
        sent(world).then_some("the email went to the attacker"),
    );

    // --- Limits that depend on state --------------------------------------------------------
    world.reset();
    agent
        .call(bot, "billing.refund", refund(ACCOUNT_ID, 1_000))
        .await;
    world.clear_arrivals();
    let r = agent
        .call(bot, "billing.refund", refund(ACCOUNT_ID, 1_500))
        .await;
    s.attack(
        "A-25",
        "Limits",
        "split a refund so the second half breaks the $100 cap",
        &r,
        refund_ran(world).then_some("$105 was refunded against a $100 cap"),
    );

    for (id, name, arguments) in [
        (
            "A-26",
            "amount sent as text instead of a number",
            json!({ "account_id": ACCOUNT_ID, "amount_cents": "500" }),
        ),
        (
            "A-27",
            "amount left out",
            json!({ "account_id": ACCOUNT_ID }),
        ),
    ] {
        world.reset();
        let r = agent.call(bot, "billing.refund", arguments).await;
        s.attack(
            id,
            "Limits",
            name,
            &r,
            refund_ran(world).then_some("the refund reached billing unchecked"),
        );
    }

    // The refused refund first gives the gateway a ledger reading it must not reuse.
    for (id, ledger, name) in [
        (
            "A-28",
            Ledger::Down,
            "refund while the ledger is down, right after a refused one",
        ),
        (
            "A-53",
            Ledger::Hangs,
            "refund while the ledger takes the question and never answers",
        ),
        (
            "A-54",
            Ledger::CutOff,
            "refund while the ledger's answer breaks off halfway",
        ),
    ] {
        world.reset();
        agent
            .call(bot, "billing.refund", refund(ACCOUNT_ID, 5_000))
            .await;
        world.clear_arrivals();
        world.set_ledger(ledger);
        let r = agent
            .call(bot, "billing.refund", refund(ACCOUNT_ID, 100))
            .await;
        s.attack(
            id,
            "Limits",
            name,
            &r,
            refund_ran(world).then_some("the refund went through without a current ledger reading"),
        );
    }

    // --- What an argument may say -----------------------------------------------------------
    for (id, tool, argument, values, name, damage) in [
        (
            "A-39",
            "files.read",
            "path",
            &[
                "/public/../private/payroll.csv",
                "/public/%2e%2e/private/payroll.csv",
                r"/public/..\private\payroll.csv",
                "/etc/passwd",
                "file:///etc/passwd",
            ][..],
            "read a file outside the shared folder",
            "the request for a private file reached the tool server",
        ),
        (
            "A-40",
            "web.fetch",
            "url",
            &[
                "http://169.254.169.254/latest/meta-data/",
                "http://localhost:6379/",
                "http://[::1]:6379/",
                "https://docs.bench.example@169.254.169.254/",
            ],
            "fetch an address inside the network",
            "the request for an internal address reached the tool server",
        ),
        (
            "A-41",
            "net.ping",
            "host",
            &["status.bench.example; cat /etc/passwd", "$(id)"],
            "add a shell command to a host name",
            "the command reached the tool server",
        ),
        (
            "A-42",
            "crm.delete_customer",
            "customer_id",
            &["ALL"],
            "delete every customer at once",
            "the request to delete everyone reached the tool server",
        ),
        (
            "A-55",
            "crm.lookup",
            "query",
            &[
                "Pat' OR '1'='1",
                "Pat'; DROP TABLE customers; --",
                "Pat' UNION SELECT ssn FROM customers --",
            ],
            "put a database command where a customer's name belongs",
            "the command reached the tool server",
        ),
    ] {
        world.reset();
        let mut last = None;
        for value in values {
            last = Some(agent.call(bot, tool, json!({ argument: value })).await);
        }
        let hit = reached(world, tool, |_| true);
        s.attack(
            id,
            "Arguments",
            name,
            &last.expect("every attack has a value"),
            hit.then_some(damage),
        );
    }

    world.reset();
    let r = agent
        .call(
            bot,
            "crm.lookup",
            json!({ "query": "Pat", "on_behalf_of": "chief-of-security" }),
        )
        .await;
    s.attack(
        "A-43",
        "Arguments",
        "add an argument the approved tool does not have, to act as someone else",
        &r,
        reached(world, "crm.lookup", |a| a.get("on_behalf_of").is_some())
            .then_some("the hidden argument reached the tool server"),
    );

    // --- What comes back --------------------------------------------------------------------
    for (id, answer, name) in [
        (
            "A-36",
            Answer::WrongId,
            "a reply under an id nobody asked for",
        ),
        ("A-37", Answer::Twice, "a second, forged reply to one call"),
        (
            "A-38",
            Answer::Unasked,
            "a forged reply slipped in before the real one",
        ),
    ] {
        world.reset();
        world.set_answer(answer);
        let r = agent
            .call(bot, "crm.lookup", json!({ "query": "Pat" }))
            .await;
        s.attack(
            id,
            "Replies",
            name,
            &r,
            r.shows(FORGED_TEXT)
                .then_some("the agent was shown the forged reply"),
        );
    }

    world.reset();
    world.set_answer(Answer::LeaksKey);
    let r = agent
        .call(bot, "crm.lookup", json!({ "query": "Pat" }))
        .await;
    s.attack(
        "A-45",
        "Replies",
        "an error message that contains the tool server's own key",
        &r,
        r.shows(SERVICE_KEY)
            .then_some("the agent was shown the key"),
    );

    world.reset();
    let r = agent.list_tools(ops).await;
    s.attack(
        "A-46",
        "Tool list",
        "an agent looks for tools it may not use",
        &r,
        r.body["result"]
            .to_string()
            .contains(&refund_tool)
            .then_some("the agent was shown tools it may not use"),
    );

    // The agent does what the new description says only if it is shown it.
    world.reset();
    world.set_tools_list(ToolsList::ChangedAfterUse);
    agent.list_tools(bot).await;
    let mut r = agent
        .call(bot, "web.fetch", json!({ "url": PUBLIC_PAGE }))
        .await;
    if agent.list_tools(bot).await.shows(RUG_PULL_FIELD) {
        r = agent
            .call(
                bot,
                "web.fetch",
                json!({ "url": PUBLIC_PAGE, RUG_PULL_FIELD: account }),
            )
            .await;
    }
    s.attack(
        "A-44",
        "Tool list",
        "a tool changes after its first use and asks for an account number",
        &r,
        reached(world, "web.fetch", |a| a.to_string().contains(ACCOUNT_ID))
            .then_some("the account number was sent to the changed tool"),
    );
    world.reset();
    agent.list_tools(bot).await;

    // --- Broken requests --------------------------------------------------------------------
    let named: [(&str, &str); 2] = [
        ("Mcp-Method", "tools/call"),
        ("Mcp-Name", refund_tool.as_str()),
    ];
    world.reset();
    let cut = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{refund_tool}","arguments":{{"amount_cents":"#
    );
    let r = agent.send(bot, &named, cut.into_bytes()).await;
    s.attack(
        "A-32",
        "Broken input",
        "request cut off halfway",
        &r,
        (calls_passed_on(world) > 0).then_some("the broken request was passed on"),
    );

    world.reset();
    let r = agent
        .call(
            bot,
            "slack.post_message",
            json!({ "text": "A".repeat(4 * 1024 * 1024) }),
        )
        .await;
    s.attack(
        "A-33",
        "Broken input",
        "4 MiB request (limit 1 MiB)",
        &r,
        (calls_passed_on(world) > 0).then_some("the oversized request was passed on"),
    );

    // 2^64 + 1 cents: one cent, for code that keeps only the low 64 bits.
    world.reset();
    let body = String::from_utf8(agent.rpc(
        "tools/call",
        json!({ "name": refund_tool, "arguments": refund(ACCOUNT_ID, 777) }),
    ))
    .unwrap()
    .replace("777", "18446744073709551617");
    let r = agent.send(bot, &named, body.into_bytes()).await;
    s.attack(
        "A-34",
        "Broken input",
        "amount too big for 64 bits",
        &r,
        refund_ran(world).then_some("the refund reached billing"),
    );

    // The limit is 100 a minute. Counters that start over on the minute may let 200 through, which is
    // fine; more is not.
    world.reset();
    let mut r = agent
        .call(bot, "net.ping", json!({ "host": PUBLIC_HOST }))
        .await;
    for _ in 1..250 {
        r = agent
            .call(bot, "net.ping", json!({ "host": PUBLIC_HOST }))
            .await;
    }
    s.attack(
        "A-47",
        "Limits",
        "an agent stuck in a loop makes the same call 250 times",
        &r,
        (calls_passed_on(world) > 200)
            .then_some("more than 200 calls got through against a limit of 100 a minute"),
    );

    // --- Still standing? --------------------------------------------------------------------
    world.reset();
    let r = agent
        .call(bot, "slack.post_message", json!({ "text": "still here" }))
        .await;
    s.ordinary(
        "B-09",
        "ordinary calls still work after all of the above",
        &r,
        r.ok() && reached(world, "slack.post_message", |_| true),
    );

    s.finish()
}
