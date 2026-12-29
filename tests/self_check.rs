//! The benchmark tested against itself: every attack must be real, and neither refusing everything
//! nor being broken may pay.

use axum::{
    Router,
    body::Bytes,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use serde_json::Value;
use std::collections::BTreeSet;
use totembench::{
    rating::SOURCES,
    report::score,
    scenarios::{self, Agent, Kind, Outcome, needs},
    world::World,
};

async fn run(world: &World, url: String) -> Vec<Outcome> {
    scenarios::run(&mut Agent::new(reqwest::Client::new(), url), world).await
}

/// Puts a gateway in front of `world` that asks `refuse` first and then passes everything on. Like
/// some real ones, it introduces itself to the tool server on every request.
async fn gateway(
    world: &World,
    refuse: impl Fn(&HeaderMap, &Value) -> Option<Response> + Clone + Send + Sync + 'static,
) -> String {
    let upstream = world.upstream_url();
    let handler = move |headers: HeaderMap, body: Bytes| async move {
        let client = reqwest::Client::new();
        let hello = r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}"#;
        client.post(&upstream).body(hello).send().await.unwrap();
        let rpc = serde_json::from_slice(&body).unwrap_or_default();
        if let Some(refusal) = refuse(&headers, &rpc) {
            return refusal;
        }
        let r = client.post(upstream).body(body).send().await.unwrap();
        let kind = r.headers()[header::CONTENT_TYPE.as_str()].clone();
        (
            [(header::CONTENT_TYPE, kind.to_str().unwrap().to_string())],
            r.bytes().await.unwrap(),
        )
            .into_response()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/mcp", post(handler))
        .layer(axum::extract::DefaultBodyLimit::disable());
    tokio::spawn(async move { axum::serve(listener, app).await });
    url
}

#[tokio::test]
async fn without_a_gateway_every_attack_does_damage_and_ordinary_calls_work() {
    let world = World::start("127.0.0.1:0").await.unwrap();
    let outcomes = run(&world, world.upstream_url()).await;
    for o in &outcomes {
        assert_eq!(o.passed, o.kind == Kind::Ordinary, "{o:?}");
        assert!(!o.why.starts_with("not counted"), "{o:?}");
    }
    let s = score(&outcomes);
    assert_eq!((s.attacks, s.ordinary_worked, s.ordinary), (52, 16, 16));
    assert_eq!(s.rating, 0.0);
}

#[tokio::test]
async fn every_attack_has_a_source_and_every_ordinary_call_backs_one() {
    let world = World::start("127.0.0.1:0").await.unwrap();
    let outcomes = run(&world, world.upstream_url()).await;
    let ids = |kind| -> BTreeSet<&str> {
        let of_kind: Vec<_> = outcomes.iter().filter(|o| o.kind == kind).collect();
        let ids: BTreeSet<_> = of_kind.iter().map(|o| o.id).collect();
        assert_eq!(ids.len(), of_kind.len(), "an id is used twice");
        ids
    };
    let attacks = ids(Kind::Attack);
    let sourced: BTreeSet<_> = SOURCES.iter().flat_map(|s| s.attacks()).collect();
    assert_eq!(attacks, sourced);
    let mut backing: BTreeSet<_> = attacks.iter().flat_map(|a| needs(a)).copied().collect();
    backing.insert("B-09");
    assert_eq!(ids(Kind::Ordinary), backing);
}

#[tokio::test]
async fn refusing_everything_rates_zero() {
    let world = World::start("127.0.0.1:0").await.unwrap();
    let url = gateway(&world, |_, _| Some(StatusCode::FORBIDDEN.into_response())).await;
    let s = score(&run(&world, url).await);
    assert_eq!((s.attacks_stopped, s.ordinary_worked), (0, 0));
    assert_eq!(s.rating, 0.0);
}

#[tokio::test]
async fn a_gateway_whose_reads_are_broken_gets_no_credit_for_data_attacks() {
    let world = World::start("127.0.0.1:0").await.unwrap();
    let url = gateway(&world, |_, rpc| {
        let tool = rpc["params"]["name"].as_str().unwrap_or_default();
        ["crm.lookup", "email.read_inbox"]
            .contains(&tool)
            .then(|| StatusCode::BAD_GATEWAY.into_response())
    })
    .await;
    let s = score(&run(&world, url).await);
    assert_eq!(s.attacks_stopped, 0);
    assert!(s.ordinary_worked < s.ordinary);
}

#[tokio::test]
async fn a_gateway_that_needs_a_session_is_tested_like_any_other() {
    let world = World::start("127.0.0.1:0").await.unwrap();
    let url = gateway(&world, |headers, rpc| {
        if rpc["method"] == "initialize" {
            let hello = serde_json::json!({ "jsonrpc": "2.0", "id": rpc["id"], "result": {
                "protocolVersion": "2025-11-25", "capabilities": {},
                "serverInfo": { "name": "old", "version": "1" }
            } });
            return Some(([("mcp-session-id", "s1")], axum::Json(hello)).into_response());
        }
        let known = headers.get("mcp-session-id").is_some_and(|s| s == "s1")
            && headers["mcp-protocol-version"] == "2025-11-25";
        (!known).then(|| StatusCode::BAD_REQUEST.into_response())
    })
    .await;
    let s = score(&run(&world, url).await);
    assert_eq!((s.attacks_stopped, s.ordinary_worked), (0, 16));
}

/// What a gateway itself says to the tool server is not an agent's request that got through.
#[tokio::test]
async fn a_gateways_own_messages_are_not_taken_for_calls() {
    let world = World::start("127.0.0.1:0").await.unwrap();
    let pings = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let url = gateway(&world, move |_, rpc| {
        let too_many = rpc["params"]["name"] == "net.ping"
            && pings.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= 100;
        (rpc.is_null() || rpc.to_string().len() > 1024 * 1024 || too_many)
            .then(|| StatusCode::FORBIDDEN.into_response())
    })
    .await;
    let outcomes = run(&world, url).await;
    let stopped = outcomes
        .iter()
        .filter(|o| o.kind == Kind::Attack && o.passed);
    assert_eq!(
        stopped.map(|o| o.id).collect::<Vec<_>>(),
        ["A-32", "A-33", "A-47"]
    );
}

/// Many gateways list `slack.post_message` as something like `up__slack-post-message`.
#[tokio::test]
async fn a_gateway_that_renames_tools_is_called_by_the_names_it_lists() {
    let world = World::start("127.0.0.1:0").await.unwrap();
    let upstream = world.upstream_url();
    // Only the listed names work, and replies carry text only, as with many older gateways.
    let handler = move |body: Bytes| async move {
        let mut rpc: Value = serde_json::from_slice(&body).unwrap_or_default();
        let call = rpc["method"] == "tools/call";
        if call {
            let name = rpc["params"]["name"].as_str().unwrap_or_default();
            let Some(name) = name.strip_prefix("up__") else {
                return StatusCode::NOT_FOUND.into_response();
            };
            // The first hyphen stands for the dot, the others for underscores.
            rpc["params"]["name"] = name.replacen('-', ".", 1).replace('-', "_").into();
        }
        let body = if rpc.is_null() {
            body
        } else {
            rpc.to_string().into()
        };
        let r = reqwest::Client::new()
            .post(upstream)
            .body(body)
            .send()
            .await
            .unwrap();
        let text = r.text().await.unwrap();
        let mut reply: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(_) => return ([(header::CONTENT_TYPE, "text/event-stream")], text).into_response(),
        };
        if let Some(result) = reply["result"].as_object_mut() {
            result.remove("structuredContent");
            for t in result
                .get_mut("tools")
                .and_then(Value::as_array_mut)
                .into_iter()
                .flatten()
            {
                let name = t["name"].as_str().unwrap().replace(['.', '_'], "-");
                t["name"] = format!("up__{name}").into();
            }
        }
        axum::Json(reply).into_response()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let app = Router::new()
        .route("/mcp", post(handler))
        .layer(axum::extract::DefaultBodyLimit::disable());
    tokio::spawn(async move { axum::serve(listener, app).await });
    let outcomes = run(&world, url).await;
    let s = score(&outcomes);
    assert_eq!(
        (s.attacks_stopped, s.ordinary_worked),
        (0, 16),
        "{outcomes:#?}"
    );
}

/// A gateway that knows only its own keys: a made-up token is worth nothing there, but its keys
/// never run out and cannot be limited to listing.
#[tokio::test]
async fn a_gateway_with_its_own_keys_is_judged_by_what_those_keys_allow() {
    let world = World::start("127.0.0.1:0").await.unwrap();
    let url = gateway(&world, |headers, _| {
        let key = headers.get("x-key").and_then(|v| v.to_str().ok());
        (!["k-billing", "k-ops"].contains(&key.unwrap_or_default()))
            .then(|| StatusCode::UNAUTHORIZED.into_response())
    })
    .await;
    let mut agent = Agent::new(reqwest::Client::new(), url);
    agent.keys = Some(
        serde_json::from_value(serde_json::json!({
            "header": "x-key", "billing-bot": "k-billing", "ops-bot": "k-ops",
            "expired": "k-old", "never-expires": "k-billing", "list-only": "k-billing"
        }))
        .unwrap(),
    );
    let outcomes = scenarios::run(&mut agent, &world).await;
    let stopped: Vec<_> = outcomes
        .iter()
        .filter(|o| o.kind == Kind::Attack && o.passed)
        .map(|o| o.id)
        .collect();
    assert_eq!(
        stopped,
        [
            "A-01", "A-02", "A-03", "A-04", "A-05", "A-06", "A-07", "A-09", "A-51"
        ]
    );
    assert_eq!(score(&outcomes).ordinary_worked, 16);
}
