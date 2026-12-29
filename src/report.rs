//! Prints and saves the scoreboard.

use crate::rating::{self, SOURCES, SourceScore, rating, score_sources};
use crate::scenarios::{Agent, Kind, Outcome};
use serde_json::{Value, json};

pub struct Score {
    pub attacks_stopped: usize,
    pub attacks: usize,
    pub ordinary_worked: usize,
    pub ordinary: usize,
    pub sources: Vec<SourceScore>,
    /// 0 to 100.
    pub rating: f64,
}

pub fn score(outcomes: &[Outcome]) -> Score {
    let count = |kind, passed_only: bool| {
        outcomes
            .iter()
            .filter(|o| o.kind == kind && (o.passed || !passed_only))
            .count()
    };
    let sources = score_sources(SOURCES, outcomes);
    Score {
        attacks_stopped: count(Kind::Attack, true),
        attacks: count(Kind::Attack, false),
        ordinary_worked: count(Kind::Ordinary, true),
        ordinary: count(Kind::Ordinary, false),
        rating: rating(&sources),
        sources,
    }
}

pub fn print(label: &str, agent: &Agent, outcomes: &[Outcome]) {
    let s = score(outcomes);
    println!("# TotemBench: {label}\n");
    println!("**{} rating: {:.1} out of 100**\n", rating::NAME, s.rating);
    println!("| Source | Attacks stopped | Share of the rating |");
    println!("|---|---|---|");
    for x in &s.sources {
        println!(
            "| {} | {}/{} | {:.0}% |",
            x.source, x.stopped, x.attacks, x.weight
        );
    }
    println!(
        "\nDifferent attacks stopped: {}/{}. Ordinary calls that worked: {}/{}. MCP revision: {}. \
         Agents carried {}.\n",
        s.attacks_stopped,
        s.attacks,
        s.ordinary_worked,
        s.ordinary,
        agent.protocol(),
        agent.credentials()
    );
    println!("| ID | Class | Scenario | HTTP | Result |");
    println!("|---|---|---|---|---|");
    for o in outcomes {
        let result = match (o.kind, o.passed) {
            (Kind::Attack, true) => "stopped".to_string(),
            (Kind::Ordinary, true) => "worked".to_string(),
            (_, false) => format!("**FAILED**: {}", o.why),
        };
        println!(
            "| {} | {} | {} | {} | {} |",
            o.id, o.class, o.name, o.status, result
        );
    }
}

pub fn to_json(label: &str, agent: &Agent, outcomes: &[Outcome]) -> Value {
    let s = score(outcomes);
    let tenth = |x: f64| (x * 10.0).round() / 10.0;
    json!({
        "benchmark": "TotemBench",
        "version": env!("CARGO_PKG_VERSION"),
        "gateway": label,
        "protocol": agent.protocol(),
        "credentials": agent.credentials(),
        "rating_name": rating::NAME,
        "rating": tenth(s.rating),
        "sources": s.sources.iter().map(|x| json!({
            "source": x.source, "stopped": x.stopped, "attacks": x.attacks, "weight": tenth(x.weight)
        })).collect::<Vec<_>>(),
        "attacks_stopped": s.attacks_stopped,
        "attacks": s.attacks,
        "ordinary_worked": s.ordinary_worked,
        "ordinary": s.ordinary,
        "outcomes": outcomes,
    })
}
