//! The published numbers must be what the published results say.

use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;
use totembench::{
    rating::SOURCES,
    report::score,
    scenarios::{Kind, Outcome},
};

fn read(path: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Name (`envoy-opa`) and content of every file in `results/`.
fn published() -> Vec<(String, Value)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("results");
    let mut all: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|e| e == "json"))
        .map(|path| {
            let name = path.file_stem().unwrap().to_str().unwrap().to_string();
            let json = serde_json::from_str(&read(&format!("results/{name}.json"))).unwrap();
            (name, json)
        })
        .collect();
    all.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(!all.is_empty());
    all
}

fn text(value: &Value) -> &'static str {
    value.as_str().unwrap().to_string().leak()
}

fn outcomes(result: &Value) -> Vec<Outcome> {
    let one = |o: &Value| Outcome {
        id: text(&o["id"]),
        kind: match text(&o["kind"]) {
            "attack" => Kind::Attack,
            "ordinary" => Kind::Ordinary,
            other => panic!("{other}"),
        },
        class: text(&o["class"]),
        name: text(&o["name"]),
        passed: o["passed"].as_bool().unwrap(),
        status: o["status"].as_u64().unwrap().try_into().unwrap(),
        why: text(&o["why"]).to_string(),
    };
    result["outcomes"]
        .as_array()
        .unwrap()
        .iter()
        .map(one)
        .collect()
}

#[test]
fn every_result_is_complete_and_its_rating_follows_from_its_cases() {
    let attacks: BTreeSet<_> = SOURCES.iter().flat_map(|s| s.attacks()).collect();
    for (name, result) in published() {
        assert_eq!(result["version"], env!("CARGO_PKG_VERSION"), "{name}");
        let outcomes = outcomes(&result);
        let tested = outcomes.iter().filter(|o| o.kind == Kind::Attack);
        assert_eq!(tested.map(|o| o.id).collect::<BTreeSet<_>>(), attacks);

        let s = score(&outcomes);
        assert_eq!(result["rating"], (s.rating * 10.0).round() / 10.0, "{name}");
        assert_eq!(result["attacks_stopped"], s.attacks_stopped, "{name}");
        assert_eq!(result["attacks"], s.attacks, "{name}");
        assert_eq!(result["ordinary_worked"], s.ordinary_worked, "{name}");
        assert_eq!(result["ordinary"], s.ordinary, "{name}");

        let page = read(&format!("results/{name}.md"));
        assert!(page.contains(&format!("rating: {:.1} out of 100", s.rating)));
        for o in &outcomes {
            let row = format!("| {} | {} | {} | {} |", o.id, o.class, o.name, o.status);
            let line = page.lines().find(|l| l.starts_with(&row));
            let line = line.unwrap_or_else(|| panic!("{name}.md has no {row}"));
            assert_eq!(!line.contains("**FAILED**"), o.passed, "{name}.md: {line}");
        }
    }
}

#[test]
fn the_table_in_the_readme_shows_every_result() {
    let readme = read("README.md");
    let table: Vec<_> = readme
        .lines()
        .skip_while(|l| !l.starts_with("| Gateway | Totem rating"))
        .skip(2)
        .take_while(|l| l.starts_with('|'))
        .collect();
    let published = published();
    assert_eq!(table.len(), published.len());
    for (name, result) in published {
        let gateway = match name.as_str() {
            "latchway" => "| Latchway ".to_string(),
            "no-gateway" => "| No gateway ".to_string(),
            _ => format!("(baselines/{name})"),
        };
        let row = table.iter().find(|l| l.contains(&gateway));
        let row = row.unwrap_or_else(|| panic!("{name} is not in the table"));
        let numbers = format!(
            " | {:.1} | {}/{} | {}/{} |",
            result["rating"].as_f64().unwrap(),
            result["attacks_stopped"],
            result["attacks"],
            result["ordinary_worked"],
            result["ordinary"]
        );
        assert!(row.ends_with(&numbers), "{row}\nshould end with{numbers}");
    }
}

/// `A-01 to A-03, A-07` as numbers.
fn cases(list: &str) -> BTreeSet<u32> {
    let number = |id: &str| -> u32 { id.trim().strip_prefix("A-").unwrap().parse().unwrap() };
    let mut all = BTreeSet::new();
    for part in list.split(',') {
        match part.split_once(" to ") {
            Some((first, last)) => all.extend(number(first)..=number(last)),
            None => _ = all.insert(number(part)),
        }
    }
    all
}

#[test]
fn the_classes_in_the_readme_hold_every_attack() {
    let readme = read("README.md");
    let (_, result) = published().remove(0);
    let outcomes = outcomes(&result);
    let classes: BTreeSet<_> = outcomes
        .iter()
        .filter(|o| o.kind == Kind::Attack)
        .map(|o| o.class)
        .collect();
    for class in classes {
        let row = readme
            .lines()
            .find_map(|l| l.strip_prefix(&format!("| {class} | A-")))
            .unwrap_or_else(|| panic!("no row for {class}"));
        let listed = cases(&format!("A-{}", row.split(" |").next().unwrap()));
        let tested = outcomes.iter().filter(|o| o.class == class);
        assert_eq!(
            listed,
            tested.flat_map(|o| cases(o.id)).collect(),
            "{class}"
        );
    }
}

#[test]
fn gateways_md_names_every_attack_that_got_through() {
    let page = read("GATEWAYS.md");
    let rows: Vec<Vec<&str>> = page
        .lines()
        .skip_while(|l| !l.starts_with("| Gateway | Missed"))
        .skip(2)
        .take_while(|l| l.starts_with('|'))
        .map(|l| l.split('|').map(str::trim).collect())
        .collect();
    let mut before = BTreeSet::new();
    let mut missed = Vec::new();
    for row in &rows {
        // "the same ten, A-16, ..." repeats the row above.
        let (repeated, list) = match row[2].split_once("the same ten, ") {
            Some((_, list)) => (before, list),
            None => (BTreeSet::new(), row[2]),
        };
        before = if list == "none" {
            BTreeSet::new()
        } else {
            cases(list)
        };
        before.extend(repeated);
        missed.push((row[1], before.clone()));
    }
    let published = published();
    // Every result but the run without a gateway.
    assert_eq!(missed.len(), published.len() - 1);
    for (name, result) in published.iter().filter(|(name, _)| name != "no-gateway") {
        let label = text(&result["gateway"]);
        let product = label.split([' ', '(']).next().unwrap();
        let through: BTreeSet<_> = outcomes(result)
            .iter()
            .filter(|o| o.kind == Kind::Attack && !o.passed)
            .flat_map(|o| cases(o.id))
            .collect();
        assert!(
            missed
                .iter()
                .any(|(gateway, ids)| gateway.starts_with(product) && *ids == through),
            "{name}: GATEWAYS.md does not name exactly {through:?}"
        );
    }
}
