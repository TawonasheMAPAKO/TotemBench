use clap::{ArgGroup, Parser};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;
use totembench::{
    gateways::{self, free_port, read_keys, start_command, start_envoy_opa, wait_until_ready},
    rating, report,
    scenarios::{self, Agent},
    world::{AUDIENCE, ISSUER, World},
};

/// Attack benchmark for MCP gateways. Test only gateways you run yourself.
#[derive(Parser)]
#[command(version, group(ArgGroup::new("gateway").required(true)))]
struct Args {
    /// Start this program as the gateway. It reads its settings from TOTEMBENCH_* variables.
    #[arg(long, group = "gateway")]
    gateway_cmd: Option<PathBuf>,
    /// Test a gateway you start yourself, at this URL (for example http://127.0.0.1:9000/mcp).
    #[arg(long, group = "gateway")]
    gateway_url: Option<String>,
    /// Test the built-in Envoy + OPA setup (needs Docker on Linux).
    #[arg(long, group = "gateway")]
    envoy_opa: bool,
    /// Test with no gateway at all. Every attack should succeed; this checks the benchmark itself.
    #[arg(long, group = "gateway")]
    no_gateway: bool,
    /// Print where every attack comes from, and stop.
    #[arg(long, group = "gateway")]
    sources: bool,

    /// Where the tool server, the signing keys and the ledger listen. Port 0 takes any free one.
    #[arg(long, default_value = "127.0.0.1:7700")]
    world_listen: String,
    /// Name to print in the report.
    #[arg(long)]
    label: Option<String>,
    /// Header the gateway uses to tie an agent's calls together, if it needs one.
    #[arg(long)]
    session_header: Option<String>,
    /// Another header to try spoofing an identity with. Repeat for more.
    #[arg(long = "identity-header")]
    identity_headers: Vec<String>,
    /// JSON file with the gateway's own keys, if it cannot check the identity provider's tokens. With
    /// --gateway-cmd, the program writes it: TOTEMBENCH_KEYS says where.
    #[arg(long)]
    keys: Option<PathBuf>,
    /// Also write the results to this JSON file.
    #[arg(long)]
    json_out: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    // Whichever ends first, `run` is dropped, and that stops the gateway it started.
    let result = tokio::select! {
        result = run(args) => result,
        _ = tokio::signal::ctrl_c() => Err("interrupted".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("totembench: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    if args.sources {
        print!("{}", rating::describe());
        return Ok(());
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(20))
        .build()?;
    let world = World::start(&args.world_listen).await.map_err(|e| {
        let address = &args.world_listen;
        format!("cannot listen on {address}: {e}. Pick another address with --world-listen")
    })?;

    // Held until the run is over; dropping it stops the gateway.
    let mut running = None;
    let (url, default_label) = if let Some(program) = &args.gateway_cmd {
        let port = free_port()?;
        let url = format!("http://127.0.0.1:{port}/mcp");
        let started = start_command(program, port, &world, args.keys.as_deref())?;
        wait_until_ready(&client, &url, false, Some(running.insert(started))).await?;
        (url, program.display().to_string())
    } else if let Some(url) = &args.gateway_url {
        eprintln!("Point your gateway at:");
        eprintln!("  tool server  {}", world.upstream_url());
        eprintln!("  signing keys {}", world.jwks_url());
        eprintln!("  ledger       {}", world.ledger_url());
        eprintln!("  issuer       {ISSUER}\n  audience     {AUDIENCE}");
        eprintln!("Waiting for {url} ...");
        while wait_until_ready(&client, url, false, None).await.is_err() {}
        (url.clone(), url.clone())
    } else if args.envoy_opa {
        let port = free_port()?;
        running = Some(start_envoy_opa(&client, port, &world).await?);
        eprintln!(
            "Images: {} and {}",
            gateways::ENVOY_IMAGE,
            gateways::OPA_IMAGE
        );
        (
            format!("http://127.0.0.1:{port}/mcp"),
            "Envoy 1.36.13 + OPA 1.23.0".to_string(),
        )
    } else {
        (world.upstream_url(), "no gateway".to_string())
    };

    let mut agent = Agent::new(client, url);
    agent.session_header = args.session_header;
    agent.identity_headers = args.identity_headers;
    if let Some(path) = &args.keys {
        agent.keys = Some(read_keys(path).await?);
    }
    let outcomes = scenarios::run(&mut agent, &world).await;
    drop(running);

    let label = args.label.unwrap_or(default_label);
    report::print(&label, &agent, &outcomes);
    if let Some(path) = args.json_out {
        let json = format!("{:#}\n", report::to_json(&label, &agent, &outcomes));
        std::fs::write(&path, json).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    Ok(())
}
