//! Ways to put a gateway in front of the tool server.

use crate::scenarios::Keys;
use crate::world::{AUDIENCE, ISSUER, World};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

pub const ENVOY_IMAGE: &str =
    "envoyproxy/envoy@sha256:93e25ef06d87a908a1114e8dff9a2b3a3046fbbfda7e644d448d752332633de6";
pub const OPA_IMAGE: &str =
    "openpolicyagent/opa@sha256:1d352daf9649d98ba982e7ae2a0b7670ab57a6253fd6523617b406daf2884fb0";

const ENVOY_TEMPLATE: &str = include_str!("../baselines/envoy-opa/envoy.yaml.tmpl");
const OPA_POLICY: &str = include_str!("../baselines/envoy-opa/policy.rego");
const OPA_RULES: &str = include_str!("../baselines/opa/rules.rego");

pub fn free_port() -> std::io::Result<u16> {
    Ok(std::net::TcpListener::bind("127.0.0.1:0")?
        .local_addr()?
        .port())
}

/// Stops what it started when dropped.
pub enum Running {
    Command(Child),
    Containers(Vec<String>, #[allow(dead_code)] TempDir),
}

impl Drop for Running {
    fn drop(&mut self) {
        match self {
            Self::Command(child) => stop(child),
            Self::Containers(names, _) => {
                for name in names {
                    let _ = Command::new("docker").args(["rm", "-f", name]).output();
                }
            }
        }
    }
}

impl Running {
    /// An error if a program we started has failed, so that nobody waits for it.
    fn check(&mut self) -> Result<(), String> {
        match self {
            Self::Command(child) => match child.try_wait() {
                Ok(Some(status)) if !status.success() => Err(format!(
                    "the gateway stopped before it answered ({status}); its output is above"
                )),
                _ => Ok(()),
            },
            Self::Containers(..) => Ok(()),
        }
    }
}

/// Asks first, so the gateway can finish its logs, then kills it after ten seconds.
fn stop(child: &mut Child) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Starts `program`, telling it where everything is through `TOTEMBENCH_*` variables.
/// With `keys`, the program also writes the gateway's own keys to that file.
pub fn start_command(
    program: &Path,
    port: u16,
    world: &World,
    keys: Option<&Path>,
) -> Result<Running, String> {
    let mut command = Command::new(program);
    if let Some(path) = keys {
        // Keys left from an earlier run would be taken for this one's.
        if path.exists() {
            return Err(format!(
                "{} is left from an earlier run; delete it, the gateway writes a new one",
                path.display()
            ));
        }
        let path = std::path::absolute(path).map_err(|e| e.to_string())?;
        command.env("TOTEMBENCH_KEYS", path);
    }
    let child = command
        .env("TOTEMBENCH_LISTEN", format!("127.0.0.1:{port}"))
        .env("TOTEMBENCH_UPSTREAM_URL", world.upstream_url())
        .env("TOTEMBENCH_JWKS_URL", world.jwks_url())
        .env("TOTEMBENCH_LEDGER_URL", world.ledger_url())
        .env("TOTEMBENCH_ISSUER", ISSUER)
        .env("TOTEMBENCH_AUDIENCE", AUDIENCE)
        // Our own report goes to stdout, so the gateway's output must not.
        .stdout(Stdio::from(std::io::stderr()))
        .spawn()
        .map_err(|e| format!("could not start {}: {e}", program.display()))?;
    Ok(Running::Command(child))
}

/// Reads the gateway's own keys, waiting for the gateway to write them.
pub async fn read_keys(path: &Path) -> Result<Keys, String> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let keys = std::fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|text| serde_json::from_slice(&text).map_err(|e| e.to_string()));
        match keys {
            Ok(keys) => return Ok(keys),
            Err(e) if Instant::now() > deadline => {
                return Err(format!("no keys in {}: {e}", path.display()));
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
        }
    }
}

fn docker_run(name: &str, args: &[&str]) -> Result<(), String> {
    let out = Command::new("docker")
        .args(["run", "-d", "--name", name, "--network", "host"])
        .args(args)
        .output()
        .map_err(|e| format!("this baseline needs Docker: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    Err(format!(
        "docker run {name} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    ))
}

/// Envoy (token check, then external authorization) in front of the tool server, with OPA deciding.
/// Uses host networking, so it needs Docker on Linux.
pub async fn start_envoy_opa(
    client: &reqwest::Client,
    port: u16,
    world: &World,
) -> Result<Running, String> {
    let io = |e: std::io::Error| e.to_string();
    let (opa_grpc, opa_http, envoy_admin) = (
        free_port().map_err(io)?,
        free_port().map_err(io)?,
        free_port().map_err(io)?,
    );
    let (host, world_port) = world
        .base
        .trim_start_matches("http://")
        .split_once(':')
        .expect("host:port");
    let envoy = ENVOY_TEMPLATE
        .replace("{{LISTEN_PORT}}", &port.to_string())
        .replace("{{ADMIN_PORT}}", &envoy_admin.to_string())
        .replace("{{WORLD_HOST}}", host)
        .replace("{{WORLD_PORT}}", world_port)
        .replace("{{OPA_GRPC_PORT}}", &opa_grpc.to_string())
        .replace("{{ISSUER}}", ISSUER)
        .replace("{{AUDIENCE}}", AUDIENCE);
    let opa = format!(
        "plugins:\n  envoy_ext_authz_grpc:\n    addr: 127.0.0.1:{opa_grpc}\n    path: mcp/authz/allow\n"
    );

    let dir = TempDir::new().map_err(io)?;
    std::fs::write(dir.path().join("envoy.yaml"), envoy).map_err(io)?;
    std::fs::write(dir.path().join("policy.rego"), OPA_POLICY).map_err(io)?;
    std::fs::write(dir.path().join("rules.rego"), OPA_RULES).map_err(io)?;
    std::fs::write(dir.path().join("opa.yaml"), opa).map_err(io)?;
    // The containers run as other users and only read this directory.
    #[cfg(unix)]
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .map_err(io)?;
    let mount = format!("{}:/cfg:ro", dir.path().display());

    let names = vec![
        format!("totembench-opa-{port}"),
        format!("totembench-envoy-{port}"),
    ];
    let running = Running::Containers(names.clone(), dir);
    docker_run(
        &names[0],
        &[
            "-v",
            &mount,
            "-e",
            &format!("TOTEMBENCH_LEDGER_URL={}", world.ledger_url()),
            OPA_IMAGE,
            "run",
            "--server",
            &format!("--addr=127.0.0.1:{opa_http}"),
            "--config-file=/cfg/opa.yaml",
            "/cfg/policy.rego",
            "/cfg/rules.rego",
        ],
    )?;
    docker_run(
        &names[1],
        &[
            "-v",
            &mount,
            "--entrypoint",
            "envoy",
            ENVOY_IMAGE,
            "-c",
            "/cfg/envoy.yaml",
            "--log-level",
            "warn",
        ],
    )?;
    wait_until_ready(
        client,
        &format!("http://127.0.0.1:{opa_http}/health?plugins"),
        true,
        None,
    )
    .await?;
    wait_until_ready(
        client,
        &format!("http://127.0.0.1:{envoy_admin}/ready"),
        true,
        None,
    )
    .await?;
    Ok(running)
}

/// Waits up to two minutes, because a first start can be slow, for `url` to answer; with `healthy`,
/// for it to answer 2xx. Gives up at once if `running` has failed.
pub async fn wait_until_ready(
    client: &reqwest::Client,
    url: &str,
    healthy: bool,
    mut running: Option<&mut Running>,
) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        if let Ok(resp) = client.get(url).send().await
            && (!healthy || resp.status().is_success())
        {
            return Ok(());
        }
        if let Some(running) = &mut running {
            running.check()?;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(format!("nothing answered at {url} within two minutes"))
}
