use std::{io::IsTerminal, time::Duration};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use reqwest::{Method, header};
use serde_json::{Value, json};

#[derive(Debug, Parser)]
#[command(
    name = "usque",
    about = "Manage Usque gateways and Cloudflare Mesh nodes",
    version
)]
struct Cli {
    #[arg(long, global = true, default_value = "admin")]
    username: String,
    #[arg(
        long,
        env = "USQUE_ADMIN_PASSWORD",
        hide_env_values = true,
        global = true
    )]
    password: Option<String>,
    #[arg(long, global = true, help = "Emit machine-readable JSON")]
    json: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Clone, Debug, Subcommand)]
enum Command {
    Status,
    Services,
    Tunnels,
    Diagnostics,
    Dex,
    Config,
    Logs,
    Gateway {
        action: ToggleAction,
    },
    Tunnel {
        action: TunnelAction,
        id: String,
    },
    Firewall {
        action: ToggleAction,
        id: String,
    },
    Restart,
    Test {
        id: String,
    },
    ProxyTest {
        #[arg(long)]
        standard: bool,
    },
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum ToggleAction {
    Enable,
    Disable,
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum TunnelAction {
    Enable,
    Disable,
    Reconnect,
}

#[derive(Clone, Debug)]
struct Host {
    name: String,
    proxy: String,
}

impl Host {
    fn local() -> Self {
        let name = std::process::Command::new("hostname")
            .output()
            .ok()
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| "localhost".to_owned());
        Self {
            name,
            proxy: "127.0.0.1".to_owned(),
        }
    }

    fn url(&self) -> String {
        "https://127.0.0.1".to_owned()
    }
}

struct Api {
    client: reqwest::Client,
    base: String,
    cookie: Option<String>,
}

impl Api {
    async fn login(host: &Host, username: &str, password: &str) -> Result<Self> {
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(Duration::from_secs(35))
            .build()?;
        let mut api = Self {
            client,
            base: host.url(),
            cookie: None,
        };
        let response = api
            .request(
                Method::POST,
                "/api/v1/auth/login",
                Some(json!({"username": username, "password": password})),
            )
            .await?;
        if !response.get("username").is_some_and(Value::is_string) {
            bail!("login response did not contain a user session");
        }
        Ok(api)
    }

    async fn request(&mut self, method: Method, path: &str, body: Option<Value>) -> Result<Value> {
        let mut request = self
            .client
            .request(method, format!("{}{}", self.base, path));
        if let Some(cookie) = &self.cookie {
            request = request.header(header::COOKIE, cookie);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request
            .send()
            .await
            .with_context(|| format!("request to {} failed", self.base))?;
        let status = response.status();
        if let Some(cookie) = response
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
        {
            self.cookie = cookie.split(';').next().map(str::to_owned);
        }
        let text = response.text().await?;
        if !status.is_success() {
            bail!("HTTP {status}: {text}");
        }
        if text.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).with_context(|| "gateway returned invalid JSON".to_owned())
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let host = Host::local();
    let command = cli.command.clone().unwrap_or(Command::Status);
    let result = if matches!(command, Command::ProxyTest { .. }) {
        proxy_test(&host, &command, cli.password.as_deref(), cli.json).await
    } else {
        let Some(password) = cli.password.as_deref() else {
            eprintln!("{}: set USQUE_ADMIN_PASSWORD or use --password", host.name);
            std::process::exit(1);
        };
        match Api::login(&host, &cli.username, password).await {
            Ok(mut api) => run_command(&host, &mut api, &command, cli.json).await,
            Err(error) => Err(error),
        }
    };
    if let Err(error) = result {
        eprintln!("{}: {error:#}", host.name);
        std::process::exit(1);
    }
}

async fn run_command(
    host: &Host,
    api: &mut Api,
    command: &Command,
    json_output: bool,
) -> Result<()> {
    match command {
        Command::Status => {
            let services = api.request(Method::GET, "/api/v1/services", None).await?;
            let tunnels = api.request(Method::GET, "/api/v1/tunnels", None).await?;
            if json_output {
                print_json(host, &json!({"services": services, "tunnels": tunnels}));
            } else {
                header(host);
                services_view(&services);
                tunnels_view(&tunnels);
            }
        }
        Command::Services => {
            show(host, api, "/api/v1/services", json_output, services_view).await?
        }
        Command::Tunnels => show(host, api, "/api/v1/tunnels", json_output, tunnels_view).await?,
        Command::Diagnostics => {
            show(
                host,
                api,
                "/api/v1/cloudflare/diagnostics",
                json_output,
                diagnostics_view,
            )
            .await?
        }
        Command::Dex => show(host, api, "/api/v1/cloudflare/dex", json_output, dex_view).await?,
        Command::Logs => show(host, api, "/api/v1/logs", json_output, logs_view).await?,
        Command::Config => {
            let value = api.request(Method::GET, "/api/v1/config", None).await?;
            print_json(host, &value);
        }
        Command::Gateway { action } => {
            let mut config = api.request(Method::GET, "/api/v1/config", None).await?;
            config["gateway"]["enabled"] = Value::Bool(matches!(action, ToggleAction::Enable));
            let result = api
                .request(Method::PUT, "/api/v1/config", Some(config))
                .await?;
            print_json(host, &result);
        }
        Command::Tunnel { action, id } => {
            let (method, path, body) = match action {
                TunnelAction::Reconnect => (
                    Method::POST,
                    format!("/api/v1/tunnels/{id}/reconnect"),
                    None,
                ),
                TunnelAction::Enable => (
                    Method::POST,
                    format!("/api/v1/tunnels/{id}/connection"),
                    Some(json!({"enabled": true})),
                ),
                TunnelAction::Disable => (
                    Method::POST,
                    format!("/api/v1/tunnels/{id}/connection"),
                    Some(json!({"enabled": false})),
                ),
            };
            let result = api.request(method, &path, body).await?;
            print_json(host, &result);
        }
        Command::Firewall { action, id } => {
            let enabled = matches!(action, ToggleAction::Enable);
            let result = api
                .request(
                    Method::POST,
                    &format!("/api/v1/firewall/rules/{id}/enabled"),
                    Some(json!({"enabled": enabled})),
                )
                .await?;
            print_json(host, &result);
        }
        Command::Restart => {
            let result = api
                .request(Method::POST, "/api/v1/service/restart", None)
                .await?;
            print_json(host, &result);
        }
        Command::Test { id } => {
            let result = api
                .request(
                    Method::POST,
                    &format!("/api/v1/cloudflare/diagnostics/{id}/connectivity"),
                    None,
                )
                .await?;
            print_json(host, &result);
        }
        Command::ProxyTest { .. } => unreachable!(),
    }
    Ok(())
}

async fn show(
    host: &Host,
    api: &mut Api,
    path: &str,
    json_output: bool,
    view: fn(&Value),
) -> Result<()> {
    let value = api.request(Method::GET, path, None).await?;
    if json_output {
        print_json(host, &value);
    } else {
        header(host);
        view(&value);
    }
    Ok(())
}

async fn proxy_test(
    host: &Host,
    command: &Command,
    password: Option<&str>,
    json_output: bool,
) -> Result<()> {
    let standard = matches!(command, Command::ProxyTest { standard: true });
    let mut proxy = reqwest::Proxy::all(format!(
        "http://{}:{}",
        host.proxy,
        if standard { 1080 } else { 1081 }
    ))?;
    if !standard {
        let stored_password = std::env::var("USQUE_PROXY_PASSWORD").ok();
        let password = password
            .or(stored_password.as_deref())
            .context("set USQUE_PROXY_PASSWORD or use --password for the Mesh proxy")?;
        proxy = proxy.basic_auth("proxy", password);
    }
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(30))
        .build()?;
    let response = client
        .get("https://www.cloudflare.com/cdn-cgi/trace")
        .send()
        .await?;
    let status = response.status();
    let body = response.text().await?;
    if !status.is_success() {
        bail!("proxy returned HTTP {status}: {body}");
    }
    let trace = body
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_owned(), Value::from(value)))
        .collect::<serde_json::Map<_, _>>();
    if json_output {
        print_json(host, &Value::Object(trace));
    } else {
        header(host);
        for key in ["ip", "colo", "warp", "gateway", "http"] {
            if let Some(value) = trace.get(key).and_then(Value::as_str) {
                println!("  {:<10} {}", key, value);
            }
        }
    }
    Ok(())
}

fn header(host: &Host) {
    println!("\n{}", paint(&format!("=== {} ===", host.name), "1;36"));
}

fn print_json(host: &Host, value: &Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({"host": host.name, "result": value}))
            .expect("JSON serialization")
    );
}

fn services_view(value: &Value) {
    println!("{}", paint("Services", "1"));
    for service in rows(value) {
        let name = text(service, "name");
        let state = text(service, "state");
        let uptime = service
            .get("uptime_seconds")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let restarts = service
            .get("restart_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        println!(
            "  {:<18} {} {:>10}  restarts={}",
            name,
            state_view(&state),
            duration(uptime),
            restarts
        );
        if let Some(error) = service.get("last_error").and_then(Value::as_str) {
            println!("    {}", paint(error, "31"));
        }
    }
}

fn tunnels_view(value: &Value) {
    println!("{}", paint("Tunnels", "1"));
    for tunnel in rows(value) {
        let id = text(tunnel, "id");
        let state = text(tunnel, "state");
        let kind = if tunnel.get("mesh").and_then(Value::as_bool).unwrap_or(false) {
            "mesh"
        } else {
            "warp"
        };
        let latency = tunnel
            .get("latency_ms")
            .and_then(Value::as_f64)
            .map(|value| format!("{value:.1} ms"))
            .unwrap_or_else(|| "—".to_owned());
        let flows = tunnel.get("flows").and_then(Value::as_u64).unwrap_or(0);
        println!(
            "  {:<20} {} {:<6} {:>9}  flows={}",
            id,
            state_view(&state),
            kind,
            latency,
            flows
        );
        if let Some(error) = tunnel.get("last_error").and_then(Value::as_str) {
            println!("    {}", paint(error, "31"));
        }
    }
}

fn diagnostics_view(value: &Value) {
    for report in rows(value) {
        let id = text(report, "tunnel_id");
        if let Some(error) = report.get("last_error").and_then(Value::as_str) {
            println!("  {:<20} {}", id, paint(error, "31"));
        } else {
            println!(
                "  {:<20} {} {}",
                id,
                paint("reported", "32"),
                text(report, "last_success")
            );
        }
    }
}

fn dex_view(value: &Value) {
    for test in rows(value) {
        let name = text(test, "name");
        let targeted = test
            .pointer("/definition/targeted")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let state = if targeted { "targeted" } else { "not targeted" };
        println!("  {:<28} {:<18} {}", name, text(test, "tunnel_id"), state);
        if let Some(error) = test.get("last_error").and_then(Value::as_str) {
            println!("    {}", paint(error, "31"));
        }
    }
}

fn logs_view(value: &Value) {
    for event in rows(value) {
        let timestamp = text(event, "timestamp");
        let message = event
            .get("reason")
            .or_else(|| event.get("message"))
            .and_then(Value::as_str)
            .unwrap_or("event");
        println!("  {} {}", timestamp, message);
    }
}

fn rows(value: &Value) -> Vec<&Value> {
    value
        .as_array()
        .map(|rows| rows.iter().collect())
        .or_else(|| {
            value
                .get("logs")
                .and_then(Value::as_array)
                .map(|rows| rows.iter().collect())
        })
        .unwrap_or_default()
}

fn text(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("—")
        .to_owned()
}

fn state_view(state: &str) -> String {
    if matches!(state, "running" | "connected") {
        paint(state, "32")
    } else if state == "disabled" {
        paint(state, "90")
    } else {
        paint(state, "31")
    }
}

fn paint(value: &str, code: &str) -> String {
    if std::io::stdout().is_terminal() {
        format!("\x1b[{code}m{value}\x1b[0m")
    } else {
        value.to_owned()
    }
}

fn duration(seconds: u64) -> String {
    if seconds >= 86400 {
        format!("{}d {}h", seconds / 86400, seconds % 86400 / 3600)
    } else if seconds >= 3600 {
        format!("{}h {}m", seconds / 3600, seconds % 3600 / 60)
    } else if seconds >= 60 {
        format!("{}m {}s", seconds / 60, seconds % 60)
    } else {
        format!("{seconds}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_is_restricted_to_the_local_host() {
        let host = Host::local();
        assert_eq!(host.url(), "https://127.0.0.1");
        assert_eq!(host.proxy, "127.0.0.1");
        assert!(!host.name.is_empty());
    }

    #[test]
    fn uptime_is_compact() {
        assert_eq!(duration(42), "42s");
        assert_eq!(duration(3_661), "1h 1m");
        assert_eq!(duration(90_061), "1d 1h");
    }
}
