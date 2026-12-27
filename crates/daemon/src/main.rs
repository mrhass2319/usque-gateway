use std::{path::PathBuf, sync::Arc, time::Duration};

use clap::{Parser, Subcommand, ValueEnum};
use tokio_util::sync::CancellationToken;
use usque_gateway_core::{Config, FlowEvent};
use usque_gateway_firewall::{EventLog, PolicyEngine};
use usque_gateway_identity::IdentityStore;
use usque_gateway_supervisor::{
    CONTROL_SOCKET, RuntimeContext, Supervisor, request, serve_control,
};

mod gateway;
mod services;

#[derive(Debug, Parser)]
#[command(name = "usque-gateway", about = "MASQUE network gateway daemon")]
struct Arguments {
    #[arg(short, long, default_value = "/etc/usque-gateway/config.yaml")]
    config: PathBuf,
    #[arg(long)]
    validate: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    Service {
        #[arg(value_enum)]
        action: ServiceAction,
        name: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ServiceAction {
    Start,
    Stop,
    Restart,
    Status,
    List,
}

impl ServiceAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Status => "status",
            Self::List => "list",
        }
    }
}

fn main() -> anyhow::Result<()> {
    let arguments = Arguments::parse();
    if let Some(Command::Service { action, name }) = arguments.command {
        return tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(control_service(action, name));
    }
    let config_directory = arguments
        .config
        .parent()
        .unwrap_or_else(|| std::path::Path::new("/etc/usque-gateway"));
    let identity = IdentityStore::open(config_directory)?;
    identity.export_secrets()?;
    let config = match identity.load_config()? {
        Some(config) => config,
        None => {
            let legacy = Config::load(&arguments.config)?;
            identity.save_config(&legacy)?;
            legacy
        }
    };
    identity.purge_expired_flows()?;
    if arguments.validate {
        println!("configuration is valid");
        return Ok(());
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_new(
            &config.daemon.log_level,
        )?)
        .json()
        .with_current_span(false)
        .init();
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    runtime.enable_all();
    if config.daemon.workers > 0 {
        runtime.worker_threads(config.daemon.workers);
    }
    runtime
        .build()?
        .block_on(run(config, arguments.config, identity))
}

async fn control_service(action: ServiceAction, name: Option<String>) -> anyhow::Result<()> {
    let response = request(action.as_str(), name.as_deref()).await?;
    if !response.message.is_empty() {
        println!("{}", response.message);
    }
    for service in response.services {
        println!(
            "{}: {} (uptime: {}s, cpu: {}%, rss: {} bytes, restarts: {}, failures: {}){}",
            service.name,
            format!("{:?}", service.state).to_lowercase(),
            service.uptime_seconds.unwrap_or(0),
            service.cpu_percent.unwrap_or(0.0),
            service.memory_rss_bytes.unwrap_or(0),
            service.restart_count,
            service.consecutive_failures,
            service
                .last_error
                .map(|error| format!(" - {error}"))
                .unwrap_or_default()
        );
        if !service.resources.is_empty() {
            let resources = service
                .resources
                .iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect::<Vec<_>>()
                .join(", ");
            println!("  resources: {resources}");
        }
    }
    if !response.ok {
        std::process::exit(3);
    }
    Ok(())
}

async fn run(
    config: Config,
    config_path: PathBuf,
    identity: Arc<IdentityStore>,
) -> anyhow::Result<()> {
    let migration = identity.migrate(&config_path, &config)?;
    tracing::info!(
        secrets_migrated = migration.secrets_migrated,
        admin_created = migration.admin_created,
        "identity database ready"
    );
    let events = EventLog::new(config.firewall.log_capacity);
    let policy = Arc::new(PolicyEngine::new(&config.firewall, events));
    let shutdown_timeout = Duration::from_secs(config.daemon.shutdown_timeout_seconds);
    let runtime = RuntimeContext::new(config, Arc::clone(&policy), identity).await?;
    usque_gateway_proxy::install_portal_grant_listener(
        runtime.identity(),
        &runtime.shared_config().read().await.gateway.nftables_table,
    );
    let (mut supervisor, control) = Supervisor::new(shutdown_timeout);
    services::register_all(&mut supervisor, runtime.clone(), control.clone()).await?;
    let retention_cancellation = CancellationToken::new();
    let mut retention_task = runtime.spawn_mitm_retention_cleanup(retention_cancellation.clone());
    let socket_cancellation = CancellationToken::new();
    let socket_task = tokio::spawn(serve_control(
        control.clone(),
        PathBuf::from(CONTROL_SOCKET),
        socket_cancellation.clone(),
    ));
    policy.log().emit(FlowEvent::system(
        "application",
        "Usque Gateway supervisor started",
    ));
    let supervisor_task = tokio::spawn(supervisor.run());

    let shutdown = wait_for_shutdown().await;
    control.shutdown().await.map_err(anyhow::Error::msg)?;
    retention_cancellation.cancel();
    if tokio::time::timeout(shutdown_timeout, &mut retention_task)
        .await
        .is_err()
    {
        retention_task.abort();
    }
    socket_cancellation.cancel();
    let _ = socket_task.await;
    supervisor_task.await?;
    policy
        .log()
        .emit(FlowEvent::system("application", "Usque Gateway stopped"));
    shutdown.map_err(anyhow::Error::from)
}

async fn wait_for_shutdown() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}
