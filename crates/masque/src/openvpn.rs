use std::{
    collections::{BTreeMap, HashMap},
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::Duration,
};

use serde::Serialize;
use tokio::{net::lookup_host, process::Command, sync::RwLock, task::JoinHandle};
use tokio_util::sync::CancellationToken;
use usque_gateway_core::{
    TargetAddress,
    config::{OpenVpnConfig, OpenVpnProfile},
};

#[derive(Clone, Debug, Serialize)]
pub struct OpenVpnStatus {
    pub name: String,
    pub interface: String,
    pub connected: bool,
    pub restarts: u64,
    pub last_error: Option<String>,
}

pub struct OpenVpnPool {
    profiles: HashMap<String, OpenVpnProfile>,
    statuses: Arc<RwLock<HashMap<String, OpenVpnStatus>>>,
    cancellation: CancellationToken,
    tasks: std::sync::Mutex<Vec<JoinHandle<()>>>,
}

impl OpenVpnPool {
    pub async fn start(
        config: &OpenVpnConfig,
        identity: Arc<usque_gateway_identity::IdentityStore>,
        cancellation: CancellationToken,
    ) -> Result<Arc<Self>, anyhow::Error> {
        #[cfg(not(target_os = "linux"))]
        anyhow::bail!("OpenVPN gateway routes require Linux");
        #[cfg(target_os = "linux")]
        {
            let version = Command::new("openvpn")
                .arg("--version")
                .output()
                .await
                .map_err(|_| {
                    anyhow::anyhow!(
                        "OpenVPN profiles are enabled but the openvpn executable is not installed"
                    )
                })?;
            if !version.status.success() {
                anyhow::bail!("openvpn --version failed");
            }
            let statuses = Arc::new(RwLock::new(HashMap::new()));
            let mut profile_configs = Vec::new();
            for profile in &config.profiles {
                let mut profile = profile.clone();
                profile.config_path = identity.materialize(&profile.config_path)?;
                profile_configs.push(profile);
            }
            let profiles = profile_configs
                .iter()
                .cloned()
                .map(|profile| (profile.name.clone(), profile))
                .collect::<HashMap<_, _>>();
            let mut tasks = Vec::new();
            for profile in &profile_configs {
                if !Path::new(&profile.config_path).is_file() {
                    anyhow::bail!(
                        "OpenVPN configuration {} does not exist",
                        profile.config_path.display()
                    );
                }
                statuses.write().await.insert(
                    profile.name.clone(),
                    OpenVpnStatus {
                        name: profile.name.clone(),
                        interface: profile.interface.clone(),
                        connected: false,
                        restarts: 0,
                        last_error: None,
                    },
                );
                let profile = profile.clone();
                let statuses = Arc::clone(&statuses);
                let cancelled = cancellation.child_token();
                tasks.push(tokio::spawn(supervise(profile, statuses, cancelled)));
            }
            Ok(Arc::new(Self {
                profiles,
                statuses,
                cancellation,
                tasks: std::sync::Mutex::new(tasks),
            }))
        }
    }

    pub async fn statuses(&self) -> Vec<OpenVpnStatus> {
        self.statuses.read().await.values().cloned().collect()
    }

    pub async fn connect_target(
        &self,
        target: &TargetAddress,
        allowed: Option<&[String]>,
    ) -> Result<(String, tokio::net::TcpStream), anyhow::Error> {
        let profile = self.select(allowed).await?;
        let addresses = resolve(target).await?;
        let mut last_error = None;
        for address in addresses {
            match connect_bound(address, &profile.interface).await {
                Ok(stream) => return Ok((profile.name.clone(), stream)),
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("DNS returned no addresses")))
    }

    pub async fn bind_udp(
        &self,
        target: &TargetAddress,
        allowed: Option<&[String]>,
    ) -> Result<(String, tokio::net::UdpSocket, SocketAddr), anyhow::Error> {
        let profile = self.select(allowed).await?;
        let address = resolve(target)
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| anyhow::anyhow!("DNS returned no addresses"))?;
        let socket = bind_udp_bound(address, &profile.interface)?;
        Ok((profile.name.clone(), socket, address))
    }

    async fn select(&self, allowed: Option<&[String]>) -> Result<OpenVpnProfile, anyhow::Error> {
        let statuses = self.statuses.read().await;
        let profile = self
            .profiles
            .values()
            .find(|profile| {
                allowed.is_none_or(|names| names.contains(&profile.name))
                    && statuses
                        .get(&profile.name)
                        .is_some_and(|status| status.connected)
            })
            .cloned();
        profile.ok_or_else(|| anyhow::anyhow!("no connected OpenVPN profile matches this route"))
    }

    pub fn health(&self) -> Result<(), String> {
        let tasks = self
            .tasks
            .lock()
            .map_err(|_| "OpenVPN task registry is poisoned".to_owned())?;
        if tasks.iter().any(|task| task.is_finished()) {
            Err("one or more OpenVPN tasks stopped unexpectedly".to_owned())
        } else {
            Ok(())
        }
    }

    pub fn resource_usage(&self) -> BTreeMap<String, u64> {
        let mut metrics = BTreeMap::new();
        metrics.insert("profiles".to_owned(), self.profiles.len() as u64);
        if let Ok(statuses) = self.statuses.try_read() {
            for status in statuses.values() {
                if status.connected {
                    metrics
                        .entry("connected_profiles".to_owned())
                        .and_modify(|value| *value += 1);
                }
                metrics
                    .entry("restarts".to_owned())
                    .and_modify(|value| *value += status.restarts);
            }
        }
        metrics
    }

    pub async fn shutdown(&self) {
        self.cancellation.cancel();
        let tasks = self
            .tasks
            .lock()
            .map(|mut tasks| tasks.drain(..).collect::<Vec<_>>())
            .unwrap_or_default();
        for task in tasks {
            let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        }
    }
}

async fn resolve(target: &TargetAddress) -> Result<Vec<SocketAddr>, anyhow::Error> {
    Ok(match target {
        TargetAddress::Ip(address) => vec![*address],
        TargetAddress::Domain { host, port } => {
            lookup_host((host.as_str(), *port)).await?.collect()
        }
    })
}

#[cfg(target_os = "linux")]
async fn connect_bound(
    address: SocketAddr,
    interface: &str,
) -> Result<tokio::net::TcpStream, anyhow::Error> {
    use socket2::SockRef;
    let socket = if address.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    SockRef::from(&socket).bind_device(Some(interface.as_bytes()))?;
    let stream = tokio::time::timeout(Duration::from_secs(10), socket.connect(address)).await??;
    stream.set_nodelay(true)?;
    Ok(stream)
}

#[cfg(target_os = "linux")]
fn bind_udp_bound(
    address: SocketAddr,
    interface: &str,
) -> Result<tokio::net::UdpSocket, anyhow::Error> {
    use socket2::{Domain, Protocol, SockRef, Socket, Type};
    let socket = Socket::new(
        if address.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        },
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    socket.set_nonblocking(true)?;
    SockRef::from(&socket).bind_device(Some(interface.as_bytes()))?;
    let bind = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    socket.bind(&bind.parse::<SocketAddr>()?.into())?;
    Ok(tokio::net::UdpSocket::from_std(socket.into())?)
}

#[cfg(target_os = "linux")]
async fn supervise(
    profile: OpenVpnProfile,
    statuses: Arc<RwLock<HashMap<String, OpenVpnStatus>>>,
    cancellation: CancellationToken,
) {
    let mut restarts = 0_u64;
    loop {
        if cancellation.is_cancelled() {
            break;
        }
        let log = format!("/run/usque-gateway-openvpn-{}.log", profile.name);
        let mut child = match Command::new("openvpn")
            .args(["--config"])
            .arg(&profile.config_path)
            .args([
                "--dev",
                &profile.interface,
                "--dev-type",
                "tun",
                "--route-noexec",
                "--pull-filter",
                "ignore",
                "redirect-gateway",
                "--log",
                &log,
            ])
            .kill_on_drop(true)
            .spawn()
        {
            Ok(child) => child,
            Err(error) => {
                update_status(
                    &statuses,
                    &profile,
                    false,
                    restarts,
                    Some(error.to_string()),
                )
                .await;
                return;
            }
        };
        let mut healthy = false;
        loop {
            tokio::select! {
                _ = cancellation.cancelled() => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    update_status(&statuses, &profile, false, restarts, None).await;
                    return;
                }
                result = child.wait() => {
                    let message = result.map(|status| format!("OpenVPN exited with {status}; see {log}")).unwrap_or_else(|error| error.to_string());
                    update_status(&statuses, &profile, false, restarts, Some(message)).await;
                    break;
                }
                _ = tokio::time::sleep(Duration::from_millis(500)), if !healthy => {
                    if Path::new(&format!("/sys/class/net/{}/operstate", profile.interface)).exists() {
                        healthy = true;
                        update_status(&statuses, &profile, true, restarts, None).await;
                    }
                }
            }
        }
        restarts = restarts.saturating_add(1);
        tokio::select! {
            _ = cancellation.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_secs(3)) => {}
        }
    }
}

#[cfg(target_os = "linux")]
async fn update_status(
    statuses: &RwLock<HashMap<String, OpenVpnStatus>>,
    profile: &OpenVpnProfile,
    connected: bool,
    restarts: u64,
    last_error: Option<String>,
) {
    if let Some(status) = statuses.write().await.get_mut(&profile.name) {
        status.connected = connected;
        status.restarts = restarts;
        status.last_error = last_error;
    }
}
