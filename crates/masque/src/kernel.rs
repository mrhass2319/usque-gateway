use std::{
    net::{IpAddr, SocketAddr},
    process::Command,
    sync::Arc,
};

use socket2::SockRef;
use tokio::{
    net::{TcpSocket, TcpStream, UdpSocket},
    sync::{Mutex, mpsc},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;
use usque_gateway_core::config::TunnelConfig;

const QUEUE_CAPACITY: usize = 1_024;
const MAX_PACKET: usize = 65_535;

#[derive(Clone)]
pub struct KernelTunnel {
    device: Arc<tun_rs::AsyncDevice>,
    outbound: Arc<Mutex<mpsc::Receiver<Vec<u8>>>>,
    mark: u32,
    _routes: Arc<KernelRoutes>,
    _reader: Arc<JoinHandle<()>>,
}

struct KernelRoutes {
    interface: String,
    table: u32,
    mark: u32,
}

impl KernelRoutes {
    fn new(
        interface: &str,
        index: usize,
        return_gateway: Option<IpAddr>,
    ) -> Result<Self, anyhow::Error> {
        let table = 1_000 + index as u32;
        let mark = 0x400 + index as u32;
        std::fs::write("/proc/sys/net/ipv4/ip_nonlocal_bind", "1")?;
        let rule_status = Command::new("ip")
            .args([
                "rule",
                "add",
                "fwmark",
                &format!("0x{mark:x}"),
                "lookup",
                &table.to_string(),
                "priority",
                "90",
            ])
            .status()?;
        if !rule_status.success() {
            anyhow::bail!("failed to install kernel tunnel rule for table {table}");
        }
        let guard = Self {
            interface: interface.to_owned(),
            table,
            mark,
        };
        let mut command = Command::new("ip");
        command.arg("route").arg("replace").arg("default");
        if let Some(gateway) = return_gateway {
            command
                .arg("via")
                .arg(gateway.to_string())
                .arg("dev")
                .arg(default_interface()?);
        } else {
            command.arg("dev").arg(interface);
        }
        command.args(["table", &table.to_string()]);
        if !command.status()?.success() {
            anyhow::bail!("failed to install IPv4 kernel tunnel route for table {table}");
        }
        if !Command::new("ip")
            .args([
                "-6",
                "route",
                "replace",
                "default",
                "dev",
                interface,
                "table",
                &table.to_string(),
            ])
            .status()?
            .success()
        {
            anyhow::bail!("failed to install IPv6 kernel tunnel route for table {table}");
        }
        Ok(guard)
    }
}

impl Drop for KernelRoutes {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args([
                "rule",
                "del",
                "fwmark",
                &format!("0x{:x}", self.mark),
                "lookup",
                &self.table.to_string(),
                "priority",
                "90",
            ])
            .status();
        let _ = Command::new("ip")
            .args([
                "route",
                "del",
                "default",
                "dev",
                &self.interface,
                "table",
                &self.table.to_string(),
            ])
            .status();
        let _ = Command::new("ip")
            .args([
                "-6",
                "route",
                "del",
                "default",
                "dev",
                &self.interface,
                "table",
                &self.table.to_string(),
            ])
            .status();
    }
}

fn default_interface() -> Result<String, anyhow::Error> {
    let output = Command::new("ip")
        .args(["route", "show", "default"])
        .output()?;
    let fields = String::from_utf8_lossy(&output.stdout);
    fields
        .split_whitespace()
        .skip_while(|field| *field != "dev")
        .nth(1)
        .map(str::to_owned)
        .ok_or_else(|| anyhow::anyhow!("no default network interface found"))
}

impl KernelTunnel {
    pub async fn start(
        config: &TunnelConfig,
        index: usize,
        mtu: usize,
        return_gateway: Option<IpAddr>,
        cancellation: CancellationToken,
    ) -> Result<Self, anyhow::Error> {
        let interface = format!("usque-cf{index}");
        let mut builder = tun_rs::DeviceBuilder::new()
            .name(&interface)
            .mtu(mtu as u16);
        if config.assigned_ipv4.is_ipv4() && !config.assigned_ipv4.is_unspecified() {
            builder = builder.ipv4(config.assigned_ipv4, 32, None);
        }
        if config.assigned_ipv6.is_ipv6() && !config.assigned_ipv6.is_unspecified() {
            builder = builder.ipv6(config.assigned_ipv6, 128);
        }
        let device = Arc::new(builder.build_async()?);
        let routes = Arc::new(KernelRoutes::new(&interface, index, return_gateway)?);
        let (sender, receiver) = mpsc::channel(QUEUE_CAPACITY);
        let reader = Arc::new(tokio::spawn(read_loop(
            Arc::clone(&device),
            sender,
            cancellation,
        )));
        Ok(Self {
            device,
            outbound: Arc::new(Mutex::new(receiver)),
            mark: routes.mark,
            _routes: routes,
            _reader: reader,
        })
    }

    pub async fn connect(
        &self,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<TcpStream, anyhow::Error> {
        let socket = if local.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        SockRef::from(&socket).set_mark(self.mark)?;
        socket.bind(local)?;
        Ok(socket.connect(remote).await?)
    }

    pub async fn bind_udp(
        &self,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> Result<UdpSocket, anyhow::Error> {
        let socket = UdpSocket::bind(local).await?;
        SockRef::from(&socket).set_mark(self.mark)?;
        socket.connect(remote).await?;
        Ok(socket)
    }

    pub async fn forward(&self, packet: &[u8]) -> Result<(), anyhow::Error> {
        self.device.send(packet).await?;
        Ok(())
    }

    pub async fn receive(&self) -> Option<Vec<u8>> {
        self.outbound.lock().await.recv().await
    }
}

async fn read_loop(
    device: Arc<tun_rs::AsyncDevice>,
    sender: mpsc::Sender<Vec<u8>>,
    cancellation: CancellationToken,
) {
    let mut buffer = vec![0_u8; MAX_PACKET];
    loop {
        tokio::select! {
            _ = cancellation.cancelled() => break,
            received = device.recv(&mut buffer) => {
                match received {
                    Ok(count) => {
                        if sender.send(buffer[..count].to_vec()).await.is_err() { break; }
                    }
                    Err(error) => {
                        tracing::warn!(%error, "kernel MASQUE TUN reader stopped");
                        break;
                    }
                }
            }
        }
    }
}

pub fn is_mesh_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(address) => {
            let octets = address.octets();
            octets[0] == 10
                || (octets[0] == 172 && (16..=31).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 168)
                || (octets[0] == 100 && (96..=111).contains(&octets[1]))
        }
        IpAddr::V6(address) => {
            let segments = address.segments();
            segments[0] == 0x2606 && segments[1] == 0x4700 && segments[2] == 0xcf1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_private_ranges_cover_lan_and_cloudflare_peers() {
        assert!(is_mesh_private("192.168.50.4".parse().expect("address")));
        assert!(is_mesh_private("172.16.100.46".parse().expect("address")));
        assert!(is_mesh_private("100.96.0.4".parse().expect("address")));
        assert!(is_mesh_private(
            "2606:4700:cf1:1000::46".parse().expect("address")
        ));
        assert!(!is_mesh_private("1.1.1.1".parse().expect("address")));
        assert!(!is_mesh_private(
            "2606:4700:4700::1111".parse().expect("address")
        ));
    }
}
