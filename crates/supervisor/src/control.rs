use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
};
use tokio_util::sync::CancellationToken;

use crate::{ServiceStatus, SupervisorHandle};

pub const CONTROL_SOCKET: &str = "/run/usque-gateway/control.sock";

#[derive(Debug, Deserialize)]
struct ControlRequest {
    action: String,
    name: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ControlResponse {
    pub ok: bool,
    pub message: String,
    pub services: Vec<ServiceStatus>,
}

pub async fn serve_control(
    handle: SupervisorHandle,
    path: PathBuf,
    cancellation: CancellationToken,
) -> anyhow::Result<()> {
    prepare_socket(&path).await?;
    let listener = UnixListener::bind(&path)?;
    set_permissions(&path)?;
    let result = async {
        loop {
            tokio::select! {
                _ = cancellation.cancelled() => break,
                accepted = listener.accept() => {
                    let (stream, _) = accepted?;
                    let handle = handle.clone();
                    tokio::spawn(async move {
                        if let Err(error) = handle_connection(stream, handle).await {
                            tracing::warn!(%error, "supervisor control request failed");
                        }
                    });
                }
            }
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    let _ = tokio::fs::remove_file(path).await;
    result
}

async fn prepare_socket(path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    match tokio::fs::metadata(path).await {
        Ok(metadata) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if !metadata.file_type().is_socket() {
                    anyhow::bail!("control path {} exists and is not a socket", path.display());
                }
            }
            if UnixStream::connect(path).await.is_ok() {
                anyhow::bail!(
                    "another supervisor is already listening on {}",
                    path.display()
                );
            }
            tokio::fs::remove_file(path).await?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[cfg(unix)]
fn set_permissions(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn set_permissions(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

async fn handle_connection(stream: UnixStream, handle: SupervisorHandle) -> anyhow::Result<()> {
    let (read, mut write) = stream.into_split();
    let mut reader = BufReader::new(read);
    let mut line = String::new();
    let length = reader.read_line(&mut line).await?;
    if length > 64 * 1024 {
        anyhow::bail!("control request exceeds 64 KiB");
    }
    let request: ControlRequest = serde_json::from_str(&line)?;
    let response = execute(request, handle).await;
    let mut encoded = serde_json::to_vec(&response)?;
    encoded.push(b'\n');
    write.write_all(&encoded).await?;
    Ok(())
}

async fn execute(request: ControlRequest, handle: SupervisorHandle) -> ControlResponse {
    let result = match (request.action.as_str(), request.name) {
        ("list", _) | ("status", None) => handle
            .list()
            .await
            .map(|services| (String::new(), services)),
        (action, Some(name)) if matches!(action, "start" | "stop" | "restart" | "status") => {
            let result = match action {
                "start" => handle.start(&name).await,
                "stop" => handle.stop(&name).await,
                "restart" => handle.restart(&name).await,
                _ => handle.list().await.and_then(|services| {
                    services
                        .into_iter()
                        .find(|service| service.name == name)
                        .ok_or_else(|| format!("unknown managed service {name}"))
                }),
            };
            result.map(|status| (format!("{name} {action} completed"), vec![status]))
        }
        (action, _) => Err(format!("unsupported control action {action}")),
    };
    match result {
        Ok((message, services)) => ControlResponse {
            ok: true,
            message,
            services,
        },
        Err(message) => ControlResponse {
            ok: false,
            message,
            services: Vec::new(),
        },
    }
}

pub async fn request(action: &str, name: Option<&str>) -> anyhow::Result<ControlResponse> {
    request_at(CONTROL_SOCKET, action, name).await
}

pub async fn request_at(
    path: &str,
    action: &str,
    name: Option<&str>,
) -> anyhow::Result<ControlResponse> {
    let mut last_error = None;
    for _ in 0..50 {
        match UnixStream::connect(path).await {
            Ok(stream) => return send_request(stream, action, name).await,
            Err(error) => {
                last_error = Some(error);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    Err(last_error
        .unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "supervisor control socket unavailable",
            )
        })
        .into())
}

async fn send_request(
    stream: UnixStream,
    action: &str,
    name: Option<&str>,
) -> anyhow::Result<ControlResponse> {
    let (read, mut write) = stream.into_split();
    let request = serde_json::json!({ "action": action, "name": name });
    write.write_all(&serde_json::to_vec(&request)?).await?;
    write.write_all(b"\n").await?;
    let mut reader = BufReader::new(read);
    let mut line = String::new();
    let length = reader.read_line(&mut line).await?;
    if length == 0 || length > 64 * 1024 {
        anyhow::bail!("invalid supervisor control response");
    }
    Ok(serde_json::from_str(&line)?)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::{ManagedService, ServiceDefinition, ServiceInstance, Supervisor};
    use async_trait::async_trait;

    use super::*;

    struct TestService;
    struct TestInstance;

    #[async_trait]
    impl ManagedService for TestService {
        async fn enabled(&self) -> bool {
            true
        }
        async fn start(
            &self,
            _cancellation: CancellationToken,
        ) -> anyhow::Result<Box<dyn ServiceInstance>> {
            Ok(Box::new(TestInstance))
        }
    }

    #[async_trait]
    impl ServiceInstance for TestInstance {
        async fn stop(self: Box<Self>) -> anyhow::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn control_socket_lists_and_controls_services() {
        let path = std::env::temp_dir().join(format!("usque-control-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let (mut supervisor, handle) = Supervisor::new(Duration::from_secs(1));
        supervisor
            .register(ServiceDefinition::new("test", &[], Arc::new(TestService)))
            .expect("register service");
        let supervisor_task = tokio::spawn(supervisor.run());
        let cancellation = CancellationToken::new();
        let server_task = tokio::spawn(serve_control(
            handle.clone(),
            path.clone(),
            cancellation.clone(),
        ));

        let services = request_at(path.to_str().expect("socket path"), "list", None)
            .await
            .expect("list services");
        assert!(services.ok);
        assert_eq!(services.services[0].name, "test");
        let stopped = request_at(path.to_str().expect("socket path"), "stop", Some("test"))
            .await
            .expect("stop service");
        assert!(stopped.ok);
        let started = request_at(path.to_str().expect("socket path"), "start", Some("test"))
            .await
            .expect("start service");
        assert!(started.ok);
        let restarted = request_at(path.to_str().expect("socket path"), "restart", Some("test"))
            .await
            .expect("restart service");
        assert!(restarted.ok);
        let invalid = request_at(path.to_str().expect("socket path"), "invalid", None)
            .await
            .expect("invalid action");
        assert!(!invalid.ok);

        handle.shutdown().await.expect("shutdown supervisor");
        cancellation.cancel();
        let _ = supervisor_task.await;
        let _ = server_task.await;
        let _ = std::fs::remove_file(path);
    }
}
