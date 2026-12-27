use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::Arc,
    time::Duration,
};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;
use usque_gateway_core::{
    Config,
    config::{
        MitmCaptureConfig, MitmModification, MitmModificationRule, MitmProfile, RouteAction,
        TrafficDirection, TransparentMitmRule,
    },
};
use usque_gateway_firewall::{EventLog, PolicyEngine};
use usque_gateway_identity::{IdentityStore, MitmDirection, MitmFlowQuery, MitmPacketDirection};
use usque_gateway_supervisor::RuntimeContext;

use super::linux::start_without_routes;

const TEST_NAME: &str = "gateway::transparent_test::transparent_gateway_end_to_end";
const ROLE: &str = "USQUE_TRANSPARENT_E2E_ROLE";
const PREFIX: &str = "USQUE_TRANSPARENT_E2E_PREFIX";
const DATA: &str = "USQUE_TRANSPARENT_E2E_DATA";
const PORT: &str = "USQUE_TRANSPARENT_E2E_PORT";
const TUN: &str = "USQUE_TRANSPARENT_E2E_TUN";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_gateway_end_to_end() {
    match std::env::var(ROLE).as_deref() {
        Ok("origin") => origin_server().await,
        Ok("warmup1") => warmup_neighbor("10.233.1.1").await,
        Ok("warmup2") => warmup_neighbor("10.233.2.1").await,
        Ok("ip") => modified_client("ip").await,
        Ok("mac") => modified_client("mac").await,
        Ok("magic") => magic_client().await,
        Ok("denied") => denied_magic_client().await,
        Ok("gateway") => gateway_server().await,
        Ok(role) => panic!("unknown transparent test role {role}"),
        Err(_) if std::env::var("USQUE_TEST_TRANSPARENT").as_deref() != Ok("1") => {}
        Err(_) => orchestrate().await,
    }
}

struct NamespaceCleanup {
    prefix: String,
    directory: PathBuf,
}

impl NamespaceCleanup {
    fn namespaces(&self) -> [String; 4] {
        [
            namespace(&self.prefix, "gw"),
            namespace(&self.prefix, "c1"),
            namespace(&self.prefix, "c2"),
            namespace(&self.prefix, "origin"),
        ]
    }
}

impl Drop for NamespaceCleanup {
    fn drop(&mut self) {
        for namespace in self.namespaces() {
            let _ = Command::new("ip")
                .args(["netns", "delete", &namespace])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

async fn orchestrate() {
    let prefix = format!("ue{}", std::process::id());
    let directory = PathBuf::from("/var/lib/usque-gateway/mitm-e2e-fresh")
        .join(format!("transparent-{}", std::process::id()));
    std::fs::create_dir_all(&directory).expect("create isolated transparent test directory");
    let cleanup = NamespaceCleanup {
        prefix: prefix.clone(),
        directory: directory.clone(),
    };
    for suffix in ["gw", "c1", "c2", "origin"] {
        run("ip", &["netns", "add", &namespace(&prefix, suffix)]);
    }
    for suffix in ["gw", "c1", "c2", "origin"] {
        run_ns(
            &namespace(&prefix, suffix),
            "ip",
            &["link", "set", "lo", "up"],
        );
    }
    for (client, gateway_interface, client_interface) in
        [("c1", "c1g", "c1c"), ("c2", "c2g", "c2c")]
    {
        let gateway_interface = interface(&prefix, gateway_interface);
        let client_interface = interface(&prefix, client_interface);
        run(
            "ip",
            &[
                "link",
                "add",
                &gateway_interface,
                "type",
                "veth",
                "peer",
                "name",
                &client_interface,
            ],
        );
        run(
            "ip",
            &[
                "link",
                "set",
                &gateway_interface,
                "netns",
                &namespace(&prefix, "gw"),
            ],
        );
        run(
            "ip",
            &[
                "link",
                "set",
                &client_interface,
                "netns",
                &namespace(&prefix, client),
            ],
        );
    }
    let origin_gateway = interface(&prefix, "og");
    let origin_client = interface(&prefix, "oc");
    run(
        "ip",
        &[
            "link",
            "add",
            &origin_gateway,
            "type",
            "veth",
            "peer",
            "name",
            &origin_client,
        ],
    );
    run(
        "ip",
        &[
            "link",
            "set",
            &origin_gateway,
            "netns",
            &namespace(&prefix, "gw"),
        ],
    );
    run(
        "ip",
        &[
            "link",
            "set",
            &origin_client,
            "netns",
            &namespace(&prefix, "origin"),
        ],
    );

    for (suffix, interface_name, address, mac) in [
        ("c1", "c1c", "10.233.1.2/24", "02:00:00:00:01:02"),
        ("c2", "c2c", "10.233.2.2/24", "02:00:00:00:02:02"),
    ] {
        let namespace = &namespace(&prefix, suffix);
        let interface_name = interface(&prefix, interface_name);
        run_ns(
            namespace,
            "ip",
            &["link", "set", "dev", &interface_name, "address", mac],
        );
        run_ns(
            namespace,
            "ip",
            &["addr", "add", address, "dev", &interface_name],
        );
        run_ns(namespace, "ip", &["link", "set", &interface_name, "up"]);
    }
    for (suffix, address) in [("c1", "10.233.1.1"), ("c2", "10.233.2.1")] {
        run_ns(
            &namespace(&prefix, suffix),
            "ip",
            &["route", "add", "default", "via", address],
        );
    }
    for (interface_name, address) in [
        ("c1g", "10.233.1.1/24"),
        ("c2g", "10.233.2.1/24"),
        ("og", "10.234.0.1/24"),
    ] {
        let interface_name = interface(&prefix, interface_name);
        run_ns(
            &namespace(&prefix, "gw"),
            "ip",
            &["addr", "add", address, "dev", &interface_name],
        );
        run_ns(
            &namespace(&prefix, "gw"),
            "ip",
            &["link", "set", &interface_name, "up"],
        );
    }
    let origin_interface = interface(&prefix, "oc");
    run_ns(
        &namespace(&prefix, "origin"),
        "ip",
        &["addr", "add", "10.234.0.2/24", "dev", &origin_interface],
    );
    run_ns(
        &namespace(&prefix, "origin"),
        "ip",
        &["link", "set", &origin_interface, "up"],
    );
    run_ns(
        &namespace(&prefix, "origin"),
        "ip",
        &["route", "add", "default", "via", "10.234.0.1"],
    );
    for (role, client_namespace) in [("warmup1", "c1"), ("warmup2", "c2")] {
        let child = spawn_role(
            role,
            &namespace(&prefix, client_namespace),
            &prefix,
            &directory,
            origin_port(),
            &interface(&prefix, "tun"),
        );
        let output = tokio::time::timeout(Duration::from_secs(5), child.wait_with_output())
            .await
            .expect("neighbor warmup timed out")
            .expect("wait for neighbor warmup");
        assert!(output.status.success(), "neighbor warmup failed");
    }

    let executable = std::env::current_exe().expect("current test executable");
    let mut command = tokio::process::Command::new("ip");
    command
        .args(["netns", "exec", &namespace(&prefix, "gw")])
        .arg(executable)
        .args(["--exact", TEST_NAME, "--nocapture", "--test-threads=1"])
        .env(ROLE, "gateway")
        .env(PREFIX, &prefix)
        .env(DATA, &directory)
        .env(PORT, origin_port().to_string())
        .env(TUN, interface(&prefix, "tun"))
        .env("USQUE_TEST_TRANSPARENT", "1")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let child = command.spawn().expect("spawn gateway namespace test");
    let output = tokio::time::timeout(Duration::from_secs(60), child.wait_with_output())
        .await
        .expect("gateway namespace test timed out")
        .expect("wait for gateway namespace test");
    print_output("gateway", &output);
    if !output.status.success() {
        diagnose_namespaces(&prefix);
    }
    assert!(output.status.success(), "isolated gateway test failed");
    drop(cleanup);
}

async fn gateway_server() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("usque_gateway=debug,usque_gateway_proxy=debug")
        .try_init();
    let prefix = required_env(PREFIX);
    let directory = PathBuf::from(required_env(DATA));
    let port = origin_port();
    let tun = required_env(TUN);
    let mut config: Config = serde_yaml::from_str(include_str!("../../../../config.example.yaml"))
        .expect("parse configuration template");
    config.masque.enabled = false;
    config.masque.tunnels.clear();
    config.dns.enabled = false;
    config.ingress.listeners.truncate(1);
    let listener = &mut config.ingress.listeners[0];
    listener.name = "transparent-e2e-unused".to_owned();
    listener.address = "127.0.0.1:0".parse().expect("loopback test listener");
    listener.protocols = vec![usque_gateway_core::config::InboundProtocol::Http];
    listener.auth = None;
    listener.allow_configured_users = false;
    listener.allowed_users.clear();
    listener.proxy_auth_enabled = None;
    listener.local_users.clear();
    listener.captive_portal_enabled = false;
    listener.captive_portal = None;
    listener.mitm_enabled = false;
    listener.mitm_profile = None;
    listener.shadowsocks = None;
    config.ingress.captive_portals.clear();
    config.web.bearer_token = None;
    config.gateway.enabled = true;
    config.gateway.tun_name = tun.clone();
    config.gateway.interfaces = vec![interface(&prefix, "c1g"), interface(&prefix, "c2g")];
    config.gateway.local_networks = vec![
        "10.233.1.0/24".parse().expect("client one network"),
        "10.233.2.0/24".parse().expect("client two network"),
    ];
    config.gateway.allowed_networks = config.gateway.local_networks.clone();
    config.gateway.bypass_ips.clear();
    config.gateway.preserve_source = false;
    config.gateway.captive_portal_enabled = false;
    config.gateway.captive_portal = None;
    config.gateway.captive_redirect_port = None;
    config.firewall.kill_switch = false;
    config.firewall.default_action = RouteAction::Direct;
    config.firewall.rules.clear();
    config.mitigation.enabled = true;
    config.mitigation.generate_ca = true;
    config.mitigation.trust_service_enabled = true;
    config.mitigation.capture = MitmCaptureConfig {
        enabled: true,
        ..MitmCaptureConfig::default()
    };
    config.mitigation.transparent.enabled = true;
    config.mitigation.transparent.default_profile = None;
    config.mitigation.profiles = vec![test_profile("ip"), test_profile("mac")];
    config.mitigation.transparent.rules = vec![
        TransparentMitmRule {
            id: "select-ip".to_owned(),
            profile: "ip".to_owned(),
            priority: 100,
            enabled: true,
            selector: usque_gateway_core::TransparentMitmSelector::Ip {
                address: "10.233.1.2".parse().expect("client one IP"),
            },
        },
        TransparentMitmRule {
            id: "select-mac".to_owned(),
            profile: "mac".to_owned(),
            priority: 90,
            enabled: true,
            selector: usque_gateway_core::TransparentMitmSelector::Mac {
                address: "02:00:00:00:02:02".parse().expect("client two MAC"),
            },
        },
    ];
    config
        .validate()
        .expect("valid isolated test configuration");

    let identity = IdentityStore::open(&directory.join("identity")).expect("identity store");
    let events = EventLog::new(64);
    let policy = Arc::new(PolicyEngine::new(&config.firewall, events));
    let runtime = RuntimeContext::new(config.clone(), policy, Arc::clone(&identity))
        .await
        .expect("runtime");
    for profile in ["ip", "mac"] {
        runtime
            .mitigators()
            .service(profile)
            .expect("profile service")
            .start()
            .await
            .expect("start profile");
    }
    let cancellation = CancellationToken::new();
    let (task, flows) =
        start_without_routes(&config.gateway, runtime.clone(), cancellation.clone())
            .await
            .expect("start real gateway engine without host routes");
    run("sysctl", &["-w", "net.ipv4.ip_forward=1"]);
    run(
        "ip",
        &["route", "add", "default", "dev", &tun, "table", "100"],
    );
    for network in ["10.233.1.0/24", "10.233.2.0/24"] {
        run(
            "ip",
            &[
                "rule", "add", "to", network, "table", "main", "priority", "100",
            ],
        );
    }
    for (interface_name, network) in [("c1g", "10.233.1.0/24"), ("c2g", "10.233.2.0/24")] {
        run(
            "ip",
            &[
                "rule",
                "add",
                "iif",
                &interface(&prefix, interface_name),
                "from",
                network,
                "table",
                "100",
                "priority",
                "200",
            ],
        );
    }

    let mut origin = spawn_role(
        "origin",
        &namespace(&prefix, "origin"),
        &prefix,
        &directory,
        port,
        &tun,
    );
    let ready = directory.join("origin-ready");
    tokio::time::timeout(Duration::from_secs(10), async {
        while !ready.exists() {
            if let Some(status) = origin.try_wait().expect("poll origin") {
                panic!("origin exited before readiness: {status}");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("origin readiness");

    for role in ["ip", "mac"] {
        let namespace = &namespace(&prefix, if role == "ip" { "c1" } else { "c2" });
        let child = spawn_role(role, namespace, &prefix, &directory, port, &tun);
        let output = tokio::time::timeout(Duration::from_secs(20), child.wait_with_output())
            .await
            .expect("modified client timed out")
            .expect("wait for modified client");
        print_output(role, &output);
        assert!(output.status.success(), "{role} client failed");
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while super::linux::active_flows(&flows) != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("modified TCP flows did not close");
    let magic = spawn_role(
        "magic",
        &namespace(&prefix, "c1"),
        &prefix,
        &directory,
        port,
        &tun,
    );
    let output = tokio::time::timeout(Duration::from_secs(20), magic.wait_with_output())
        .await
        .expect("magic client timed out")
        .expect("wait for magic client");
    print_output("magic", &output);
    assert!(output.status.success(), "mitm.it client failed");

    let mut denied_config = runtime.shared_config().read().await.clone();
    denied_config
        .mitigation
        .transparent
        .rules
        .retain(|rule| rule.id != "select-mac");
    *runtime.shared_config().write().await = denied_config.clone();
    runtime
        .reconcile_mitm(&denied_config)
        .await
        .expect("remove second client's transparent profile selection");
    let denied = spawn_role(
        "denied",
        &namespace(&prefix, "c2"),
        &prefix,
        &directory,
        port,
        &tun,
    );
    let output = tokio::time::timeout(Duration::from_secs(20), denied.wait_with_output())
        .await
        .expect("denied mitm.it client timed out")
        .expect("wait for denied mitm.it client");
    print_output("denied", &output);
    assert!(
        output.status.success(),
        "unselected mitm.it client was not denied"
    );

    let output = tokio::time::timeout(Duration::from_secs(10), origin.wait_with_output())
        .await
        .expect("origin did not finish")
        .expect("wait for origin");
    print_output("origin", &output);
    assert!(output.status.success(), "origin validation failed");

    for (profile, client_ip, client_mac) in [
        ("ip", "10.233.1.2", "02:00:00:00:01:02"),
        ("mac", "10.233.2.2", "02:00:00:00:02:02"),
    ] {
        verify_capture(&identity, profile, client_ip, client_mac, port).await;
    }
    assert!(
        super::linux::active_flows(&flows) <= 1,
        "unexpected flows remain after magic HTTP and DNS"
    );
    cancellation.cancel();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("gateway shutdown timed out")
        .expect("gateway task");
    for profile in ["ip", "mac"] {
        runtime
            .mitigators()
            .service(profile)
            .expect("profile service")
            .stop()
            .await;
    }
}

fn test_profile(id: &str) -> MitmProfile {
    let rule = |suffix: &str, direction, action| MitmModificationRule {
        id: format!("{id}-{suffix}"),
        enabled: true,
        direction,
        action,
    };
    MitmProfile {
        id: id.to_owned(),
        name: format!("Transparent {id}"),
        enabled: true,
        filters: Default::default(),
        modifications: vec![
            rule(
                "request-header",
                TrafficDirection::Request,
                MitmModification::SetHeader {
                    name: "x-e2e-request".to_owned(),
                    value: format!("by-{id}"),
                },
            ),
            rule(
                "request-body",
                TrafficDirection::Request,
                MitmModification::ReplaceText {
                    pattern: "request".to_owned(),
                    replacement: format!("seen-by-{id}"),
                },
            ),
            rule(
                "response-header",
                TrafficDirection::Response,
                MitmModification::SetHeader {
                    name: "x-e2e-response".to_owned(),
                    value: format!("by-{id}"),
                },
            ),
            rule(
                "response-body",
                TrafficDirection::Response,
                MitmModification::ReplaceText {
                    pattern: "response".to_owned(),
                    replacement: format!("modified-by-{id}"),
                },
            ),
        ],
        capture: None,
        interactive: None,
        saved_responses: Vec::new(),
        retention: None,
        resources: None,
        block_udp_443: false,
    }
}

async fn warmup_neighbor(gateway: &str) {
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0")
        .await
        .expect("bind neighbor warmup socket");
    socket
        .send_to(b"neighbor warmup", (gateway, 9))
        .await
        .expect("send neighbor warmup datagram");
    tokio::time::sleep(Duration::from_millis(100)).await;
}

async fn origin_server() {
    let port = origin_port();
    let listener = tokio::net::TcpListener::bind(("10.234.0.2", port))
        .await
        .expect("bind isolated origin");
    std::fs::write(
        PathBuf::from(required_env(DATA)).join("origin-ready"),
        b"ready\n",
    )
    .expect("publish origin readiness");
    eprintln!("origin: listening on 10.234.0.2:{port}");
    for expected in ["ip", "mac"] {
        eprintln!("origin: waiting for {expected} connection");
        let (mut stream, peer) = tokio::time::timeout(Duration::from_secs(20), listener.accept())
            .await
            .expect("origin accept timed out")
            .expect("accept transparent request");
        eprintln!("origin: accepted {expected} connection from {peer}");
        assert_eq!(
            peer.ip(),
            "10.234.0.1"
                .parse::<std::net::IpAddr>()
                .expect("gateway IP")
        );
        let request = read_http_message(&mut stream).await;
        let text = String::from_utf8(request).expect("UTF-8 origin request");
        let (head, body) = text.split_once("\r\n\r\n").expect("request head/body");
        assert!(
            head.starts_with(&format!("POST /{expected} HTTP/1.1\r\n")),
            "{head}"
        );
        assert!(
            head.contains(&format!("\r\nx-e2e-request: by-{expected}\r\n")),
            "{head}"
        );
        assert_eq!(body, format!("seen-by-{expected}-payload"));
        let response_body = "response-payload";
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\nX-Origin: isolated\r\n\r\n{}",
            response_body.len(),
            response_body
        );
        stream
            .write_all(response.as_bytes())
            .await
            .expect("write origin response");
        stream.shutdown().await.expect("close origin response");
        println!("origin {expected}: profile and modified body verified");
    }
}

async fn modified_client(profile: &str) {
    eprintln!("client {profile}: connecting to origin");
    let mut stream = tokio::net::TcpStream::connect(("10.234.0.2", origin_port()))
        .await
        .expect("connect through transparent gateway");
    eprintln!("client {profile}: TCP connected");
    let body = "request-payload";
    let request = format!(
        "POST /{profile} HTTP/1.1\r\nHost: 10.234.0.2:{}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
        origin_port(),
        body.len(),
        body
    );
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write client request");
    eprintln!("client {profile}: request written");
    let response = read_http_message(&mut stream).await;
    eprintln!("client {profile}: complete response received");
    stream.shutdown().await.expect("close client request");
    let text = String::from_utf8(response).expect("UTF-8 client response");
    let (head, body) = text.split_once("\r\n\r\n").expect("response head/body");
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert!(
        head.contains(&format!("\r\nx-e2e-response: by-{profile}\r\n")),
        "{head}"
    );
    assert!(head.contains("\r\nX-Origin: isolated\r\n"), "{head}");
    assert_eq!(body, format!("modified-by-{profile}-payload"));
    println!("client {profile}: modified response verified");
}

async fn magic_client() {
    let address = magic_dns_address().await;
    let certificate = request_magic_certificate(address).await;
    validate_certificate_pem(&certificate);

    let routed = request_magic_certificate(SocketAddr::from(([10, 234, 0, 2], 80))).await;
    assert_eq!(certificate, routed, "routed and DNS-directed CA differ");
    println!("mitm.it: DNS-directed TCP certificate, PEM, and routed HTTP verified");
}

async fn denied_magic_client() {
    let mut stream = tokio::net::TcpStream::connect("198.18.0.1:80")
        .await
        .expect("connect to mitm.it listener without a selected profile");
    stream
        .write_all(b"GET /cert/pem HTTP/1.1\r\nHost: mitm.it\r\nConnection: close\r\n\r\n")
        .await
        .expect("write denied mitm.it request");
    let mut response = Vec::new();
    let result = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .expect("denied mitm.it connection did not close");
    if let Err(error) = result {
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }
    assert!(
        response.is_empty(),
        "unselected client received a CA response"
    );
    println!("mitm.it: allowed client without a selected profile was denied");
}

async fn magic_dns_address() -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0")
        .await
        .expect("bind DNS client");
    socket
        .connect("10.234.0.2:53")
        .await
        .expect("connect DNS destination");
    let query =
        b"\x42\x42\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04mitm\x02it\x00\x00\x01\x00\x01";
    socket.send(query).await.expect("send mitm.it DNS query");
    let mut response = [0_u8; 512];
    let count = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut response))
        .await
        .expect("mitm.it DNS timeout")
        .expect("receive mitm.it DNS response");
    assert_eq!(&response[..2], b"\x42\x42");
    assert!(response[..count].ends_with(&[198, 18, 0, 1]));
    SocketAddr::from((
        std::net::Ipv4Addr::new(
            response[count - 4],
            response[count - 3],
            response[count - 2],
            response[count - 1],
        ),
        80,
    ))
}

async fn request_magic_certificate(address: SocketAddr) -> Vec<u8> {
    let mut stream = tokio::net::TcpStream::connect(address)
        .await
        .expect("connect to mitm.it");
    stream
        .write_all(b"GET /cert/pem HTTP/1.1\r\nHost: mitm.it\r\nConnection: close\r\n\r\n")
        .await
        .expect("write mitm.it request");
    let response = read_http_message(&mut stream).await;
    let header_end = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("magic response headers")
        + 4;
    let head = String::from_utf8_lossy(&response[..header_end]);
    assert!(
        response.starts_with(b"HTTP/1.1 200\r\n") || response.starts_with(b"HTTP/1.1 200 OK\r\n"),
        "{head}"
    );
    assert!(
        head.to_ascii_lowercase()
            .contains("cache-control: no-store\r\n"),
        "{head}"
    );
    response[header_end..].to_vec()
}

fn validate_certificate_pem(pem: &[u8]) {
    let text = std::str::from_utf8(pem).expect("certificate PEM is UTF-8");
    let encoded = text
        .strip_prefix("-----BEGIN CERTIFICATE-----")
        .expect("certificate PEM header");
    let (encoded, trailer) = encoded
        .split_once("-----END CERTIFICATE-----")
        .expect("certificate PEM footer");
    assert!(trailer.trim().is_empty(), "data after certificate PEM");
    let mut der = Vec::new();
    let mut accumulator = 0_u32;
    let mut bits = 0_u8;
    let mut padding = 0_u8;
    for byte in encoded.bytes().filter(|byte| !byte.is_ascii_whitespace()) {
        if byte == b'=' {
            padding += 1;
            continue;
        }
        assert_eq!(padding, 0, "base64 data after padding");
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("invalid certificate base64"),
        };
        accumulator = (accumulator << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            der.push((accumulator >> bits) as u8);
            accumulator &= (1 << bits) - 1;
        }
    }
    assert!(
        matches!((padding, bits), (0, 0) | (0, 2) | (0, 4) | (1, 2) | (2, 4)) && accumulator == 0,
        "non-canonical certificate base64"
    );
    assert_eq!(der.first(), Some(&0x30), "certificate DER sequence");
    let (length, header) = match der.get(1).copied().expect("DER length") {
        length if length & 0x80 == 0 => (usize::from(length), 2),
        long => {
            let octets = usize::from(long & 0x7f);
            assert!((1..=4).contains(&octets), "invalid DER length width");
            let mut length = 0_usize;
            for byte in der.get(2..2 + octets).expect("DER long length") {
                length = (length << 8) | usize::from(*byte);
            }
            (length, 2 + octets)
        }
    };
    assert_eq!(der.len(), header + length, "complete certificate DER");
}

async fn verify_capture(
    identity: &IdentityStore,
    profile: &str,
    client_ip: &str,
    client_mac: &str,
    port: u16,
) {
    let query = MitmFlowQuery {
        profile_id: Some(profile.to_owned()),
        limit: Some(10),
        ..MitmFlowQuery::default()
    };
    let flow = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let flows = identity
                .list_mitm_flows(&query)
                .expect("list captured flows");
            if let Some(flow) = flows.flows.into_iter().find(|flow| {
                flow.modified && flow.packet_count >= 4 && flow.timings.ended_at.is_some()
            }) {
                break flow;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("persisted modified flow and raw packets");
    assert_eq!(flow.profile_id, profile);
    assert_eq!(
        flow.source.expect("source").ip(),
        client_ip.parse::<std::net::IpAddr>().expect("client IP")
    );
    assert_eq!(flow.source_mac.as_deref(), Some(client_mac));
    assert_eq!(
        flow.original_destination,
        Some(SocketAddr::from((
            "10.234.0.2".parse::<std::net::IpAddr>().expect("origin IP"),
            port
        )))
    );
    assert!(
        flow.error.is_none(),
        "captured flow error: {:?}",
        flow.error
    );
    for suffix in [
        "request-header",
        "request-body",
        "response-header",
        "response-body",
    ] {
        assert!(flow.modifications.contains(&format!("{profile}-{suffix}")));
    }
    let packets = identity
        .mitm_packets(&flow.id, None, 100)
        .expect("packet metadata");
    let outbound = packets
        .iter()
        .find(|packet| {
            packet.direction == MitmPacketDirection::Outbound
                && packet
                    .source
                    .is_some_and(|source| source.ip() == flow.source.expect("source").ip())
                && packet.destination == flow.original_destination
        })
        .expect("pre-NAT outbound packet");
    let incoming = packets
        .iter()
        .find(|packet| {
            packet.direction == MitmPacketDirection::Incoming
                && packet.source == flow.original_destination
                && packet.destination == flow.source
        })
        .expect("post-NAT incoming packet");
    for packet in [outbound, incoming] {
        let raw = identity
            .mitm_packet(&flow.id, packet.sequence)
            .expect("read raw packet")
            .expect("raw packet data");
        assert_eq!(raw.data[0] >> 4, 4);
        assert_eq!(raw.data[9], 6);
        assert_eq!(raw.source, packet.source);
        assert_eq!(raw.destination, packet.destination);
        let source_ip =
            std::net::Ipv4Addr::new(raw.data[12], raw.data[13], raw.data[14], raw.data[15]);
        let destination_ip =
            std::net::Ipv4Addr::new(raw.data[16], raw.data[17], raw.data[18], raw.data[19]);
        assert_eq!(
            Some(source_ip.to_string()),
            packet.source.map(|source| source.ip().to_string())
        );
        assert_eq!(
            Some(destination_ip.to_string()),
            packet
                .destination
                .map(|destination| destination.ip().to_string())
        );
    }
    let messages = identity
        .mitm_messages(&flow.id, None, 20)
        .expect("HTTP messages");
    assert!(messages.iter().any(|message| {
        message.direction == MitmDirection::ClientToServer
            && message.headers.iter().any(|header| {
                header.name.eq_ignore_ascii_case("x-e2e-request")
                    && header.value == format!("by-{profile}")
            })
    }));
    println!("capture {profile}: profile, MAC, modifications, and pre/post-NAT packets verified");
}

fn spawn_role(
    role: &str,
    namespace: &str,
    prefix: &str,
    directory: &Path,
    port: u16,
    tun: &str,
) -> tokio::process::Child {
    let executable = std::env::current_exe().expect("current test executable");
    tokio::process::Command::new("ip")
        .args(["netns", "exec", namespace])
        .arg(executable)
        .args(["--exact", TEST_NAME, "--nocapture", "--test-threads=1"])
        .env(ROLE, role)
        .env(PREFIX, prefix)
        .env(DATA, directory)
        .env(PORT, port.to_string())
        .env(TUN, tun)
        .env("USQUE_TEST_TRANSPARENT", "1")
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn namespace role")
}

async fn read_http_message(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buffer = [0_u8; 2048];
    let header_end = loop {
        let count = stream.read(&mut buffer).await.expect("read origin request");
        assert!(count > 0, "origin request closed before headers");
        data.extend_from_slice(&buffer[..count]);
        if let Some(offset) = data.windows(4).position(|window| window == b"\r\n\r\n") {
            break offset + 4;
        }
        assert!(data.len() <= 64 * 1024, "oversized origin request headers");
    };
    let head = std::str::from_utf8(&data[..header_end]).expect("origin request headers");
    let content_length = head
        .split("\r\n")
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().expect("content length"))
        })
        .expect("origin content length");
    while data.len() < header_end + content_length {
        let count = stream.read(&mut buffer).await.expect("read origin body");
        assert!(count > 0, "origin request closed before body");
        data.extend_from_slice(&buffer[..count]);
    }
    data.truncate(header_end + content_length);
    data
}

fn origin_port() -> u16 {
    std::env::var(PORT)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| 20_000 + (std::process::id() % 20_000) as u16)
}

fn required_env(name: &str) -> String {
    std::env::var(name).expect("required transparent test environment")
}

fn namespace(prefix: &str, suffix: &str) -> String {
    match suffix {
        "gw" | "c1" | "c2" | "origin" => format!("{prefix}-{suffix}"),
        _ => panic!("unknown namespace suffix"),
    }
}

fn interface(prefix: &str, suffix: &str) -> String {
    format!("{prefix}{suffix}")
}

fn diagnose_namespaces(prefix: &str) {
    for suffix in ["gw", "c1", "c2", "origin"] {
        for arguments in [
            &["-s", "link"][..],
            &["neigh", "show"][..],
            &["route", "show", "table", "all"][..],
            &["rule", "show"][..],
        ] {
            let namespace = namespace(prefix, suffix);
            let output = Command::new("ip")
                .args(["netns", "exec", &namespace, "ip"])
                .args(arguments)
                .output();
            if let Ok(output) = output {
                eprintln!(
                    "diagnostic {namespace} ip {}:\n{}{}",
                    arguments.join(" "),
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }
}

fn run_ns(namespace: &str, command: &str, arguments: &[&str]) {
    let mut all = vec!["netns", "exec", namespace, command];
    all.extend_from_slice(arguments);
    run("ip", &all);
}

fn run(command: &str, arguments: &[&str]) {
    let output = Command::new(command)
        .args(arguments)
        .output()
        .expect("execute isolated network command");
    assert!(
        output.status.success(),
        "{} {} failed:\nstdout: {}\nstderr: {}",
        command,
        arguments.join(" "),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn print_output(role: &str, output: &Output) {
    print!("{}", String::from_utf8_lossy(&output.stdout));
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
    println!("role {role} exited with {}", output.status);
}
