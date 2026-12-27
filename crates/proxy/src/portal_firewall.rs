use std::net::IpAddr;

use sha2::{Digest, Sha256};
use usque_gateway_identity::{IdentityStore, PortalGrantChange};

pub fn portal_firewall_set_name(portal_id: &str, ipv6: bool) -> String {
    let encoded = portal_id
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let encoded = if encoded.len() <= 20 {
        encoded
    } else {
        let digest = Sha256::digest(portal_id.as_bytes());
        format!(
            "h{}",
            digest[..8]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        )
    };
    format!("captive_{}_{}", if ipv6 { "v6" } else { "v4" }, encoded)
}

pub fn install_portal_grant_listener(identity: &IdentityStore, table: &str) {
    let table = table.to_owned();
    identity.set_portal_grant_listener(move |change| apply_change(&table, change));
}

pub fn synchronize_portal_grants(identity: &IdentityStore, table: &str) {
    let Ok(grants) = identity.list_portal_grants() else {
        return;
    };
    for grant in grants {
        apply_change(table, PortalGrantChange::Granted(grant));
    }
}

#[cfg(target_os = "linux")]
fn apply_change(table: &str, change: PortalGrantChange) {
    let (portal_id, client_ip, expires_at) = match change {
        PortalGrantChange::Granted(grant) => {
            (grant.portal_id, grant.client_ip, Some(grant.expires_at))
        }
        PortalGrantChange::Revoked {
            portal_id,
            client_ip,
        } => (portal_id, client_ip, None),
    };
    let Ok(client_ip) = client_ip.parse::<IpAddr>() else {
        return;
    };
    let set = portal_firewall_set_name(&portal_id, client_ip.is_ipv6());
    let element = client_ip.to_string();
    if nft(&["list", "set", "inet", table, &set]) {
        let _ = nft(&[
            "delete",
            "element",
            "inet",
            table,
            &set,
            &format!("{{ {element} }}"),
        ]);
        if let Some(expires_at) = expires_at {
            let seconds = expires_at.saturating_sub(unix_time()).max(1);
            let element = format!("{{ {element} timeout {seconds}s }}");
            if !nft(&["add", "element", "inet", table, &set, &element]) {
                tracing::warn!(portal_id, %client_ip, "could not synchronize captive portal nftables authorization");
            }
        }
        return;
    }
    if !ipset(&["list", &set]) {
        return;
    }
    let _ = ipset(&["del", &set, &element]);
    if let Some(expires_at) = expires_at {
        let seconds = expires_at.saturating_sub(unix_time()).max(1).to_string();
        if !ipset(&["add", &set, &element, "timeout", &seconds]) {
            tracing::warn!(portal_id, %client_ip, "could not synchronize captive portal ipset authorization");
        }
    }
}

#[cfg(target_os = "linux")]
fn unix_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(not(target_os = "linux"))]
fn apply_change(_table: &str, _change: PortalGrantChange) {}

#[cfg(target_os = "linux")]
fn nft(arguments: &[&str]) -> bool {
    std::process::Command::new("nft")
        .args(arguments)
        .output()
        .is_ok_and(|output| output.status.success())
}

#[cfg(target_os = "linux")]
fn ipset(arguments: &[&str]) -> bool {
    std::process::Command::new("ipset")
        .args(arguments)
        .output()
        .is_ok_and(|output| output.status.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_sets_are_protocol_and_portal_specific() {
        assert_eq!(
            portal_firewall_set_name("guest", false),
            "captive_v4_6775657374"
        );
        assert_eq!(
            portal_firewall_set_name("guest", true),
            "captive_v6_6775657374"
        );
        assert_ne!(
            portal_firewall_set_name("other", false),
            portal_firewall_set_name("guest", false)
        );
        let long = portal_firewall_set_name("a-very-long-captive-portal-name", false);
        assert!(long.len() <= 31);
        assert!(long.starts_with("captive_v4_h"));
        assert_ne!(
            long,
            portal_firewall_set_name("another-very-long-portal-name", false)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn synchronizes_and_revokes_a_real_nftables_grant() {
        if std::env::var("USQUE_TEST_NFTABLES").as_deref() != Ok("1") {
            return;
        }
        let table = format!("usque_portal_test_{}", std::process::id());
        struct TableGuard(String);
        impl Drop for TableGuard {
            fn drop(&mut self) {
                let _ = nft(&["delete", "table", "inet", &self.0]);
            }
        }
        let guard = TableGuard(table.clone());
        assert!(nft(&["add", "table", "inet", &guard.0]));
        let set = portal_firewall_set_name("guest", false);
        assert!(nft(&[
            "add",
            "set",
            "inet",
            &guard.0,
            &set,
            "{ type ipv4_addr; flags timeout; }"
        ]));
        let expires_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            + 60;
        let grant = usque_gateway_identity::PortalGrant {
            portal_id: "guest".to_owned(),
            client_ip: "192.0.2.10".to_owned(),
            username: "guest".to_owned(),
            expires_at,
        };
        apply_change(&guard.0, PortalGrantChange::Granted(grant));
        let output = std::process::Command::new("nft")
            .args(["list", "set", "inet", &guard.0, &set])
            .output()
            .expect("list nftables grant");
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains("192.0.2.10"));
        apply_change(
            &guard.0,
            PortalGrantChange::Revoked {
                portal_id: "guest".to_owned(),
                client_ip: "192.0.2.10".to_owned(),
            },
        );
        let output = std::process::Command::new("nft")
            .args(["list", "set", "inet", &guard.0, &set])
            .output()
            .expect("list revoked grant");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("192.0.2.10"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn synchronizes_and_revokes_a_real_ipset_grant() {
        if std::env::var("USQUE_TEST_IPSET").as_deref() != Ok("1") {
            return;
        }
        let portal_id = format!("guest{}", std::process::id());
        let set = portal_firewall_set_name(&portal_id, false);
        struct SetGuard(String);
        impl Drop for SetGuard {
            fn drop(&mut self) {
                let _ = ipset(&["destroy", &self.0]);
            }
        }
        let guard = SetGuard(set.clone());
        assert!(ipset(&[
            "create", &guard.0, "hash:ip", "family", "inet", "timeout", "0"
        ]));
        let expires_at = unix_time() + 60;
        let grant = usque_gateway_identity::PortalGrant {
            portal_id: portal_id.clone(),
            client_ip: "192.0.2.10".to_owned(),
            username: "guest".to_owned(),
            expires_at,
        };
        apply_change(
            "unavailable_nftables_table",
            PortalGrantChange::Granted(grant),
        );
        let output = std::process::Command::new("ipset")
            .args(["list", &guard.0])
            .output()
            .expect("list ipset grant");
        assert!(output.status.success());
        assert!(String::from_utf8_lossy(&output.stdout).contains("192.0.2.10"));
        apply_change(
            "unavailable_nftables_table",
            PortalGrantChange::Revoked {
                portal_id,
                client_ip: "192.0.2.10".to_owned(),
            },
        );
        let output = std::process::Command::new("ipset")
            .args(["list", &guard.0])
            .output()
            .expect("list revoked grant");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("192.0.2.10"));
    }
}
