use std::{fs, path::PathBuf};

use serde::Deserialize;
use usque_gateway_core::classification::ApplicationIcon;
use usque_gateway_identity::IdentityStore;

#[derive(Deserialize)]
struct Manifest {
    definition_chunks: Vec<String>,
    application_count: usize,
}

fn main() -> anyhow::Result<()> {
    let root = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/usque-app-sync"));
    let config = std::env::args()
        .nth(2)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/usque-gateway"));
    let manifest_bytes = fs::read(root.join("manifest.json"))?;
    let manifest: Manifest = serde_json::from_slice(&manifest_bytes)?;
    let store = IdentityStore::open(&config)?;
    for name in manifest.definition_chunks {
        let contents = fs::read(root.join(&name))?;
        store.put_object(&name, "cloudflare_application_definitions", &contents)?;
    }
    let icon_bytes = fs::read(root.join("icons.json"))?;
    let icons: Vec<ApplicationIcon> = serde_json::from_slice(&icon_bytes)?;
    store.put_object("icons.json", "cloudflare_application_icons", &icon_bytes)?;
    for icon in &icons {
        let contents = fs::read(root.join("icons").join(format!("{}.svg", icon.slug)))?;
        store.put_object(
            &format!("app-icon-{}.svg", icon.slug),
            "image/svg+xml",
            &contents,
        )?;
    }
    store.refresh_application_catalog()?;
    println!(
        "Imported {} application definitions and {} UXWing SVG icons",
        manifest.application_count,
        icons.len()
    );
    Ok(())
}
