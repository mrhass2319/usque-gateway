use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore, rngs::OsRng};
use redb::{Database, ReadableTable, TableDefinition};
use sha2::{Digest, Sha256};
use usque_gateway_core::{
    Config, FlowEvent,
    classification::{ApplicationDefinition, ApplicationIcon, install_application_catalog},
    config::{SecretRef, ingest_secret},
};
use zeroize::Zeroizing;

use crate::{
    crypto::{SecretCipher, hash_password, validate_username, verify_password},
    model::{
        AuthSession, CaptiveUser, CaptiveUserRecord, MITM_CA_ALGORITHM, MitmBodyKind,
        MitmBodyRecord, MitmCaMaterial, MitmCaMetadata, MitmCleanupReport, MitmFlowPage,
        MitmFlowQuery, MitmFlowRecord, MitmHeader, MitmMessageRecord, MitmPacketMetadata,
        MitmPacketRecord, MitmPayloadVariant, MitmProfileStorageStats, MitmRetentionPolicy,
        MitmSavedResponse, MitmSavedResponseMetadata, MitmStorageStats, MitmWriteResult,
        ObjectMetadata, PortalGrant, PortalGrantChange, PortalGrantRecord, Role, SessionRecord,
        StoredObject, User, UserRecord,
    },
};

const SECRETS: TableDefinition<&str, &[u8]> = TableDefinition::new("secrets");
const USERS: TableDefinition<&str, &[u8]> = TableDefinition::new("users");
const CAPTIVE_USERS: TableDefinition<&str, &[u8]> = TableDefinition::new("captive_users");
const PORTAL_GRANTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("portal_grants");
const SESSIONS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("sessions");
const OBJECTS: TableDefinition<&str, &[u8]> = TableDefinition::new("objects");
const CONFIGURATIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("configurations");
const FLOWS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("flows");
const MITM_CA: TableDefinition<&str, &[u8]> = TableDefinition::new("mitm_ca_v1");
const MITM_FLOWS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("mitm_flows_v1");
const MITM_FLOW_IDS: TableDefinition<&str, &[u8]> = TableDefinition::new("mitm_flow_ids_v1");
const MITM_PROFILE_FLOWS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("mitm_profile_flows_v1");
const MITM_MESSAGES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("mitm_messages_v1");
const MITM_BODIES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("mitm_bodies_v1");
const MITM_PACKETS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("mitm_packets_v1");
const MITM_SAVED_RESPONSES: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("mitm_saved_responses_v1");
const MITM_COUNTERS: TableDefinition<&str, u64> = TableDefinition::new("mitm_counters_v1");
const MITM_PROFILE_COUNTERS: TableDefinition<&str, &[u8]> =
    TableDefinition::new("mitm_profile_counters_v1");
const SESSION_LIFETIME_SECONDS: u64 = 8 * 60 * 60;
const FLOW_RETENTION_SECONDS: u64 = 30 * 24 * 60 * 60;
const MITM_FLOW_KEY_BYTES: usize = 40;
const MITM_CHILD_KEY_BYTES: usize = 40;
const MITM_BODY_KEY_BYTES: usize = 42;
const MITM_MAX_ID_BYTES: usize = 128;
const MITM_MAX_METADATA_BYTES: usize = 64 * 1024;
const MITM_MAX_HEADER_BYTES: usize = 64 * 1024;
const MITM_MAX_PAGE_SIZE: usize = 500;
const MITM_DEFAULT_PAGE_SIZE: usize = 100;
const MITM_MAX_BLOB_METADATA_BYTES: usize = 64 * 1024;
const MITM_MAX_CA_BYTES: usize = 64 * 1024;
type PortalGrantListener = Arc<dyn Fn(PortalGrantChange) + Send + Sync>;

#[derive(Debug, Default)]
pub struct MigrationReport {
    pub secrets_migrated: usize,
    pub objects_migrated: usize,
    pub admin_created: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct StoredConfig {
    revision: u64,
    updated_at: u64,
    config: Config,
}

struct Inner {
    db: Database,
    cipher: SecretCipher,
    dummy_password_hash: String,
    portal_grant_listener: RwLock<Option<PortalGrantListener>>,
}

#[derive(Clone)]
pub struct IdentityStore {
    inner: Arc<Inner>,
}

impl IdentityStore {
    pub fn open(config_directory: &Path) -> anyhow::Result<Arc<Self>> {
        fs::create_dir_all(config_directory)?;
        let key = load_master_key(&config_directory.join("master.key"))?;
        let database_path = config_directory.join("identity.redb");
        let db = Database::create(&database_path)?;
        restrict_file(&database_path)?;
        let write = db.begin_write()?;
        {
            write.open_table(SECRETS)?;
            write.open_table(USERS)?;
            write.open_table(CAPTIVE_USERS)?;
            write.open_table(PORTAL_GRANTS)?;
            write.open_table(SESSIONS)?;
            write.open_table(OBJECTS)?;
            write.open_table(CONFIGURATIONS)?;
            write.open_table(FLOWS)?;
            write.open_table(MITM_CA)?;
            write.open_table(MITM_FLOWS)?;
            write.open_table(MITM_FLOW_IDS)?;
            write.open_table(MITM_PROFILE_FLOWS)?;
            write.open_table(MITM_MESSAGES)?;
            write.open_table(MITM_BODIES)?;
            write.open_table(MITM_PACKETS)?;
            write.open_table(MITM_SAVED_RESPONSES)?;
            write.open_table(MITM_COUNTERS)?;
            write.open_table(MITM_PROFILE_COUNTERS)?;
        }
        write.commit()?;
        let store = Arc::new(Self {
            inner: Arc::new(Inner {
                db,
                cipher: SecretCipher::new(key),
                dummy_password_hash: hash_password("not-the-correct-password")?,
                portal_grant_listener: RwLock::new(None),
            }),
        });
        store.reconcile_mitm_counters()?;
        store.refresh_application_catalog()?;
        Ok(store)
    }

    pub fn refresh_application_catalog(&self) -> anyhow::Result<()> {
        let mut definitions = Vec::new();
        for metadata in self.list_objects()?.into_iter().filter(|metadata| {
            metadata.name.starts_with("definitions-") && metadata.name.ends_with(".json")
        }) {
            let contents = self.object(&metadata.name)?.ok_or_else(|| {
                anyhow::anyhow!("missing application definition chunk {}", metadata.name)
            })?;
            definitions.extend(serde_json::from_slice::<Vec<ApplicationDefinition>>(
                &contents,
            )?);
        }
        let icons = match self.object("icons.json")? {
            Some(contents) => serde_json::from_slice::<Vec<ApplicationIcon>>(&contents)?,
            None => Vec::new(),
        };
        install_application_catalog(&definitions, &icons);
        Ok(())
    }

    pub fn application_icon(&self, slug: &str) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
        if slug.is_empty()
            || slug.len() > 128
            || !slug
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            anyhow::bail!("invalid application icon slug");
        }
        self.object(&format!("app-icon-{slug}.svg"))
    }

    pub fn load_config(&self) -> anyhow::Result<Option<Config>> {
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(CONFIGURATIONS)?;
        let Some(value) = table.get("active")? else {
            return Ok(None);
        };
        let stored: StoredConfig = self.decrypt_record("configuration", "active", value.value())?;
        stored.config.validate()?;
        Ok(Some(stored.config))
    }

    pub fn save_config(&self, config: &Config) -> anyhow::Result<u64> {
        config.validate()?;
        let write = self.inner.db.begin_write()?;
        let revision = {
            let mut table = write.open_table(CONFIGURATIONS)?;
            let revision = match table.get("active")? {
                Some(value) => {
                    self.decrypt_record::<StoredConfig>("configuration", "active", value.value())?
                        .revision
                        + 1
                }
                None => 1,
            };
            let stored = StoredConfig {
                revision,
                updated_at: now(),
                config: config.clone(),
            };
            let encrypted = self.encrypt_record("configuration", "active", &stored)?;
            table.insert("active", encrypted.as_slice())?;
            revision
        };
        write.commit()?;
        Ok(revision)
    }

    pub fn append_flow_events(&self, events: &[FlowEvent]) -> anyhow::Result<usize> {
        let mut records = Vec::with_capacity(events.len());
        for event in events {
            let timestamp = event.timestamp.parse::<u64>().unwrap_or_else(|_| now());
            let key = flow_storage_key(timestamp);
            let encrypted = self.encrypt_record("flow", key, event)?;
            records.push((key, encrypted));
        }
        if records.is_empty() {
            return Ok(0);
        }
        let write = self.inner.db.begin_write()?;
        {
            let mut table = write.open_table(FLOWS)?;
            for (key, encrypted) in &records {
                table.insert(key.as_slice(), encrypted.as_slice())?;
            }
        }
        write.commit()?;
        Ok(records.len())
    }

    pub fn flow_events_since(&self, timestamp: u64) -> anyhow::Result<Vec<FlowEvent>> {
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(FLOWS)?;
        let prefix = timestamp.to_be_bytes();
        let mut events = Vec::new();
        for entry in table.range(prefix.as_slice()..)? {
            let (key, value) = entry?;
            events.push(self.decrypt_record("flow", key.value(), value.value())?);
        }
        Ok(events)
    }

    pub fn purge_expired_flows(&self) -> anyhow::Result<usize> {
        let cutoff = now().saturating_sub(FLOW_RETENTION_SECONDS);
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(FLOWS)?;
        let mut expired = Vec::new();
        for entry in table.iter()? {
            let (key, _) = entry?;
            if flow_timestamp(key.value()) < cutoff {
                expired.push(key.value().to_vec());
            }
        }
        drop(table);
        drop(read);
        if expired.is_empty() {
            return Ok(0);
        }
        let write = self.inner.db.begin_write()?;
        let removed = expired.len();
        {
            let mut table = write.open_table(FLOWS)?;
            for key in expired {
                table.remove(key.as_slice())?;
            }
        }
        write.commit()?;
        Ok(removed)
    }

    pub fn flow_count(&self) -> anyhow::Result<u64> {
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(FLOWS)?;
        Ok(redb::ReadableTableMetadata::len(&table)?)
    }

    pub fn put_secret(&self, name: &str, value: &str) -> anyhow::Result<()> {
        validate_secret(name, value)?;
        let encrypted = self
            .inner
            .cipher
            .encrypt(value.as_bytes(), associated_data("secret", name))?;
        let write = self.inner.db.begin_write()?;
        {
            let mut table = write.open_table(SECRETS)?;
            table.insert(name, encrypted.as_slice())?;
        }
        write.commit()?;
        ingest_secret(name, value)?;
        Ok(())
    }

    pub fn secret(&self, name: &str) -> anyhow::Result<Option<Zeroizing<String>>> {
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(SECRETS)?;
        let Some(value) = table.get(name)? else {
            return Ok(None);
        };
        let plaintext = self
            .inner
            .cipher
            .decrypt(value.value(), associated_data("secret", name))?;
        let value = String::from_utf8(plaintext.to_vec())?;
        Ok(Some(Zeroizing::new(value)))
    }

    pub fn delete_secret(&self, name: &str) -> anyhow::Result<()> {
        let write = self.inner.db.begin_write()?;
        {
            let mut table = write.open_table(SECRETS)?;
            table.remove(name)?;
        }
        write.commit()?;
        Ok(())
    }

    pub fn put_object(&self, name: &str, kind: &str, contents: &[u8]) -> anyhow::Result<()> {
        validate_object(name, kind, contents)?;
        let record = StoredObject {
            kind: kind.to_owned(),
            contents: contents.to_vec(),
            updated_at: now(),
        };
        let encrypted = self.encrypt_record("object", name, &record)?;
        let write = self.inner.db.begin_write()?;
        {
            let mut table = write.open_table(OBJECTS)?;
            table.insert(name, encrypted.as_slice())?;
        }
        write.commit()?;
        Ok(())
    }

    pub fn object(&self, name: &str) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(OBJECTS)?;
        let Some(value) = table.get(name)? else {
            return Ok(None);
        };
        let record: StoredObject = self.decrypt_record("object", name, value.value())?;
        Ok(Some(Zeroizing::new(record.contents)))
    }

    pub fn list_objects(&self) -> anyhow::Result<Vec<ObjectMetadata>> {
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(OBJECTS)?;
        let mut objects = Vec::new();
        for entry in table.iter()? {
            let (name, value) = entry?;
            let record: StoredObject =
                self.decrypt_record("object", name.value(), value.value())?;
            objects.push(ObjectMetadata {
                name: name.value().to_owned(),
                kind: record.kind,
                size: record.contents.len(),
                updated_at: record.updated_at,
            });
        }
        objects.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(objects)
    }

    pub fn delete_object(&self, name: &str) -> anyhow::Result<()> {
        let write = self.inner.db.begin_write()?;
        {
            let mut table = write.open_table(OBJECTS)?;
            table.remove(name)?;
        }
        write.commit()?;
        Ok(())
    }

    pub fn materialize(&self, reference: &Path) -> anyhow::Result<PathBuf> {
        let reference_text = reference.to_string_lossy();
        let Some(name) = reference_text.strip_prefix("object://") else {
            return Ok(reference.to_owned());
        };
        validate_object_name(name)?;
        let contents = self
            .object(name)?
            .ok_or_else(|| anyhow::anyhow!("unknown stored object {name}"))?;
        let directory = PathBuf::from("/run/usque-gateway/objects");
        fs::create_dir_all(&directory)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        }
        let path = directory.join(name);
        let mut options = fs::OpenOptions::new();
        options.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        use std::io::Write;
        let mut file = options.open(&path)?;
        file.write_all(&contents)?;
        file.sync_all()?;
        restrict_file(&path)?;
        Ok(path)
    }

    pub fn export_secrets(&self) -> anyhow::Result<()> {
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(SECRETS)?;
        for entry in table.iter()? {
            let (name, value) = entry?;
            let plaintext = self
                .inner
                .cipher
                .decrypt(value.value(), associated_data("secret", name.value()))?;
            let secret = Zeroizing::new(String::from_utf8(plaintext.to_vec())?);
            ingest_secret(name.value(), secret.as_str())?;
        }
        Ok(())
    }

    pub fn migrate(&self, config_path: &Path, config: &Config) -> anyhow::Result<MigrationReport> {
        let mut report = MigrationReport::default();
        let legacy_path = config_path
            .parent()
            .unwrap_or_else(|| Path::new("/etc/usque-gateway"))
            .join("gateway.env");
        if let Ok(legacy) = fs::read_to_string(legacy_path) {
            for (name, value) in parse_legacy_env(&legacy) {
                if self.secret(&name)?.is_none() {
                    self.put_secret(&name, &value)?;
                    report.secrets_migrated += 1;
                }
            }
        }
        for secret in config_secrets(config) {
            if self.secret(&secret.env)?.is_none() {
                let value = secret.resolve()?;
                self.put_secret(&secret.env, value.as_str())?;
                report.secrets_migrated += 1;
            }
        }
        if self.user_count()? == 0 {
            let password = if let Some(token) = &config.web.bearer_token {
                token.resolve()?
            } else if let Ok(password) = std::env::var("USQUE_INITIAL_ADMIN_PASSWORD") {
                Zeroizing::new(password)
            } else {
                anyhow::bail!(
                    "no administrator exists; set USQUE_INITIAL_ADMIN_PASSWORD for first startup"
                );
            };
            self.create_user("admin", password.as_str(), Role::Admin)?;
            report.admin_created = true;
        }
        report.objects_migrated = self.migrate_objects(config)?;
        self.export_secrets()?;
        Ok(report)
    }

    pub fn create_user(&self, username: &str, password: &str, role: Role) -> anyhow::Result<User> {
        validate_username(username)?;
        let password_hash = hash_password(password)?;
        let timestamp = now();
        let record = UserRecord {
            password_hash,
            role,
            enabled: true,
            created_at: timestamp,
            updated_at: timestamp,
        };
        let encrypted = self.encrypt_record("user", username, &record)?;
        let write = self.inner.db.begin_write()?;
        {
            let mut table = write.open_table(USERS)?;
            if table.get(username)?.is_some() {
                anyhow::bail!("user {username} already exists");
            }
            table.insert(username, encrypted.as_slice())?;
        }
        write.commit()?;
        Ok(record.public(username))
    }

    pub fn update_user(
        &self,
        username: &str,
        role: Option<Role>,
        enabled: Option<bool>,
        password: Option<&str>,
    ) -> anyhow::Result<User> {
        validate_username(username)?;
        let mut record = self
            .user_record(username)?
            .ok_or_else(|| anyhow::anyhow!("unknown user {username}"))?;
        if let Some(role) = role {
            record.role = role;
        }
        if let Some(enabled) = enabled {
            record.enabled = enabled;
        }
        if let Some(password) = password {
            record.password_hash = hash_password(password)?;
        }
        record.updated_at = now();
        let encrypted = self.encrypt_record("user", username, &record)?;
        let write = self.inner.db.begin_write()?;
        {
            let mut table = write.open_table(USERS)?;
            table.insert(username, encrypted.as_slice())?;
        }
        write.commit()?;
        self.invalidate_user_sessions(username)?;
        Ok(record.public(username))
    }

    pub fn delete_user(&self, username: &str) -> anyhow::Result<bool> {
        let write = self.inner.db.begin_write()?;
        let removed = {
            let mut table = write.open_table(USERS)?;
            table.remove(username)?.is_some()
        };
        write.commit()?;
        if removed {
            self.invalidate_user_sessions(username)?;
        }
        Ok(removed)
    }

    pub fn user(&self, username: &str) -> anyhow::Result<Option<User>> {
        Ok(self
            .user_record(username)?
            .map(|record| record.public(username)))
    }

    pub fn list_users(&self) -> anyhow::Result<Vec<User>> {
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(USERS)?;
        let mut users = Vec::new();
        for entry in table.iter()? {
            let (username, value) = entry?;
            let record: UserRecord =
                self.decrypt_record("user", username.value(), value.value())?;
            users.push(record.public(username.value()));
        }
        users.sort_by(|left, right| left.username.cmp(&right.username));
        Ok(users)
    }

    pub fn user_count(&self) -> anyhow::Result<usize> {
        Ok(self.list_users()?.len())
    }

    pub fn admin_count(&self) -> anyhow::Result<usize> {
        Ok(self
            .list_users()?
            .into_iter()
            .filter(|user| user.role == Role::Admin && user.enabled)
            .count())
    }

    pub fn authenticate_web(
        &self,
        username: &str,
        password: &str,
    ) -> anyhow::Result<Option<AuthSession>> {
        let Some(record) = self.user_record(username)? else {
            let _ = verify_password(password, &self.inner.dummy_password_hash);
            return Ok(None);
        };
        if !record.enabled
            || !record.role.can_use_web()
            || !verify_password(password, &record.password_hash)
        {
            return Ok(None);
        }
        Ok(Some(AuthSession {
            username: username.to_owned(),
            role: record.role,
        }))
    }

    pub fn authenticate_proxy(
        &self,
        username: &str,
        password: &str,
        allowed_users: &[String],
    ) -> anyhow::Result<Option<AuthSession>> {
        let Some(record) = self.user_record(username)? else {
            let _ = verify_password(password, &self.inner.dummy_password_hash);
            return Ok(None);
        };
        if !record.enabled
            || !record.role.can_use_proxy()
            || !verify_password(password, &record.password_hash)
            || (!allowed_users.is_empty()
                && !allowed_users.iter().any(|allowed| allowed == username))
        {
            return Ok(None);
        }
        Ok(Some(AuthSession {
            username: username.to_owned(),
            role: record.role,
        }))
    }

    pub fn create_captive_user(
        &self,
        username: &str,
        password: &str,
    ) -> anyhow::Result<CaptiveUser> {
        validate_username(username)?;
        let timestamp = now();
        let record = CaptiveUserRecord {
            password_hash: hash_password(password)?,
            enabled: true,
            created_at: timestamp,
            updated_at: timestamp,
        };
        let encrypted = self.encrypt_record("captive_user", username, &record)?;
        let write = self.inner.db.begin_write()?;
        {
            let mut table = write.open_table(CAPTIVE_USERS)?;
            if table.get(username)?.is_some() {
                anyhow::bail!("captive portal user {username} already exists");
            }
            table.insert(username, encrypted.as_slice())?;
        }
        write.commit()?;
        Ok(record.public(username))
    }

    pub fn update_captive_user(
        &self,
        username: &str,
        enabled: Option<bool>,
        password: Option<&str>,
    ) -> anyhow::Result<CaptiveUser> {
        validate_username(username)?;
        let mut record = self
            .captive_user_record(username)?
            .ok_or_else(|| anyhow::anyhow!("unknown captive portal user {username}"))?;
        if let Some(enabled) = enabled {
            record.enabled = enabled;
        }
        if let Some(password) = password {
            record.password_hash = hash_password(password)?;
        }
        record.updated_at = now();
        let encrypted = self.encrypt_record("captive_user", username, &record)?;
        let write = self.inner.db.begin_write()?;
        {
            write
                .open_table(CAPTIVE_USERS)?
                .insert(username, encrypted.as_slice())?;
        }
        write.commit()?;
        self.revoke_captive_user_grants(username)?;
        Ok(record.public(username))
    }

    pub fn delete_captive_user(&self, username: &str) -> anyhow::Result<bool> {
        let write = self.inner.db.begin_write()?;
        let removed = {
            let mut table = write.open_table(CAPTIVE_USERS)?;
            table.remove(username)?.is_some()
        };
        write.commit()?;
        if removed {
            self.revoke_captive_user_grants(username)?;
        }
        Ok(removed)
    }

    pub fn list_captive_users(&self) -> anyhow::Result<Vec<CaptiveUser>> {
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(CAPTIVE_USERS)?;
        let mut users = Vec::new();
        for entry in table.iter()? {
            let (username, value) = entry?;
            let record: CaptiveUserRecord =
                self.decrypt_record("captive_user", username.value(), value.value())?;
            users.push(record.public(username.value()));
        }
        users.sort_by(|left, right| left.username.cmp(&right.username));
        Ok(users)
    }

    pub fn authenticate_captive_user(
        &self,
        username: &str,
        password: &str,
        allowed_users: &[String],
    ) -> anyhow::Result<Option<CaptiveUser>> {
        let Some(record) = self.captive_user_record(username)? else {
            let _ = verify_password(password, &self.inner.dummy_password_hash);
            return Ok(None);
        };
        if !record.enabled
            || !verify_password(password, &record.password_hash)
            || (!allowed_users.is_empty()
                && !allowed_users.iter().any(|allowed| allowed == username))
        {
            return Ok(None);
        }
        Ok(Some(record.public(username)))
    }

    pub fn set_portal_grant_listener(
        &self,
        listener: impl Fn(PortalGrantChange) + Send + Sync + 'static,
    ) {
        *self
            .inner
            .portal_grant_listener
            .write()
            .unwrap_or_else(|error| error.into_inner()) = Some(Arc::new(listener));
    }

    fn notify_portal_grant(&self, change: PortalGrantChange) {
        let listener = self
            .inner
            .portal_grant_listener
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        if let Some(listener) = listener {
            listener(change);
        }
    }

    pub fn create_portal_grant(
        &self,
        portal_id: &str,
        username: &str,
        client_ip: std::net::IpAddr,
        lifetime_seconds: u64,
    ) -> anyhow::Result<PortalGrant> {
        let record = PortalGrantRecord {
            portal_id: portal_id.to_owned(),
            client_ip: client_ip.to_string(),
            username: username.to_owned(),
            expires_at: now().saturating_add(lifetime_seconds),
        };
        let hash = portal_grant_key(portal_id, client_ip);
        let encrypted = self.encrypt_record("portal_grant", hash, &record)?;
        let write = self.inner.db.begin_write()?;
        {
            write
                .open_table(PORTAL_GRANTS)?
                .insert(hash.as_slice(), encrypted.as_slice())?;
        }
        write.commit()?;
        let grant = PortalGrant {
            portal_id: record.portal_id,
            client_ip: record.client_ip,
            username: record.username,
            expires_at: record.expires_at,
        };
        self.notify_portal_grant(PortalGrantChange::Granted(grant.clone()));
        Ok(grant)
    }

    pub fn portal_authorized(
        &self,
        portal_id: &str,
        client_ip: std::net::IpAddr,
        allowed_users: &[String],
    ) -> anyhow::Result<Option<PortalGrant>> {
        let hash = portal_grant_key(portal_id, client_ip);
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(PORTAL_GRANTS)?;
        let record = match table.get(hash.as_slice())? {
            Some(value) => {
                self.decrypt_record::<PortalGrantRecord>("portal_grant", hash, value.value())?
            }
            None => return Ok(None),
        };
        drop(table);
        drop(read);
        if record.expires_at <= now()
            || record.portal_id != portal_id
            || record.client_ip != client_ip.to_string()
        {
            self.revoke_portal_grant(portal_id, client_ip)?;
            return Ok(None);
        }
        let Some(user) = self.captive_user_record(&record.username)? else {
            self.revoke_portal_grant(portal_id, client_ip)?;
            return Ok(None);
        };
        if !user.enabled
            || (!allowed_users.is_empty()
                && !allowed_users
                    .iter()
                    .any(|allowed| allowed == &record.username))
        {
            return Ok(None);
        }
        Ok(Some(PortalGrant {
            portal_id: record.portal_id,
            client_ip: record.client_ip,
            username: record.username,
            expires_at: record.expires_at,
        }))
    }

    pub fn list_portal_grants(&self) -> anyhow::Result<Vec<PortalGrant>> {
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(PORTAL_GRANTS)?;
        let timestamp = now();
        let mut grants = Vec::new();
        for entry in table.iter()? {
            let (hash, value) = entry?;
            let record: PortalGrantRecord =
                self.decrypt_record("portal_grant", hash.value(), value.value())?;
            if record.expires_at > timestamp {
                grants.push(PortalGrant {
                    portal_id: record.portal_id,
                    client_ip: record.client_ip,
                    username: record.username,
                    expires_at: record.expires_at,
                });
            }
        }
        grants.sort_by(|left, right| {
            left.portal_id
                .cmp(&right.portal_id)
                .then_with(|| left.client_ip.cmp(&right.client_ip))
        });
        Ok(grants)
    }

    pub fn revoke_portal_grant(
        &self,
        portal_id: &str,
        client_ip: std::net::IpAddr,
    ) -> anyhow::Result<bool> {
        let hash = portal_grant_key(portal_id, client_ip);
        let write = self.inner.db.begin_write()?;
        let removed = {
            let mut table = write.open_table(PORTAL_GRANTS)?;
            table.remove(hash.as_slice())?.is_some()
        };
        write.commit()?;
        if removed {
            self.notify_portal_grant(PortalGrantChange::Revoked {
                portal_id: portal_id.to_owned(),
                client_ip: client_ip.to_string(),
            });
        }
        Ok(removed)
    }

    fn revoke_captive_user_grants(&self, username: &str) -> anyhow::Result<()> {
        self.revoke_matching_portal_grants(Some(username))
    }

    pub fn clear_portal_grants(&self) -> anyhow::Result<()> {
        self.revoke_matching_portal_grants(None)
    }

    fn revoke_matching_portal_grants(&self, username: Option<&str>) -> anyhow::Result<()> {
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(PORTAL_GRANTS)?;
        let mut revoked = Vec::new();
        for entry in table.iter()? {
            let (hash, value) = entry?;
            let record: PortalGrantRecord =
                self.decrypt_record("portal_grant", hash.value(), value.value())?;
            if username.is_none_or(|username| record.username == username) {
                revoked.push((hash.value().to_vec(), record));
            }
        }
        drop(table);
        drop(read);
        if !revoked.is_empty() {
            let write = self.inner.db.begin_write()?;
            {
                let mut table = write.open_table(PORTAL_GRANTS)?;
                for (hash, _) in &revoked {
                    table.remove(hash.as_slice())?;
                }
            }
            write.commit()?;
            for (_, record) in revoked {
                self.notify_portal_grant(PortalGrantChange::Revoked {
                    portal_id: record.portal_id,
                    client_ip: record.client_ip,
                });
            }
        }
        Ok(())
    }

    fn captive_user_record(&self, username: &str) -> anyhow::Result<Option<CaptiveUserRecord>> {
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(CAPTIVE_USERS)?;
        let Some(value) = table.get(username)? else {
            return Ok(None);
        };
        self.decrypt_record("captive_user", username, value.value())
            .map(Some)
    }

    pub fn create_session(&self, username: &str) -> anyhow::Result<String> {
        let mut token = [0_u8; 32];
        OsRng.fill_bytes(&mut token);
        let token = URL_SAFE_NO_PAD.encode(token);
        let record = SessionRecord {
            username: username.to_owned(),
            expires_at: now().saturating_add(SESSION_LIFETIME_SECONDS),
        };
        let hash = token_hash(&token);
        let encrypted = self.encrypt_record("session", hash, &record)?;
        let write = self.inner.db.begin_write()?;
        {
            let mut table = write.open_table(SESSIONS)?;
            table.insert(hash.as_slice(), encrypted.as_slice())?;
        }
        write.commit()?;
        Ok(token)
    }

    pub fn session(&self, token: &str) -> anyhow::Result<Option<AuthSession>> {
        if token.len() < 32 || token.len() > 128 {
            return Ok(None);
        }
        let hash = token_hash(token);
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(SESSIONS)?;
        let Some(value) = table.get(hash.as_slice())? else {
            return Ok(None);
        };
        let record: SessionRecord = self.decrypt_record("session", hash, value.value())?;
        drop(table);
        drop(read);
        if record.expires_at <= now() {
            self.delete_session(token)?;
            return Ok(None);
        }
        let Some(user) = self.user(&record.username)? else {
            self.delete_session(token)?;
            return Ok(None);
        };
        if !user.enabled || !user.role.can_use_web() {
            self.delete_session(token)?;
            return Ok(None);
        }
        Ok(Some(AuthSession {
            username: user.username,
            role: user.role,
        }))
    }

    pub fn delete_session(&self, token: &str) -> anyhow::Result<()> {
        let hash = token_hash(token);
        let write = self.inner.db.begin_write()?;
        {
            let mut table = write.open_table(SESSIONS)?;
            table.remove(hash.as_slice())?;
        }
        write.commit()?;
        Ok(())
    }

    fn invalidate_user_sessions(&self, username: &str) -> anyhow::Result<()> {
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(SESSIONS)?;
        let mut expired = Vec::new();
        for entry in table.iter()? {
            let (hash, value) = entry?;
            let record: SessionRecord =
                self.decrypt_record("session", hash.value(), value.value())?;
            if record.username == username || record.expires_at <= now() {
                expired.push(hash.value().to_vec());
            }
        }
        drop(table);
        drop(read);
        if !expired.is_empty() {
            let write = self.inner.db.begin_write()?;
            {
                let mut table = write.open_table(SESSIONS)?;
                for hash in expired {
                    table.remove(hash.as_slice())?;
                }
            }
            write.commit()?;
        }
        Ok(())
    }

    fn user_record(&self, username: &str) -> anyhow::Result<Option<UserRecord>> {
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(USERS)?;
        let Some(value) = table.get(username)? else {
            return Ok(None);
        };
        self.decrypt_record("user", username, value.value())
            .map(Some)
    }

    fn encrypt_record<T: serde::Serialize>(
        &self,
        kind: &str,
        key: impl AsRef<[u8]>,
        record: &T,
    ) -> anyhow::Result<Vec<u8>> {
        let plaintext = serde_json::to_vec(record)?;
        self.inner
            .cipher
            .encrypt(&plaintext, associated_data(kind, key))
    }

    fn decrypt_record<T: serde::de::DeserializeOwned>(
        &self,
        kind: &str,
        key: impl AsRef<[u8]>,
        value: &[u8],
    ) -> anyhow::Result<T> {
        let plaintext = self
            .inner
            .cipher
            .decrypt(value, associated_data(kind, key))?;
        Ok(serde_json::from_slice(&plaintext)?)
    }
}

impl IdentityStore {
    pub fn put_mitm_ca(
        &self,
        certificate_der: &[u8],
        private_key_pkcs8: &[u8],
        not_before: u64,
        not_after: u64,
        algorithm: &str,
    ) -> anyhow::Result<MitmCaMetadata> {
        if certificate_der.is_empty()
            || private_key_pkcs8.is_empty()
            || certificate_der.len() > MITM_MAX_CA_BYTES
            || private_key_pkcs8.len() > MITM_MAX_CA_BYTES
            || not_after <= not_before
            || algorithm != MITM_CA_ALGORITHM
        {
            anyhow::bail!("invalid MITM CA material or metadata");
        }
        let write = self.inner.db.begin_write()?;
        let metadata = {
            let mut table = write.open_table(MITM_CA)?;
            let generation = match table.get("active")? {
                Some(value) => self
                    .decrypt_mitm_ca(value.value())?
                    .0
                    .generation
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("MITM CA generation overflow"))?,
                None => 1,
            };
            let metadata = MitmCaMetadata {
                generation,
                algorithm: algorithm.to_owned(),
                certificate_sha256: hex_encode(&Sha256::digest(certificate_der)),
                not_before,
                not_after,
                created_at: now(),
            };
            let encoded = self.encrypt_mitm_ca(&metadata, certificate_der, private_key_pkcs8)?;
            table.insert("active", encoded.as_slice())?;
            metadata
        };
        write.commit()?;
        Ok(metadata)
    }

    pub fn restore_mitm_ca(&self, snapshot: &MitmCaMaterial) -> anyhow::Result<()> {
        let metadata = &snapshot.metadata;
        if snapshot.certificate_der.is_empty()
            || snapshot.private_key_pkcs8.is_empty()
            || snapshot.certificate_der.len() > MITM_MAX_CA_BYTES
            || snapshot.private_key_pkcs8.len() > MITM_MAX_CA_BYTES
            || metadata.generation == 0
            || metadata.not_after <= metadata.not_before
            || metadata.algorithm != MITM_CA_ALGORITHM
            || metadata.certificate_sha256 != hex_encode(&Sha256::digest(&snapshot.certificate_der))
        {
            anyhow::bail!("invalid MITM CA snapshot");
        }
        let encoded = self.encrypt_mitm_ca(
            metadata,
            &snapshot.certificate_der,
            &snapshot.private_key_pkcs8,
        )?;
        let write = self.inner.db.begin_write()?;
        write
            .open_table(MITM_CA)?
            .insert("active", encoded.as_slice())?;
        write.commit()?;
        Ok(())
    }

    pub fn mitm_ca_metadata(&self) -> anyhow::Result<Option<MitmCaMetadata>> {
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(MITM_CA)?;
        let Some(value) = table.get("active")? else {
            return Ok(None);
        };
        Ok(Some(self.decrypt_mitm_ca(value.value())?.0))
    }

    pub fn mitm_ca_certificate(&self) -> anyhow::Result<Option<Vec<u8>>> {
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(MITM_CA)?;
        let Some(value) = table.get("active")? else {
            return Ok(None);
        };
        let (_, certificate, _) = self.decrypt_mitm_ca(value.value())?;
        Ok(Some(certificate))
    }

    pub fn mitm_ca_material(&self) -> anyhow::Result<Option<MitmCaMaterial>> {
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(MITM_CA)?;
        let Some(value) = table.get("active")? else {
            return Ok(None);
        };
        let (metadata, certificate_der, private_key_pkcs8) = self.decrypt_mitm_ca(value.value())?;
        Ok(Some(MitmCaMaterial {
            metadata,
            certificate_der,
            private_key_pkcs8,
        }))
    }

    pub fn put_mitm_flow(
        &self,
        flow: &MitmFlowRecord,
        retention: &MitmRetentionPolicy,
    ) -> anyhow::Result<MitmWriteResult> {
        self.put_mitm_flow_with_scope(flow, retention, None)
    }

    pub fn put_mitm_flow_scoped(
        &self,
        flow: &MitmFlowRecord,
        global_retention: &MitmRetentionPolicy,
        profile_retention: &MitmRetentionPolicy,
    ) -> anyhow::Result<MitmWriteResult> {
        self.put_mitm_flow_with_scope(flow, global_retention, Some(profile_retention))
    }

    fn put_mitm_flow_with_scope(
        &self,
        flow: &MitmFlowRecord,
        global_retention: &MitmRetentionPolicy,
        profile_retention: Option<&MitmRetentionPolicy>,
    ) -> anyhow::Result<MitmWriteResult> {
        validate_mitm_retention(global_retention)?;
        if let Some(retention) = profile_retention {
            validate_mitm_retention(retention)?;
        }
        validate_mitm_flow(flow)?;
        let write = self.inner.db.begin_write()?;
        let timestamp = now();
        if mitm_capture_disabled(global_retention)
            || profile_retention.is_some_and(mitm_capture_disabled)
        {
            let cleanup = self.enforce_mitm_retention_scopes(
                &write,
                &flow.profile_id,
                global_retention,
                profile_retention,
                timestamp,
            )?;
            write.commit()?;
            return Ok(MitmWriteResult {
                stored: false,
                cleanup,
            });
        }
        let key = {
            let ids = write.open_table(MITM_FLOW_IDS)?;
            match ids.get(flow.id.as_str())? {
                Some(value) => value.value().to_vec(),
                None => mitm_flow_storage_key(flow.started_at, &flow.id).to_vec(),
            }
        };
        {
            let mut table = write.open_table(MITM_FLOWS)?;
            let new_count = if let Some(value) = table.get(key.as_slice())? {
                let previous: MitmFlowRecord =
                    self.decrypt_record("mitm-flow:v1", &key, value.value())?;
                if previous.started_at != flow.started_at || previous.profile_id != flow.profile_id
                {
                    anyhow::bail!("MITM flow ID, profile, and start time are immutable");
                }
                apply_storage_delta(
                    &write,
                    &previous.profile_id,
                    CounterDelta::capture(0, -encrypted_len(value.value())?),
                )?;
                0
            } else {
                1
            };
            let encrypted = self.encrypt_record("mitm-flow:v1", &key, flow)?;
            table.insert(key.as_slice(), encrypted.as_slice())?;
            apply_storage_delta(
                &write,
                &flow.profile_id,
                CounterDelta::capture(new_count, encrypted_len(&encrypted)?),
            )?;
        }
        {
            let mut ids = write.open_table(MITM_FLOW_IDS)?;
            ids.insert(flow.id.as_str(), key.as_slice())?;
        }
        {
            let index_key = mitm_profile_flow_index_key(&flow.profile_id, &key);
            write
                .open_table(MITM_PROFILE_FLOWS)?
                .insert(index_key.as_slice(), [].as_slice())?;
        }
        let cleanup = self.enforce_mitm_retention_scopes(
            &write,
            &flow.profile_id,
            global_retention,
            profile_retention,
            timestamp,
        )?;
        let stored = write.open_table(MITM_FLOWS)?.get(key.as_slice())?.is_some();
        write.commit()?;
        Ok(MitmWriteResult { stored, cleanup })
    }

    pub fn mitm_flow(&self, id: &str) -> anyhow::Result<Option<MitmFlowRecord>> {
        validate_mitm_id(id)?;
        let read = self.inner.db.begin_read()?;
        let ids = read.open_table(MITM_FLOW_IDS)?;
        let Some(key) = ids.get(id)? else {
            return Ok(None);
        };
        let table = read.open_table(MITM_FLOWS)?;
        let Some(value) = table.get(key.value())? else {
            return Ok(None);
        };
        self.decrypt_record("mitm-flow:v1", key.value(), value.value())
            .map(Some)
    }

    pub fn list_mitm_flows(&self, query: &MitmFlowQuery) -> anyhow::Result<MitmFlowPage> {
        validate_mitm_query(query)?;
        let limit = query
            .limit
            .unwrap_or(MITM_DEFAULT_PAGE_SIZE)
            .min(MITM_MAX_PAGE_SIZE);
        let cursor = query
            .cursor
            .as_deref()
            .map(decode_mitm_cursor)
            .transpose()?;
        let upper = match &cursor {
            Some(cursor) => mitm_flow_storage_key(cursor.started_at, &cursor.id).to_vec(),
            None => vec![u8::MAX; MITM_FLOW_KEY_BYTES],
        };
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(MITM_FLOWS)?;
        let mut flows = Vec::with_capacity(limit);
        let mut next_cursor = None;
        for entry in table.range(..=upper.as_slice())?.rev() {
            let (key, value) = entry?;
            if cursor.as_ref().is_some_and(|cursor| {
                key.value() == mitm_flow_storage_key(cursor.started_at, &cursor.id)
            }) {
                continue;
            }
            let timestamp = mitm_flow_timestamp(key.value());
            if query.started_after.is_some_and(|start| timestamp <= start)
                || query.started_before.is_some_and(|end| timestamp >= end)
            {
                continue;
            }
            let flow: MitmFlowRecord =
                self.decrypt_record("mitm-flow:v1", key.value(), value.value())?;
            if !mitm_flow_matches(&flow, query) {
                continue;
            }
            if flows.len() == limit {
                next_cursor = flows.last().map(encode_mitm_cursor).transpose()?;
                break;
            }
            flows.push(flow);
        }
        Ok(MitmFlowPage { flows, next_cursor })
    }

    pub fn put_mitm_message(
        &self,
        message: &MitmMessageRecord,
        retention: &MitmRetentionPolicy,
    ) -> anyhow::Result<MitmWriteResult> {
        self.put_mitm_message_with_scope(message, retention, None)
    }

    pub fn put_mitm_message_scoped(
        &self,
        message: &MitmMessageRecord,
        global_retention: &MitmRetentionPolicy,
        profile_retention: &MitmRetentionPolicy,
    ) -> anyhow::Result<MitmWriteResult> {
        self.put_mitm_message_with_scope(message, global_retention, Some(profile_retention))
    }

    fn put_mitm_message_with_scope(
        &self,
        message: &MitmMessageRecord,
        global_retention: &MitmRetentionPolicy,
        profile_retention: Option<&MitmRetentionPolicy>,
    ) -> anyhow::Result<MitmWriteResult> {
        validate_mitm_retention(global_retention)?;
        if let Some(retention) = profile_retention {
            validate_mitm_retention(retention)?;
        }
        validate_mitm_message(message)?;
        let write = self.inner.db.begin_write()?;
        let profile = self.require_mitm_flow_profile(&write, &message.flow_id)?;
        let timestamp = now();
        if mitm_capture_disabled(global_retention)
            || global_retention.max_messages == 0
            || profile_retention.is_some_and(|retention| {
                mitm_capture_disabled(retention) || retention.max_messages == 0
            })
        {
            let cleanup = self.enforce_mitm_retention_scopes(
                &write,
                &profile,
                global_retention,
                profile_retention,
                timestamp,
            )?;
            write.commit()?;
            return Ok(MitmWriteResult {
                stored: false,
                cleanup,
            });
        }
        let key = mitm_child_storage_key(&message.flow_id, message.sequence);
        {
            let mut table = write.open_table(MITM_MESSAGES)?;
            if let Some(value) = table.get(key.as_slice())? {
                apply_storage_delta(
                    &write,
                    &profile,
                    CounterDelta::messages(0, -encrypted_len(value.value())?),
                )?;
            } else {
                apply_storage_delta(&write, &profile, CounterDelta::messages(1, 0))?;
            }
            let encrypted = self.encrypt_record("mitm-message:v1", key, message)?;
            table.insert(key.as_slice(), encrypted.as_slice())?;
            apply_storage_delta(
                &write,
                &profile,
                CounterDelta::messages(0, encrypted_len(&encrypted)?),
            )?;
        }
        let cleanup = self.enforce_mitm_retention_scopes(
            &write,
            &profile,
            global_retention,
            profile_retention,
            timestamp,
        )?;
        let stored = write
            .open_table(MITM_MESSAGES)?
            .get(key.as_slice())?
            .is_some();
        write.commit()?;
        Ok(MitmWriteResult { stored, cleanup })
    }

    pub fn mitm_messages(
        &self,
        flow_id: &str,
        after_sequence: Option<u64>,
        limit: usize,
    ) -> anyhow::Result<Vec<MitmMessageRecord>> {
        validate_mitm_id(flow_id)?;
        if limit == 0 || limit > MITM_MAX_PAGE_SIZE {
            anyhow::bail!("MITM message limit must contain 1-500 records");
        }
        let start = mitm_child_storage_key(flow_id, after_sequence.unwrap_or(0));
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(MITM_MESSAGES)?;
        let mut messages = Vec::with_capacity(limit);
        for entry in table.range(start.as_slice()..)? {
            let (key, value) = entry?;
            if !key.value().starts_with(&mitm_flow_hash(flow_id))
                || after_sequence
                    .is_some_and(|sequence| mitm_child_sequence(key.value()) <= sequence)
            {
                if !key.value().starts_with(&mitm_flow_hash(flow_id)) {
                    break;
                }
                continue;
            }
            messages.push(self.decrypt_record("mitm-message:v1", key.value(), value.value())?);
            if messages.len() == limit {
                break;
            }
        }
        Ok(messages)
    }

    pub fn put_mitm_body(
        &self,
        body: &MitmBodyRecord,
        max_bytes: usize,
        retention: &MitmRetentionPolicy,
    ) -> anyhow::Result<MitmWriteResult> {
        self.put_mitm_body_with_scope(body, max_bytes, retention, None)
    }

    pub fn put_mitm_body_scoped(
        &self,
        body: &MitmBodyRecord,
        max_bytes: usize,
        global_retention: &MitmRetentionPolicy,
        profile_retention: &MitmRetentionPolicy,
    ) -> anyhow::Result<MitmWriteResult> {
        self.put_mitm_body_with_scope(body, max_bytes, global_retention, Some(profile_retention))
    }

    fn put_mitm_body_with_scope(
        &self,
        body: &MitmBodyRecord,
        max_bytes: usize,
        global_retention: &MitmRetentionPolicy,
        profile_retention: Option<&MitmRetentionPolicy>,
    ) -> anyhow::Result<MitmWriteResult> {
        validate_mitm_retention(global_retention)?;
        if let Some(retention) = profile_retention {
            validate_mitm_retention(retention)?;
        }
        if max_bytes > 16 * 1024 * 1024 {
            anyhow::bail!("MITM body limit exceeds 16777216 bytes");
        }
        validate_mitm_body(body)?;
        let write = self.inner.db.begin_write()?;
        let profile = self.require_mitm_flow_profile(&write, &body.flow_id)?;
        let timestamp = now();
        if max_bytes == 0
            || mitm_capture_disabled(global_retention)
            || profile_retention.is_some_and(mitm_capture_disabled)
        {
            let cleanup = self.enforce_mitm_retention_scopes(
                &write,
                &profile,
                global_retention,
                profile_retention,
                timestamp,
            )?;
            write.commit()?;
            return Ok(MitmWriteResult {
                stored: false,
                cleanup,
            });
        }
        let mut stored_body = body.clone();
        let original_len = body.data.len();
        stored_body.original_len = body.original_len.max(original_len as u64);
        if stored_body.data.len() > max_bytes {
            stored_body.data.truncate(max_bytes);
            stored_body.truncated = true;
        }
        let key = mitm_body_storage_key(&body.flow_id, body.sequence, body.kind, body.variant);
        {
            let mut table = write.open_table(MITM_BODIES)?;
            if let Some(value) = table.get(key.as_slice())? {
                apply_storage_delta(
                    &write,
                    &profile,
                    CounterDelta::bodies(0, -encrypted_len(value.value())?),
                )?;
            } else {
                apply_storage_delta(&write, &profile, CounterDelta::bodies(1, 0))?;
            }
            let encrypted =
                self.encrypt_blob("mitm-body:v1", key, &stored_body, &stored_body.data)?;
            table.insert(key.as_slice(), encrypted.as_slice())?;
            apply_storage_delta(
                &write,
                &profile,
                CounterDelta::bodies(0, encrypted_len(&encrypted)?),
            )?;
        }
        let cleanup = self.enforce_mitm_retention_scopes(
            &write,
            &profile,
            global_retention,
            profile_retention,
            timestamp,
        )?;
        let stored = write
            .open_table(MITM_BODIES)?
            .get(key.as_slice())?
            .is_some();
        write.commit()?;
        Ok(MitmWriteResult { stored, cleanup })
    }

    pub fn mitm_body(
        &self,
        flow_id: &str,
        sequence: u64,
        kind: MitmBodyKind,
        variant: MitmPayloadVariant,
    ) -> anyhow::Result<Option<MitmBodyRecord>> {
        validate_mitm_id(flow_id)?;
        let key = mitm_body_storage_key(flow_id, sequence, kind, variant);
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(MITM_BODIES)?;
        let Some(value) = table.get(key.as_slice())? else {
            return Ok(None);
        };
        let (mut body, data) =
            self.decrypt_blob::<MitmBodyRecord>("mitm-body:v1", key, value.value())?;
        body.data = data.to_vec();
        Ok(Some(body))
    }

    pub fn put_mitm_packet(
        &self,
        packet: &MitmPacketRecord,
        max_bytes: usize,
        retention: &MitmRetentionPolicy,
    ) -> anyhow::Result<MitmWriteResult> {
        self.put_mitm_packet_with_scope(packet, max_bytes, retention, None)
    }

    pub fn put_mitm_packet_scoped(
        &self,
        packet: &MitmPacketRecord,
        max_bytes: usize,
        global_retention: &MitmRetentionPolicy,
        profile_retention: &MitmRetentionPolicy,
    ) -> anyhow::Result<MitmWriteResult> {
        self.put_mitm_packet_with_scope(
            packet,
            max_bytes,
            global_retention,
            Some(profile_retention),
        )
    }

    fn put_mitm_packet_with_scope(
        &self,
        packet: &MitmPacketRecord,
        max_bytes: usize,
        global_retention: &MitmRetentionPolicy,
        profile_retention: Option<&MitmRetentionPolicy>,
    ) -> anyhow::Result<MitmWriteResult> {
        validate_mitm_retention(global_retention)?;
        if let Some(retention) = profile_retention {
            validate_mitm_retention(retention)?;
        }
        if max_bytes > 1024 * 1024 {
            anyhow::bail!("MITM packet limit exceeds 1048576 bytes");
        }
        validate_mitm_packet(packet)?;
        let write = self.inner.db.begin_write()?;
        let profile = self.require_mitm_flow_profile(&write, &packet.flow_id)?;
        let timestamp = now();
        if max_bytes == 0
            || mitm_capture_disabled(global_retention)
            || global_retention.max_packets == 0
            || profile_retention.is_some_and(|retention| {
                mitm_capture_disabled(retention) || retention.max_packets == 0
            })
        {
            let cleanup = self.enforce_mitm_retention_scopes(
                &write,
                &profile,
                global_retention,
                profile_retention,
                timestamp,
            )?;
            write.commit()?;
            return Ok(MitmWriteResult {
                stored: false,
                cleanup,
            });
        }
        let mut stored_packet = packet.clone();
        let original_len = packet.data.len();
        stored_packet.original_len = packet.original_len.max(original_len as u64);
        if stored_packet.data.len() > max_bytes {
            stored_packet.data.truncate(max_bytes);
            stored_packet.truncated = true;
        }
        let key = mitm_child_storage_key(&packet.flow_id, packet.sequence);
        {
            let mut table = write.open_table(MITM_PACKETS)?;
            if let Some(value) = table.get(key.as_slice())? {
                apply_storage_delta(
                    &write,
                    &profile,
                    CounterDelta::packets(0, -encrypted_len(value.value())?),
                )?;
            } else {
                apply_storage_delta(&write, &profile, CounterDelta::packets(1, 0))?;
            }
            let encrypted =
                self.encrypt_blob("mitm-packet:v1", key, &stored_packet, &stored_packet.data)?;
            table.insert(key.as_slice(), encrypted.as_slice())?;
            apply_storage_delta(
                &write,
                &profile,
                CounterDelta::packets(0, encrypted_len(&encrypted)?),
            )?;
        }
        let cleanup = self.enforce_mitm_retention_scopes(
            &write,
            &profile,
            global_retention,
            profile_retention,
            timestamp,
        )?;
        let stored = write
            .open_table(MITM_PACKETS)?
            .get(key.as_slice())?
            .is_some();
        write.commit()?;
        Ok(MitmWriteResult { stored, cleanup })
    }

    pub fn mitm_packets(
        &self,
        flow_id: &str,
        after_sequence: Option<u64>,
        limit: usize,
    ) -> anyhow::Result<Vec<MitmPacketMetadata>> {
        validate_mitm_id(flow_id)?;
        if limit == 0 || limit > MITM_MAX_PAGE_SIZE {
            anyhow::bail!("MITM packet limit must contain 1-500 records");
        }
        let start = mitm_child_storage_key(flow_id, after_sequence.unwrap_or(0));
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(MITM_PACKETS)?;
        let mut packets = Vec::with_capacity(limit);
        for entry in table.range(start.as_slice()..)? {
            let (key, value) = entry?;
            if !key.value().starts_with(&mitm_flow_hash(flow_id)) {
                break;
            }
            if after_sequence.is_some_and(|sequence| mitm_child_sequence(key.value()) <= sequence) {
                continue;
            }
            let (packet, data) = self.decrypt_blob::<MitmPacketRecord>(
                "mitm-packet:v1",
                key.value(),
                value.value(),
            )?;
            packets.push(MitmPacketMetadata {
                flow_id: packet.flow_id,
                sequence: packet.sequence,
                timestamp: packet.timestamp,
                direction: packet.direction,
                source: packet.source,
                destination: packet.destination,
                protocol: packet.protocol,
                tcp_flags: packet.tcp_flags,
                tcp_sequence: packet.tcp_sequence,
                original_len: packet.original_len,
                captured_len: data.len() as u64,
                truncated: packet.truncated,
            });
            if packets.len() == limit {
                break;
            }
        }
        Ok(packets)
    }

    pub fn mitm_packet(
        &self,
        flow_id: &str,
        sequence: u64,
    ) -> anyhow::Result<Option<MitmPacketRecord>> {
        validate_mitm_id(flow_id)?;
        let key = mitm_child_storage_key(flow_id, sequence);
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(MITM_PACKETS)?;
        let Some(value) = table.get(key.as_slice())? else {
            return Ok(None);
        };
        let (mut packet, data) =
            self.decrypt_blob::<MitmPacketRecord>("mitm-packet:v1", key, value.value())?;
        packet.data = data.to_vec();
        Ok(Some(packet))
    }

    pub fn put_mitm_saved_response(
        &self,
        response: &MitmSavedResponse,
        max_body_bytes: usize,
        retention: &MitmRetentionPolicy,
    ) -> anyhow::Result<MitmWriteResult> {
        validate_mitm_retention(retention)?;
        validate_mitm_saved_response(response)?;
        if max_body_bytes > 16 * 1024 * 1024 {
            anyhow::bail!("saved-response body limit exceeds 16777216 bytes");
        }
        if response.body.len() > max_body_bytes {
            anyhow::bail!("saved-response body exceeds the configured limit");
        }
        if retention.max_saved_responses == 0
            || retention.max_saved_response_bytes == 0
            || max_body_bytes == 0 && !response.body.is_empty()
        {
            anyhow::bail!("saved-response persistence is disabled");
        }
        let write = self.inner.db.begin_write()?;
        let key = mitm_flow_hash(&response.id);
        let mut stored = response.clone();
        stored.updated_at = now();
        let previous = {
            let table = write.open_table(MITM_SAVED_RESPONSES)?;
            match table.get(key.as_slice())? {
                Some(value) => {
                    let (previous, _) = self.decrypt_blob::<MitmSavedResponse>(
                        "mitm-saved-response:v1",
                        key,
                        value.value(),
                    )?;
                    Some((previous, encrypted_len(value.value())? as u64))
                }
                None => None,
            }
        };
        if let Some((previous, _)) = &previous {
            stored.created_at = previous.created_at;
        } else if stored.created_at == 0 {
            stored.created_at = stored.updated_at;
        }
        let encrypted = self.encrypt_blob("mitm-saved-response:v1", key, &stored, &stored.body)?;
        let stats = write_mitm_storage_stats(&write)?;
        let previous_count = u64::from(previous.is_some());
        let previous_bytes = previous.as_ref().map_or(0, |(_, bytes)| *bytes);
        let projected_count = stats
            .saved_responses
            .checked_sub(previous_count)
            .and_then(|count| count.checked_add(1))
            .ok_or_else(|| anyhow::anyhow!("saved-response counter overflow"))?;
        let projected_bytes = stats
            .saved_response_bytes
            .checked_sub(previous_bytes)
            .and_then(|bytes| bytes.checked_add(encrypted.len() as u64))
            .ok_or_else(|| anyhow::anyhow!("saved-response byte counter overflow"))?;
        if projected_count > retention.max_saved_responses
            || projected_bytes > retention.max_saved_response_bytes
        {
            anyhow::bail!("saved-response quota exceeded; explicit deletion is required");
        }
        let new_count = if let Some((previous, previous_bytes)) = &previous {
            let count = -i128::from(previous.profile_id != stored.profile_id);
            apply_storage_delta(
                &write,
                &previous.profile_id,
                CounterDelta::saved(count, -i128::from(*previous_bytes)),
            )?;
            -count
        } else {
            1
        };
        write
            .open_table(MITM_SAVED_RESPONSES)?
            .insert(key.as_slice(), encrypted.as_slice())?;
        apply_storage_delta(
            &write,
            &stored.profile_id,
            CounterDelta::saved(new_count, encrypted_len(&encrypted)?),
        )?;
        write.commit()?;
        Ok(MitmWriteResult {
            stored: true,
            cleanup: MitmCleanupReport::default(),
        })
    }

    pub fn mitm_saved_response(&self, id: &str) -> anyhow::Result<Option<MitmSavedResponse>> {
        validate_mitm_id(id)?;
        let key = mitm_flow_hash(id);
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(MITM_SAVED_RESPONSES)?;
        let Some(value) = table.get(key.as_slice())? else {
            return Ok(None);
        };
        let (mut response, body) =
            self.decrypt_blob::<MitmSavedResponse>("mitm-saved-response:v1", key, value.value())?;
        response.body = body.to_vec();
        Ok(Some(response))
    }

    pub fn list_mitm_saved_responses(
        &self,
        profile_id: Option<&str>,
    ) -> anyhow::Result<Vec<MitmSavedResponseMetadata>> {
        if let Some(profile_id) = profile_id {
            validate_mitm_id(profile_id)?;
        }
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(MITM_SAVED_RESPONSES)?;
        let mut responses = Vec::new();
        for entry in table.iter()? {
            let (key, value) = entry?;
            let (response, body) = self.decrypt_blob::<MitmSavedResponse>(
                "mitm-saved-response:v1",
                key.value(),
                value.value(),
            )?;
            if profile_id.is_none_or(|profile_id| response.profile_id == profile_id) {
                responses.push(mitm_saved_response_metadata(&response, body.len() as u64));
            }
        }
        responses.sort_by(|left, right| {
            right
                .created_at
                .cmp(&left.created_at)
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(responses)
    }

    pub fn delete_mitm_saved_response(&self, id: &str) -> anyhow::Result<bool> {
        validate_mitm_id(id)?;
        let write = self.inner.db.begin_write()?;
        let key = mitm_flow_hash(id);
        let removed = {
            let mut table = write.open_table(MITM_SAVED_RESPONSES)?;
            match table.remove(key.as_slice())? {
                Some(value) => {
                    let (response, _) = self.decrypt_blob::<MitmSavedResponse>(
                        "mitm-saved-response:v1",
                        key,
                        value.value(),
                    )?;
                    let bytes = encrypted_len(value.value())?;
                    apply_storage_delta(
                        &write,
                        &response.profile_id,
                        CounterDelta::saved(-1, -bytes),
                    )?;
                    record_cleanup(
                        &write,
                        MitmCleanupReport {
                            saved_responses: 1,
                            saved_response_bytes: bytes as u64,
                            ..MitmCleanupReport::default()
                        },
                    )?;
                    true
                }
                None => false,
            }
        };
        write.commit()?;
        Ok(removed)
    }

    pub fn mitm_storage_stats(&self) -> anyhow::Result<MitmStorageStats> {
        let read = self.inner.db.begin_read()?;
        read_mitm_storage_stats(&read)
    }

    pub fn list_mitm_profile_storage_stats(&self) -> anyhow::Result<Vec<MitmProfileStorageStats>> {
        let read = self.inner.db.begin_read()?;
        let table = read.open_table(MITM_PROFILE_COUNTERS)?;
        let mut profiles = Vec::new();
        for entry in table.iter()? {
            let (_, value) = entry?;
            profiles.push(serde_json::from_slice::<MitmProfileStorageStats>(
                value.value(),
            )?);
        }
        profiles.sort_by(|left, right| left.profile_id.cmp(&right.profile_id));
        Ok(profiles)
    }

    pub fn cleanup_mitm_storage(
        &self,
        retention: &MitmRetentionPolicy,
    ) -> anyhow::Result<MitmCleanupReport> {
        validate_mitm_retention(retention)?;
        let write = self.inner.db.begin_write()?;
        let cleanup = self.enforce_mitm_retention(&write, retention, now())?;
        write.commit()?;
        Ok(cleanup)
    }

    pub fn cleanup_mitm_profile(
        &self,
        profile_id: &str,
        retention: &MitmRetentionPolicy,
    ) -> anyhow::Result<MitmCleanupReport> {
        validate_mitm_id(profile_id)?;
        validate_mitm_retention(retention)?;
        let write = self.inner.db.begin_write()?;
        let cleanup = self.enforce_mitm_profile_retention(&write, profile_id, retention, now())?;
        write.commit()?;
        Ok(cleanup)
    }

    pub fn delete_mitm_flow(&self, id: &str) -> anyhow::Result<bool> {
        validate_mitm_id(id)?;
        let write = self.inner.db.begin_write()?;
        let key = {
            let ids = write.open_table(MITM_FLOW_IDS)?;
            ids.get(id)?.map(|value| value.value().to_vec())
        };
        let removed = match key {
            Some(key) => {
                let mut cleanup = MitmCleanupReport::default();
                self.delete_mitm_flow_in_transaction(&write, &key, &mut cleanup)?;
                true
            }
            None => false,
        };
        write.commit()?;
        Ok(removed)
    }

    pub fn purge_mitm_flows(&self) -> anyhow::Result<MitmCleanupReport> {
        let write = self.inner.db.begin_write()?;
        let mut cleanup = MitmCleanupReport::default();
        loop {
            let keys = oldest_mitm_flow_keys(&write, 128)?;
            if keys.is_empty() {
                break;
            }
            for key in keys {
                self.delete_mitm_flow_in_transaction(&write, &key, &mut cleanup)?;
            }
        }
        write.commit()?;
        Ok(cleanup)
    }

    pub fn purge_mitm_flows_older_than(
        &self,
        older_than: u64,
        profile_id: Option<&str>,
    ) -> anyhow::Result<MitmCleanupReport> {
        if let Some(profile_id) = profile_id {
            validate_mitm_id(profile_id)?;
        }
        let write = self.inner.db.begin_write()?;
        let mut cleanup = MitmCleanupReport::default();
        loop {
            let keys = match profile_id {
                Some(profile_id) => oldest_mitm_profile_flow_keys(&write, profile_id, 128)?,
                None => oldest_mitm_flow_keys(&write, 128)?,
            };
            if keys.is_empty() {
                break;
            }
            let mut reached_cutoff = false;
            for key in keys {
                if mitm_flow_timestamp(&key) >= older_than {
                    reached_cutoff = true;
                    break;
                }
                self.delete_mitm_flow_in_transaction(&write, &key, &mut cleanup)?;
            }
            if reached_cutoff {
                break;
            }
        }
        write.commit()?;
        Ok(cleanup)
    }

    pub fn purge_mitm_profile(&self, profile_id: &str) -> anyhow::Result<MitmCleanupReport> {
        validate_mitm_id(profile_id)?;
        let write = self.inner.db.begin_write()?;
        let mut cleanup = MitmCleanupReport::default();
        loop {
            let keys = oldest_mitm_profile_flow_keys(&write, profile_id, 128)?;
            if keys.is_empty() {
                break;
            }
            for key in keys {
                self.delete_mitm_flow_in_transaction(&write, &key, &mut cleanup)?;
            }
        }
        write.commit()?;
        Ok(cleanup)
    }

    pub fn purge_mitm_saved_responses(&self) -> anyhow::Result<MitmCleanupReport> {
        let write = self.inner.db.begin_write()?;
        let mut cleanup = MitmCleanupReport::default();
        let entries = saved_response_entries(self, &write)?;
        for (key, response, bytes) in entries {
            write
                .open_table(MITM_SAVED_RESPONSES)?
                .remove(key.as_slice())?;
            apply_storage_delta(
                &write,
                &response.profile_id,
                CounterDelta::saved(-1, -bytes),
            )?;
            cleanup.saved_responses += 1;
            cleanup.saved_response_bytes += bytes as u64;
        }
        record_cleanup(&write, cleanup)?;
        write.commit()?;
        Ok(cleanup)
    }

    fn require_mitm_flow_profile(
        &self,
        write: &redb::WriteTransaction,
        flow_id: &str,
    ) -> anyhow::Result<String> {
        let key = {
            let ids = write.open_table(MITM_FLOW_IDS)?;
            ids.get(flow_id)?
                .map(|value| value.value().to_vec())
                .ok_or_else(|| anyhow::anyhow!("unknown MITM flow"))?
        };
        let table = write.open_table(MITM_FLOWS)?;
        let value = table
            .get(key.as_slice())?
            .ok_or_else(|| anyhow::anyhow!("unknown MITM flow"))?;
        let flow: MitmFlowRecord = self.decrypt_record("mitm-flow:v1", key, value.value())?;
        Ok(flow.profile_id)
    }

    fn encrypt_blob<T: serde::Serialize>(
        &self,
        kind: &str,
        key: impl AsRef<[u8]>,
        metadata: &T,
        data: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        let metadata = Zeroizing::new(serde_json::to_vec(metadata)?);
        if metadata.len() > MITM_MAX_BLOB_METADATA_BYTES {
            anyhow::bail!("MITM payload metadata exceeds 65536 bytes");
        }
        let metadata_len = u32::try_from(metadata.len())
            .map_err(|_| anyhow::anyhow!("MITM payload metadata is too large"))?;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(4 + metadata.len() + data.len()));
        plaintext.extend_from_slice(&metadata_len.to_be_bytes());
        plaintext.extend_from_slice(&metadata);
        plaintext.extend_from_slice(data);
        self.inner
            .cipher
            .encrypt(&plaintext, associated_data(kind, key))
    }

    fn decrypt_blob<T: serde::de::DeserializeOwned>(
        &self,
        kind: &str,
        key: impl AsRef<[u8]>,
        value: &[u8],
    ) -> anyhow::Result<(T, Zeroizing<Vec<u8>>)> {
        let plaintext = self
            .inner
            .cipher
            .decrypt(value, associated_data(kind, key))?;
        if plaintext.len() < 4 {
            anyhow::bail!("invalid encrypted MITM payload");
        }
        let metadata_len = u32::from_be_bytes(plaintext[..4].try_into()?) as usize;
        if metadata_len > MITM_MAX_BLOB_METADATA_BYTES || plaintext.len() < 4 + metadata_len {
            anyhow::bail!("invalid encrypted MITM payload metadata");
        }
        let metadata = serde_json::from_slice(&plaintext[4..4 + metadata_len])?;
        let data = Zeroizing::new(plaintext[4 + metadata_len..].to_vec());
        Ok((metadata, data))
    }

    fn encrypt_mitm_ca(
        &self,
        metadata: &MitmCaMetadata,
        certificate: &[u8],
        private_key: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        let metadata = Zeroizing::new(serde_json::to_vec(metadata)?);
        let metadata_len = u32::try_from(metadata.len())?;
        let certificate_len = u32::try_from(certificate.len())?;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(
            8 + metadata.len() + certificate.len() + private_key.len(),
        ));
        plaintext.extend_from_slice(&metadata_len.to_be_bytes());
        plaintext.extend_from_slice(&certificate_len.to_be_bytes());
        plaintext.extend_from_slice(&metadata);
        plaintext.extend_from_slice(certificate);
        plaintext.extend_from_slice(private_key);
        self.inner
            .cipher
            .encrypt(&plaintext, associated_data("mitm-ca:v1", "active"))
    }

    fn decrypt_mitm_ca(
        &self,
        value: &[u8],
    ) -> anyhow::Result<(MitmCaMetadata, Vec<u8>, Zeroizing<Vec<u8>>)> {
        let plaintext = self
            .inner
            .cipher
            .decrypt(value, associated_data("mitm-ca:v1", "active"))?;
        if plaintext.len() < 8 {
            anyhow::bail!("invalid encrypted MITM CA");
        }
        let metadata_len = u32::from_be_bytes(plaintext[..4].try_into()?) as usize;
        let certificate_len = u32::from_be_bytes(plaintext[4..8].try_into()?) as usize;
        let certificate_start = 8_usize
            .checked_add(metadata_len)
            .ok_or_else(|| anyhow::anyhow!("invalid MITM CA metadata length"))?;
        let key_start = certificate_start
            .checked_add(certificate_len)
            .ok_or_else(|| anyhow::anyhow!("invalid MITM CA certificate length"))?;
        if metadata_len > MITM_MAX_METADATA_BYTES
            || certificate_len > MITM_MAX_CA_BYTES
            || key_start > plaintext.len()
            || plaintext.len() - key_start > MITM_MAX_CA_BYTES
        {
            anyhow::bail!("invalid encrypted MITM CA lengths");
        }
        let metadata = serde_json::from_slice(&plaintext[8..certificate_start])?;
        let certificate = plaintext[certificate_start..key_start].to_vec();
        let private_key = Zeroizing::new(plaintext[key_start..].to_vec());
        Ok((metadata, certificate, private_key))
    }
}

impl IdentityStore {
    fn enforce_mitm_retention(
        &self,
        write: &redb::WriteTransaction,
        retention: &MitmRetentionPolicy,
        timestamp: u64,
    ) -> anyhow::Result<MitmCleanupReport> {
        let mut cleanup = MitmCleanupReport::default();
        loop {
            let stats = write_mitm_storage_stats(write)?;
            let cutoff = timestamp.saturating_sub(retention.max_age_seconds);
            let expired = {
                let table = write.open_table(MITM_FLOWS)?;
                match table.iter()?.next() {
                    Some(entry) => {
                        let (key, _) = entry?;
                        retention.max_age_seconds == 0 || mitm_flow_timestamp(key.value()) < cutoff
                    }
                    None => false,
                }
            };
            if !expired
                && stats.flows <= retention.max_flows
                && stats.messages <= retention.max_messages
                && stats.packets <= retention.max_packets
                && stats.ciphertext_bytes <= retention.max_ciphertext_bytes
            {
                break;
            }
            let keys = oldest_mitm_flow_keys(write, retention.cleanup_batch_size)?;
            if keys.is_empty() {
                break;
            }
            for key in keys {
                let stats = write_mitm_storage_stats(write)?;
                let expired = retention.max_age_seconds == 0 || mitm_flow_timestamp(&key) < cutoff;
                if !expired
                    && stats.flows <= retention.max_flows
                    && stats.messages <= retention.max_messages
                    && stats.packets <= retention.max_packets
                    && stats.ciphertext_bytes <= retention.max_ciphertext_bytes
                {
                    break;
                }
                self.delete_mitm_flow_in_transaction(write, &key, &mut cleanup)?;
            }
        }
        Ok(cleanup)
    }

    fn enforce_mitm_profile_retention(
        &self,
        write: &redb::WriteTransaction,
        profile_id: &str,
        retention: &MitmRetentionPolicy,
        timestamp: u64,
    ) -> anyhow::Result<MitmCleanupReport> {
        let mut cleanup = MitmCleanupReport::default();
        let cutoff = timestamp.saturating_sub(retention.max_age_seconds);
        loop {
            let stats = read_mitm_profile_storage_stats(write, profile_id)?;
            let expired = {
                let keys = oldest_mitm_profile_flow_keys(write, profile_id, 1)?;
                keys.first().is_some_and(|key| {
                    retention.max_age_seconds == 0 || mitm_flow_timestamp(key) < cutoff
                })
            };
            if !expired
                && stats.flows <= retention.max_flows
                && stats.messages <= retention.max_messages
                && stats.packets <= retention.max_packets
                && stats.ciphertext_bytes <= retention.max_ciphertext_bytes
            {
                break;
            }
            let keys =
                oldest_mitm_profile_flow_keys(write, profile_id, retention.cleanup_batch_size)?;
            if keys.is_empty() {
                break;
            }
            for key in keys {
                let stats = read_mitm_profile_storage_stats(write, profile_id)?;
                let expired = retention.max_age_seconds == 0 || mitm_flow_timestamp(&key) < cutoff;
                if !expired
                    && stats.flows <= retention.max_flows
                    && stats.messages <= retention.max_messages
                    && stats.packets <= retention.max_packets
                    && stats.ciphertext_bytes <= retention.max_ciphertext_bytes
                {
                    break;
                }
                self.delete_mitm_flow_in_transaction(write, &key, &mut cleanup)?;
            }
        }
        Ok(cleanup)
    }

    fn enforce_mitm_retention_scopes(
        &self,
        write: &redb::WriteTransaction,
        profile_id: &str,
        global_retention: &MitmRetentionPolicy,
        profile_retention: Option<&MitmRetentionPolicy>,
        timestamp: u64,
    ) -> anyhow::Result<MitmCleanupReport> {
        let mut cleanup = MitmCleanupReport::default();
        if let Some(profile_retention) = profile_retention {
            let profile_cleanup = self.enforce_mitm_profile_retention(
                write,
                profile_id,
                profile_retention,
                timestamp,
            )?;
            merge_cleanup(&mut cleanup, profile_cleanup);
        }
        let global_cleanup = self.enforce_mitm_retention(write, global_retention, timestamp)?;
        merge_cleanup(&mut cleanup, global_cleanup);
        Ok(cleanup)
    }

    fn delete_mitm_flow_in_transaction(
        &self,
        write: &redb::WriteTransaction,
        key: &[u8],
        cleanup: &mut MitmCleanupReport,
    ) -> anyhow::Result<()> {
        let (flow, flow_bytes) = {
            let mut table = write.open_table(MITM_FLOWS)?;
            let Some(value) = table.remove(key)? else {
                return Ok(());
            };
            let flow = self.decrypt_record::<MitmFlowRecord>("mitm-flow:v1", key, value.value())?;
            (flow, encrypted_len(value.value())?)
        };
        let mut deleted = MitmCleanupReport {
            flows: 1,
            ciphertext_bytes: flow_bytes as u64,
            ..MitmCleanupReport::default()
        };
        apply_storage_delta(
            write,
            &flow.profile_id,
            CounterDelta::capture(-1, -flow_bytes),
        )?;
        write.open_table(MITM_FLOW_IDS)?.remove(flow.id.as_str())?;
        let index_key = mitm_profile_flow_index_key(&flow.profile_id, key);
        write
            .open_table(MITM_PROFILE_FLOWS)?
            .remove(index_key.as_slice())?;

        let message_entries = child_entries(write, MITM_MESSAGES, &flow.id)?;
        for (child_key, bytes) in message_entries {
            write
                .open_table(MITM_MESSAGES)?
                .remove(child_key.as_slice())?;
            apply_storage_delta(write, &flow.profile_id, CounterDelta::messages(-1, -bytes))?;
            deleted.messages += 1;
            deleted.ciphertext_bytes += bytes as u64;
        }
        let body_entries = child_entries(write, MITM_BODIES, &flow.id)?;
        for (child_key, bytes) in body_entries {
            write
                .open_table(MITM_BODIES)?
                .remove(child_key.as_slice())?;
            apply_storage_delta(write, &flow.profile_id, CounterDelta::bodies(-1, -bytes))?;
            deleted.bodies += 1;
            deleted.ciphertext_bytes += bytes as u64;
        }
        let packet_entries = child_entries(write, MITM_PACKETS, &flow.id)?;
        for (child_key, bytes) in packet_entries {
            write
                .open_table(MITM_PACKETS)?
                .remove(child_key.as_slice())?;
            apply_storage_delta(write, &flow.profile_id, CounterDelta::packets(-1, -bytes))?;
            deleted.packets += 1;
            deleted.ciphertext_bytes += bytes as u64;
        }
        record_cleanup(write, deleted)?;
        merge_cleanup(cleanup, deleted);
        Ok(())
    }

    fn reconcile_mitm_counters(&self) -> anyhow::Result<()> {
        let read = self.inner.db.begin_read()?;
        let mut stats = MitmStorageStats::default();
        let mut profiles = std::collections::HashMap::<String, MitmProfileStorageStats>::new();
        let mut flow_profiles = std::collections::HashMap::<Vec<u8>, String>::new();
        let mut profile_flow_index_keys = Vec::new();
        {
            let table = read.open_table(MITM_FLOWS)?;
            for entry in table.iter()? {
                let (key, value) = entry?;
                let flow: MitmFlowRecord =
                    self.decrypt_record("mitm-flow:v1", key.value(), value.value())?;
                let bytes = encrypted_len(value.value())? as u64;
                stats.flows += 1;
                stats.ciphertext_bytes += bytes;
                let profile = profiles.entry(flow.profile_id.clone()).or_insert_with(|| {
                    MitmProfileStorageStats {
                        profile_id: flow.profile_id.clone(),
                        ..MitmProfileStorageStats::default()
                    }
                });
                profile.flows += 1;
                profile.ciphertext_bytes += bytes;
                profile_flow_index_keys
                    .push(mitm_profile_flow_index_key(&flow.profile_id, key.value()));
                flow_profiles.insert(mitm_flow_hash(&flow.id).to_vec(), flow.profile_id);
            }
        }
        {
            let table = read.open_table(MITM_MESSAGES)?;
            for entry in table.iter()? {
                let (key, value) = entry?;
                let bytes = encrypted_len(value.value())? as u64;
                stats.messages += 1;
                stats.ciphertext_bytes += bytes;
                if let Some(profile_id) =
                    flow_profiles.get(key.value().get(..32).unwrap_or_default())
                {
                    let profile = profiles.entry(profile_id.clone()).or_insert_with(|| {
                        MitmProfileStorageStats {
                            profile_id: profile_id.clone(),
                            ..MitmProfileStorageStats::default()
                        }
                    });
                    profile.messages += 1;
                    profile.ciphertext_bytes += bytes;
                }
            }
        }
        {
            let table = read.open_table(MITM_BODIES)?;
            for entry in table.iter()? {
                let (key, value) = entry?;
                let bytes = encrypted_len(value.value())? as u64;
                stats.bodies += 1;
                stats.ciphertext_bytes += bytes;
                if let Some(profile_id) =
                    flow_profiles.get(key.value().get(..32).unwrap_or_default())
                {
                    let profile = profiles.entry(profile_id.clone()).or_insert_with(|| {
                        MitmProfileStorageStats {
                            profile_id: profile_id.clone(),
                            ..MitmProfileStorageStats::default()
                        }
                    });
                    profile.bodies += 1;
                    profile.ciphertext_bytes += bytes;
                }
            }
        }
        {
            let table = read.open_table(MITM_PACKETS)?;
            for entry in table.iter()? {
                let (key, value) = entry?;
                let bytes = encrypted_len(value.value())? as u64;
                stats.packets += 1;
                stats.ciphertext_bytes += bytes;
                if let Some(profile_id) =
                    flow_profiles.get(key.value().get(..32).unwrap_or_default())
                {
                    let profile = profiles.entry(profile_id.clone()).or_insert_with(|| {
                        MitmProfileStorageStats {
                            profile_id: profile_id.clone(),
                            ..MitmProfileStorageStats::default()
                        }
                    });
                    profile.packets += 1;
                    profile.ciphertext_bytes += bytes;
                }
            }
        }
        {
            let table = read.open_table(MITM_SAVED_RESPONSES)?;
            for entry in table.iter()? {
                let (key, value) = entry?;
                let (response, _) = self.decrypt_blob::<MitmSavedResponse>(
                    "mitm-saved-response:v1",
                    key.value(),
                    value.value(),
                )?;
                let bytes = encrypted_len(value.value())? as u64;
                stats.saved_responses += 1;
                stats.saved_response_bytes += bytes;
                let profile = profiles
                    .entry(response.profile_id.clone())
                    .or_insert_with(|| MitmProfileStorageStats {
                        profile_id: response.profile_id.clone(),
                        ..MitmProfileStorageStats::default()
                    });
                profile.saved_responses += 1;
                profile.saved_response_bytes += bytes;
            }
        }
        drop(read);
        let write = self.inner.db.begin_write()?;
        set_mitm_gauges(&write, stats)?;
        let profile_keys = {
            let table = write.open_table(MITM_PROFILE_COUNTERS)?;
            table
                .iter()?
                .map(|entry| entry.map(|(key, _)| key.value().to_owned()))
                .collect::<Result<Vec<_>, redb::StorageError>>()?
        };
        {
            let mut table = write.open_table(MITM_PROFILE_COUNTERS)?;
            for key in profile_keys {
                table.remove(key.as_str())?;
            }
            for profile in profiles.values() {
                table.insert(
                    profile.profile_id.as_str(),
                    serde_json::to_vec(profile)?.as_slice(),
                )?;
            }
        }
        let stale_index_keys = {
            let table = write.open_table(MITM_PROFILE_FLOWS)?;
            table
                .iter()?
                .map(|entry| entry.map(|(key, _)| key.value().to_vec()))
                .collect::<Result<Vec<_>, redb::StorageError>>()?
        };
        {
            let mut table = write.open_table(MITM_PROFILE_FLOWS)?;
            for key in stale_index_keys {
                table.remove(key.as_slice())?;
            }
            for key in profile_flow_index_keys {
                table.insert(key.as_slice(), [].as_slice())?;
            }
        }
        write.commit()?;
        Ok(())
    }
}

#[derive(Default)]
struct CounterDelta {
    flows: i128,
    messages: i128,
    bodies: i128,
    packets: i128,
    saved_responses: i128,
    ciphertext_bytes: i128,
    saved_response_bytes: i128,
}

impl CounterDelta {
    fn capture(count: i128, bytes: i128) -> Self {
        Self {
            flows: count,
            ciphertext_bytes: bytes,
            ..Self::default()
        }
    }

    fn messages(count: i128, bytes: i128) -> Self {
        Self {
            messages: count,
            ciphertext_bytes: bytes,
            ..Self::default()
        }
    }

    fn bodies(count: i128, bytes: i128) -> Self {
        Self {
            bodies: count,
            ciphertext_bytes: bytes,
            ..Self::default()
        }
    }

    fn packets(count: i128, bytes: i128) -> Self {
        Self {
            packets: count,
            ciphertext_bytes: bytes,
            ..Self::default()
        }
    }

    fn saved(count: i128, bytes: i128) -> Self {
        Self {
            saved_responses: count,
            saved_response_bytes: bytes,
            ..Self::default()
        }
    }
}

fn encrypted_len(value: &[u8]) -> anyhow::Result<i128> {
    Ok(i128::try_from(value.len())?)
}

fn adjust_counter(write: &redb::WriteTransaction, name: &str, delta: i128) -> anyhow::Result<()> {
    let mut table = write.open_table(MITM_COUNTERS)?;
    let current = table.get(name)?.map(|value| value.value()).unwrap_or(0);
    let updated = i128::from(current)
        .checked_add(delta)
        .ok_or_else(|| anyhow::anyhow!("MITM storage counter overflow"))?;
    let updated =
        u64::try_from(updated).map_err(|_| anyhow::anyhow!("MITM storage counter underflow"))?;
    table.insert(name, updated)?;
    Ok(())
}

fn set_counter(write: &redb::WriteTransaction, name: &str, value: u64) -> anyhow::Result<()> {
    write.open_table(MITM_COUNTERS)?.insert(name, value)?;
    Ok(())
}

fn read_mitm_profile_storage_stats(
    write: &redb::WriteTransaction,
    profile_id: &str,
) -> anyhow::Result<MitmProfileStorageStats> {
    let table = write.open_table(MITM_PROFILE_COUNTERS)?;
    match table.get(profile_id)? {
        Some(value) => Ok(serde_json::from_slice(value.value())?),
        None => Ok(MitmProfileStorageStats {
            profile_id: profile_id.to_owned(),
            ..MitmProfileStorageStats::default()
        }),
    }
}

fn adjust_profile_counter(
    write: &redb::WriteTransaction,
    profile_id: &str,
    field: &str,
    delta: i128,
) -> anyhow::Result<()> {
    let mut stats = read_mitm_profile_storage_stats(write, profile_id)?;
    let mut table = write.open_table(MITM_PROFILE_COUNTERS)?;
    let current = match field {
        "flows" => &mut stats.flows,
        "messages" => &mut stats.messages,
        "bodies" => &mut stats.bodies,
        "packets" => &mut stats.packets,
        "saved_responses" => &mut stats.saved_responses,
        "ciphertext_bytes" => &mut stats.ciphertext_bytes,
        "saved_response_bytes" => &mut stats.saved_response_bytes,
        _ => anyhow::bail!("unknown MITM profile counter"),
    };
    let updated = i128::from(*current)
        .checked_add(delta)
        .ok_or_else(|| anyhow::anyhow!("MITM profile counter overflow"))?;
    *current =
        u64::try_from(updated).map_err(|_| anyhow::anyhow!("MITM profile counter underflow"))?;
    let encoded = serde_json::to_vec(&stats)?;
    table.insert(profile_id, encoded.as_slice())?;
    Ok(())
}

fn apply_storage_delta(
    write: &redb::WriteTransaction,
    profile_id: &str,
    delta: CounterDelta,
) -> anyhow::Result<()> {
    for (name, value) in [
        ("flows", delta.flows),
        ("messages", delta.messages),
        ("bodies", delta.bodies),
        ("packets", delta.packets),
        ("saved_responses", delta.saved_responses),
        ("ciphertext_bytes", delta.ciphertext_bytes),
        ("saved_response_bytes", delta.saved_response_bytes),
    ] {
        if value != 0 {
            adjust_counter(write, name, value)?;
            adjust_profile_counter(write, profile_id, name, value)?;
        }
    }
    Ok(())
}

fn read_counter(
    table: &impl redb::ReadableTable<&'static str, u64>,
    name: &str,
) -> anyhow::Result<u64> {
    Ok(table.get(name)?.map(|value| value.value()).unwrap_or(0))
}

fn read_mitm_storage_stats(read: &redb::ReadTransaction) -> anyhow::Result<MitmStorageStats> {
    let table = read.open_table(MITM_COUNTERS)?;
    Ok(MitmStorageStats {
        flows: read_counter(&table, "flows")?,
        messages: read_counter(&table, "messages")?,
        bodies: read_counter(&table, "bodies")?,
        packets: read_counter(&table, "packets")?,
        saved_responses: read_counter(&table, "saved_responses")?,
        ciphertext_bytes: read_counter(&table, "ciphertext_bytes")?,
        saved_response_bytes: read_counter(&table, "saved_response_bytes")?,
        deleted: MitmCleanupReport {
            flows: read_counter(&table, "deleted_flows")?,
            messages: read_counter(&table, "deleted_messages")?,
            bodies: read_counter(&table, "deleted_bodies")?,
            packets: read_counter(&table, "deleted_packets")?,
            saved_responses: read_counter(&table, "deleted_saved_responses")?,
            ciphertext_bytes: read_counter(&table, "deleted_ciphertext_bytes")?,
            saved_response_bytes: read_counter(&table, "deleted_saved_response_bytes")?,
        },
    })
}

fn write_mitm_storage_stats(write: &redb::WriteTransaction) -> anyhow::Result<MitmStorageStats> {
    let table = write.open_table(MITM_COUNTERS)?;
    Ok(MitmStorageStats {
        flows: read_counter(&table, "flows")?,
        messages: read_counter(&table, "messages")?,
        bodies: read_counter(&table, "bodies")?,
        packets: read_counter(&table, "packets")?,
        saved_responses: read_counter(&table, "saved_responses")?,
        ciphertext_bytes: read_counter(&table, "ciphertext_bytes")?,
        saved_response_bytes: read_counter(&table, "saved_response_bytes")?,
        deleted: MitmCleanupReport::default(),
    })
}

fn set_mitm_gauges(write: &redb::WriteTransaction, stats: MitmStorageStats) -> anyhow::Result<()> {
    for (name, value) in [
        ("flows", stats.flows),
        ("messages", stats.messages),
        ("bodies", stats.bodies),
        ("packets", stats.packets),
        ("saved_responses", stats.saved_responses),
        ("ciphertext_bytes", stats.ciphertext_bytes),
        ("saved_response_bytes", stats.saved_response_bytes),
    ] {
        set_counter(write, name, value)?;
    }
    Ok(())
}

fn record_cleanup(
    write: &redb::WriteTransaction,
    cleanup: MitmCleanupReport,
) -> anyhow::Result<()> {
    for (name, value) in [
        ("deleted_flows", cleanup.flows),
        ("deleted_messages", cleanup.messages),
        ("deleted_bodies", cleanup.bodies),
        ("deleted_packets", cleanup.packets),
        ("deleted_saved_responses", cleanup.saved_responses),
        ("deleted_ciphertext_bytes", cleanup.ciphertext_bytes),
        ("deleted_saved_response_bytes", cleanup.saved_response_bytes),
    ] {
        if value != 0 {
            adjust_counter(write, name, i128::from(value))?;
        }
    }
    Ok(())
}

fn merge_cleanup(target: &mut MitmCleanupReport, source: MitmCleanupReport) {
    target.flows += source.flows;
    target.messages += source.messages;
    target.bodies += source.bodies;
    target.packets += source.packets;
    target.saved_responses += source.saved_responses;
    target.ciphertext_bytes += source.ciphertext_bytes;
    target.saved_response_bytes += source.saved_response_bytes;
}

fn oldest_mitm_flow_keys(
    write: &redb::WriteTransaction,
    limit: usize,
) -> anyhow::Result<Vec<Vec<u8>>> {
    let table = write.open_table(MITM_FLOWS)?;
    let mut keys = Vec::with_capacity(limit);
    for entry in table.iter()?.take(limit) {
        let (key, _) = entry?;
        keys.push(key.value().to_vec());
    }
    Ok(keys)
}

fn mitm_profile_flow_prefix(profile_id: &str) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(2 + profile_id.len());
    prefix.extend_from_slice(&(profile_id.len() as u16).to_be_bytes());
    prefix.extend_from_slice(profile_id.as_bytes());
    prefix
}

fn mitm_profile_flow_index_key(profile_id: &str, flow_key: &[u8]) -> Vec<u8> {
    let mut key = mitm_profile_flow_prefix(profile_id);
    key.extend_from_slice(flow_key);
    key
}

fn oldest_mitm_profile_flow_keys(
    write: &redb::WriteTransaction,
    profile_id: &str,
    limit: usize,
) -> anyhow::Result<Vec<Vec<u8>>> {
    let prefix = mitm_profile_flow_prefix(profile_id);
    let table = write.open_table(MITM_PROFILE_FLOWS)?;
    let mut keys = Vec::with_capacity(limit);
    for entry in table.range(prefix.as_slice()..)?.take(limit) {
        let (key, _) = entry?;
        if !key.value().starts_with(&prefix) {
            break;
        }
        if key.value().len() != prefix.len() + MITM_FLOW_KEY_BYTES {
            anyhow::bail!("invalid MITM profile flow index key");
        }
        keys.push(key.value()[prefix.len()..].to_vec());
    }
    Ok(keys)
}

fn child_entries(
    write: &redb::WriteTransaction,
    definition: redb::TableDefinition<'_, &[u8], &[u8]>,
    flow_id: &str,
) -> anyhow::Result<Vec<(Vec<u8>, i128)>> {
    let prefix = mitm_flow_hash(flow_id);
    let table = write.open_table(definition)?;
    let mut entries = Vec::new();
    for entry in table.range(prefix.as_slice()..)? {
        let (key, value) = entry?;
        if !key.value().starts_with(&prefix) {
            break;
        }
        entries.push((key.value().to_vec(), encrypted_len(value.value())?));
    }
    Ok(entries)
}

fn saved_response_entries(
    store: &IdentityStore,
    write: &redb::WriteTransaction,
) -> anyhow::Result<Vec<(Vec<u8>, MitmSavedResponse, i128)>> {
    let table = write.open_table(MITM_SAVED_RESPONSES)?;
    let mut entries = Vec::new();
    for entry in table.iter()? {
        let (key, value) = entry?;
        let (response, _) = store.decrypt_blob::<MitmSavedResponse>(
            "mitm-saved-response:v1",
            key.value(),
            value.value(),
        )?;
        entries.push((
            key.value().to_vec(),
            response,
            encrypted_len(value.value())?,
        ));
    }
    Ok(entries)
}

fn flow_storage_key(timestamp: u64) -> [u8; 24] {
    let mut key = [0_u8; 24];
    key[..8].copy_from_slice(&timestamp.to_be_bytes());
    OsRng.fill_bytes(&mut key[8..]);
    key
}

fn flow_timestamp(key: &[u8]) -> u64 {
    key.get(..8)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u64::from_be_bytes)
        .unwrap_or(0)
}

fn mitm_flow_hash(id: &str) -> [u8; 32] {
    Sha256::digest(id.as_bytes()).into()
}

fn mitm_flow_storage_key(timestamp: u64, id: &str) -> [u8; MITM_FLOW_KEY_BYTES] {
    let mut key = [0_u8; MITM_FLOW_KEY_BYTES];
    key[..8].copy_from_slice(&timestamp.to_be_bytes());
    key[8..].copy_from_slice(&mitm_flow_hash(id));
    key
}

fn mitm_flow_timestamp(key: &[u8]) -> u64 {
    key.get(..8)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u64::from_be_bytes)
        .unwrap_or(0)
}

fn mitm_child_storage_key(flow_id: &str, sequence: u64) -> [u8; MITM_CHILD_KEY_BYTES] {
    let mut key = [0_u8; MITM_CHILD_KEY_BYTES];
    key[..32].copy_from_slice(&mitm_flow_hash(flow_id));
    key[32..].copy_from_slice(&sequence.to_be_bytes());
    key
}

fn mitm_child_sequence(key: &[u8]) -> u64 {
    key.get(32..40)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u64::from_be_bytes)
        .unwrap_or(0)
}

fn mitm_body_storage_key(
    flow_id: &str,
    sequence: u64,
    kind: MitmBodyKind,
    variant: MitmPayloadVariant,
) -> [u8; MITM_BODY_KEY_BYTES] {
    let mut key = [0_u8; MITM_BODY_KEY_BYTES];
    key[..40].copy_from_slice(&mitm_child_storage_key(flow_id, sequence));
    key[40] = match kind {
        MitmBodyKind::Request => 1,
        MitmBodyKind::Response => 2,
        MitmBodyKind::Message => 3,
        MitmBodyKind::Stream => 4,
        MitmBodyKind::Datagram => 5,
    };
    key[41] = match variant {
        MitmPayloadVariant::Original => 1,
        MitmPayloadVariant::Forwarded => 2,
    };
    key
}

#[derive(serde::Serialize, serde::Deserialize)]
struct MitmCursor {
    started_at: u64,
    id: String,
}

fn encode_mitm_cursor(flow: &MitmFlowRecord) -> anyhow::Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&MitmCursor {
        started_at: flow.started_at,
        id: flow.id.clone(),
    })?))
}

fn decode_mitm_cursor(encoded: &str) -> anyhow::Result<MitmCursor> {
    if encoded.is_empty() || encoded.len() > 512 {
        anyhow::bail!("invalid MITM flow cursor");
    }
    let decoded = URL_SAFE_NO_PAD.decode(encoded)?;
    if decoded.len() > 256 {
        anyhow::bail!("invalid MITM flow cursor");
    }
    let cursor: MitmCursor = serde_json::from_slice(&decoded)?;
    validate_mitm_id(&cursor.id)?;
    Ok(cursor)
}

fn validate_mitm_id(id: &str) -> anyhow::Result<()> {
    if id.is_empty()
        || id.len() > MITM_MAX_ID_BYTES
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        anyhow::bail!(
            "MITM identifiers must contain 1-128 ASCII letters, digits, dots, dashes, underscores, or colons"
        );
    }
    Ok(())
}

fn validate_mitm_retention(retention: &MitmRetentionPolicy) -> anyhow::Result<()> {
    if retention.max_age_seconds > 10 * 365 * 24 * 60 * 60
        || retention.max_flows > 1_000_000
        || retention.max_messages > 10_000_000
        || retention.max_packets > 10_000_000
        || retention.max_ciphertext_bytes > 64 * 1024 * 1024 * 1024
        || retention.max_saved_responses > 100_000
        || retention.max_saved_response_bytes > 64 * 1024 * 1024 * 1024
        || retention.cleanup_batch_size == 0
        || retention.cleanup_batch_size > 4096
    {
        anyhow::bail!("MITM retention policy exceeds storage safety bounds");
    }
    Ok(())
}

fn mitm_capture_disabled(retention: &MitmRetentionPolicy) -> bool {
    retention.max_age_seconds == 0
        || retention.max_flows == 0
        || retention.max_ciphertext_bytes == 0
}

fn validate_headers(headers: &[MitmHeader]) -> anyhow::Result<()> {
    let bytes = headers.iter().try_fold(0_usize, |total, header| {
        total.checked_add(header.name.len() + header.value.len())
    });
    if headers.len() > 512 || bytes.is_none_or(|bytes| bytes > MITM_MAX_HEADER_BYTES) {
        anyhow::bail!("MITM headers exceed count or byte limits");
    }
    Ok(())
}

fn validate_mitm_flow(flow: &MitmFlowRecord) -> anyhow::Result<()> {
    validate_mitm_id(&flow.id)?;
    validate_mitm_id(&flow.profile_id)?;
    if serde_json::to_vec(flow)?.len() > MITM_MAX_METADATA_BYTES {
        anyhow::bail!("MITM flow metadata exceeds 65536 bytes");
    }
    Ok(())
}

fn validate_mitm_message(message: &MitmMessageRecord) -> anyhow::Result<()> {
    validate_mitm_id(&message.flow_id)?;
    validate_headers(&message.headers)?;
    validate_headers(&message.original_headers)?;
    if serde_json::to_vec(message)?.len() > MITM_MAX_METADATA_BYTES {
        anyhow::bail!("MITM message metadata exceeds 65536 bytes");
    }
    Ok(())
}

fn validate_mitm_body(body: &MitmBodyRecord) -> anyhow::Result<()> {
    validate_mitm_id(&body.flow_id)?;
    if serde_json::to_vec(body)?.len() > MITM_MAX_METADATA_BYTES {
        anyhow::bail!("MITM body metadata exceeds 65536 bytes");
    }
    Ok(())
}

fn validate_mitm_packet(packet: &MitmPacketRecord) -> anyhow::Result<()> {
    validate_mitm_id(&packet.flow_id)?;
    if serde_json::to_vec(packet)?.len() > MITM_MAX_METADATA_BYTES {
        anyhow::bail!("MITM packet metadata exceeds 65536 bytes");
    }
    Ok(())
}

fn validate_mitm_saved_response(response: &MitmSavedResponse) -> anyhow::Result<()> {
    validate_mitm_id(&response.id)?;
    validate_mitm_id(&response.profile_id)?;
    validate_headers(&response.headers)?;
    if !(100..=599).contains(&response.status)
        || serde_json::to_vec(response)?.len() > MITM_MAX_METADATA_BYTES
    {
        anyhow::bail!("invalid saved-response status or metadata");
    }
    Ok(())
}

fn validate_mitm_query(query: &MitmFlowQuery) -> anyhow::Result<()> {
    if query.limit == Some(0)
        || query.limit.is_some_and(|limit| limit > MITM_MAX_PAGE_SIZE)
        || serde_json::to_vec(query)?.len() > 16 * 1024
    {
        anyhow::bail!("invalid MITM flow query");
    }
    if let Some(cursor) = &query.cursor {
        decode_mitm_cursor(cursor)?;
    }
    Ok(())
}

fn contains_case_insensitive(value: Option<&str>, needle: &str) -> bool {
    value.is_some_and(|value| value.to_lowercase().contains(&needle.to_lowercase()))
}

fn mitm_flow_matches(flow: &MitmFlowRecord, query: &MitmFlowQuery) -> bool {
    query
        .profile_id
        .as_ref()
        .is_none_or(|value| &flow.profile_id == value)
        && query
            .listener_id
            .as_ref()
            .is_none_or(|value| flow.listener_id.as_ref() == Some(value))
        && query.client_ip.as_ref().is_none_or(|value| {
            flow.source
                .is_some_and(|source| source.ip().to_string() == *value)
        })
        && query
            .source_mac
            .as_ref()
            .is_none_or(|value| flow.source_mac.as_ref() == Some(value))
        && query
            .destination_mac
            .as_ref()
            .is_none_or(|value| flow.destination_mac.as_ref() == Some(value))
        && query
            .application
            .as_ref()
            .is_none_or(|value| flow.application.as_ref() == Some(value))
        && query.host.as_ref().is_none_or(|value| {
            flow.host
                .as_ref()
                .is_some_and(|host| host.eq_ignore_ascii_case(value))
                || flow
                    .sni
                    .as_ref()
                    .is_some_and(|host| host.eq_ignore_ascii_case(value))
        })
        && query
            .url_contains
            .as_ref()
            .is_none_or(|value| contains_case_insensitive(flow.url.as_deref(), value))
        && query
            .path_contains
            .as_ref()
            .is_none_or(|value| contains_case_insensitive(flow.api_path.as_deref(), value))
        && query.method.as_ref().is_none_or(|value| {
            flow.method
                .as_ref()
                .is_some_and(|method| method.eq_ignore_ascii_case(value))
        })
        && query.status.is_none_or(|value| flow.status == Some(value))
        && query.modified.is_none_or(|value| flow.modified == value)
        && query.replayed.is_none_or(|value| flow.replayed == value)
}

fn mitm_saved_response_metadata(
    response: &MitmSavedResponse,
    body_len: u64,
) -> MitmSavedResponseMetadata {
    MitmSavedResponseMetadata {
        id: response.id.clone(),
        profile_id: response.profile_id.clone(),
        name: response.name.clone(),
        created_at: response.created_at,
        updated_at: response.updated_at,
        matcher: response.matcher.clone(),
        status: response.status,
        headers: response.headers.clone(),
        body_len,
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    encoded
}

fn associated_data(kind: &str, key: impl AsRef<[u8]>) -> Vec<u8> {
    let mut data = format!("usque-gateway:{kind}:").into_bytes();
    data.extend_from_slice(key.as_ref());
    data
}

fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

fn portal_grant_key(portal_id: &str, client_ip: std::net::IpAddr) -> [u8; 32] {
    token_hash(&format!("{portal_id}\0{client_ip}"))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn validate_secret(name: &str, value: &str) -> anyhow::Result<()> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        || value.is_empty()
        || value.len() > 64 * 1024
        || value.contains(['\n', '\r', '\0'])
    {
        anyhow::bail!("invalid secret name or value");
    }
    Ok(())
}

fn validate_object_name(name: &str) -> anyhow::Result<()> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        anyhow::bail!(
            "object name must contain 1-128 ASCII letters, digits, dots, dashes, or underscores"
        );
    }
    Ok(())
}

fn validate_object(name: &str, kind: &str, contents: &[u8]) -> anyhow::Result<()> {
    validate_object_name(name)?;
    if kind.is_empty() || contents.is_empty() || contents.len() > 2 * 1024 * 1024 {
        anyhow::bail!("object kind is required and contents must contain 1-2097152 bytes");
    }
    Ok(())
}

impl IdentityStore {
    fn migrate_objects(&self, config: &Config) -> anyhow::Result<usize> {
        let mut migrated = 0;
        for (path, kind) in config_object_paths(config) {
            if path.to_string_lossy().starts_with("object://") {
                continue;
            }
            let Some(name) = path
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
            else {
                continue;
            };
            if self.object(&name)?.is_some() {
                continue;
            }
            let Ok(contents) = fs::read(&path) else {
                continue;
            };
            self.put_object(&name, &kind, &contents)?;
            migrated += 1;
        }
        Ok(migrated)
    }
}

fn config_object_paths(config: &Config) -> Vec<(PathBuf, String)> {
    let mut paths = Vec::new();
    if let Some(tls) = &config.web.tls {
        paths.push((tls.certificate_path.clone(), "certificate".to_owned()));
        paths.push((tls.private_key_path.clone(), "private_key".to_owned()));
    }
    if let Some(path) = &config.ingress.portal_delivery.certificate_path {
        paths.push((path.clone(), "certificate".to_owned()));
    }
    if let Some(path) = &config.ingress.portal_delivery.private_key_path {
        paths.push((path.clone(), "private_key".to_owned()));
    }
    for listener in [&config.dns.dot_listen, &config.dns.doh_listen]
        .into_iter()
        .flatten()
    {
        paths.push((listener.certificate_path.clone(), "certificate".to_owned()));
        paths.push((listener.private_key_path.clone(), "private_key".to_owned()));
    }
    if let Some(path) = &config.mitigation.ca_certificate_path {
        paths.push((path.clone(), "ca_certificate".to_owned()));
    }
    if let Some(path) = &config.mitigation.ca_private_key_path {
        paths.push((path.clone(), "private_key".to_owned()));
    }
    for path in &config.mitigation.upstream_ca_certificate_paths {
        paths.push((path.clone(), "ca_certificate".to_owned()));
    }
    for profile in &config.openvpn.profiles {
        paths.push((profile.config_path.clone(), "openvpn".to_owned()));
    }
    for tunnel in &config.masque.tunnels {
        paths.push((
            tunnel.identity.certificate_path.clone(),
            "certificate".to_owned(),
        ));
        paths.push((
            tunnel.identity.private_key_path.clone(),
            "private_key".to_owned(),
        ));
    }
    paths
}

fn load_master_key(path: &PathBuf) -> anyhow::Result<[u8; 32]> {
    if path.exists() {
        restrict_file(path)?;
        let key = fs::read(path)?;
        return key
            .try_into()
            .map_err(|_| anyhow::anyhow!("master.key must contain exactly 32 bytes"));
    }
    let key = SecretCipher::random();
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    use std::io::Write;
    let mut file = options.open(path)?;
    file.write_all(&key)?;
    file.sync_all()?;
    restrict_file(path)?;
    Ok(key)
}

fn restrict_file(path: &Path) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        let metadata = fs::metadata(path)?;
        if metadata.permissions().mode() & 0o077 != 0 {
            anyhow::bail!(
                "{} must be accessible only by the daemon user (mode 0600)",
                path.display()
            );
        }
    }
    Ok(())
}

fn parse_legacy_env(contents: &str) -> Vec<(String, String)> {
    contents
        .lines()
        .filter_map(|line| {
            let (name, value) = line.split_once('=')?;
            if !name.starts_with("USQUE_") {
                return None;
            }
            let value = value.trim();
            let value = value
                .strip_prefix('\'')
                .and_then(|value| value.strip_suffix('\''))
                .map(|value| value.replace("'\\''", "'"))
                .unwrap_or_else(|| value.to_owned());
            Some((name.to_owned(), value))
        })
        .collect()
}

fn config_secrets(config: &Config) -> Vec<&SecretRef> {
    let mut secrets = Vec::new();
    if let Some(token) = &config.web.bearer_token {
        secrets.push(token);
    }
    if let Some(token) = &config.masque.cloudflare_api_token {
        secrets.push(token);
    }
    for listener in &config.ingress.listeners {
        if let Some(auth) = &listener.auth {
            secrets.push(&auth.password);
        }
        for user in &listener.local_users {
            secrets.push(&user.password);
        }
        if let Some(shadowsocks) = &listener.shadowsocks {
            secrets.push(&shadowsocks.password);
        }
    }
    for tunnel in &config.masque.tunnels {
        secrets.push(&tunnel.identity.device_token);
        if let Some(access) = &tunnel.identity.access {
            if let Some(client_id) = &access.client_id {
                secrets.push(client_id);
            }
            if let Some(client_secret) = &access.client_secret {
                secrets.push(client_secret);
            }
            if let Some(assertion) = &access.assertion {
                secrets.push(assertion);
            }
        }
        if let usque_gateway_core::config::TunnelKind::Mesh(mesh) = &tunnel.kind
            && let Some(token) = &mesh.connector_token
        {
            secrets.push(token);
        }
    }
    for profile in &config.wireguard.profiles {
        secrets.push(&profile.private_key);
        for peer in &profile.peers {
            if let Some(key) = &peer.preshared_key {
                secrets.push(key);
            }
        }
    }
    secrets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_legacy_shell_values() {
        let values =
            parse_legacy_env("USQUE_ONE='simple'\nUSQUE_TWO='with'\\''quote'\nOTHER=value\n");
        assert_eq!(values[0], ("USQUE_ONE".to_owned(), "simple".to_owned()));
        assert_eq!(values[1], ("USQUE_TWO".to_owned(), "with'quote".to_owned()));
        assert_eq!(values.len(), 2);
    }

    #[test]
    fn encrypts_secrets_and_enforces_roles_and_sessions() {
        let directory =
            std::env::temp_dir().join(format!("usque-identity-{}", uuid::Uuid::new_v4()));
        let store = IdentityStore::open(&directory).expect("open identity store");
        store
            .put_secret("USQUE_TEST_SECRET", "plaintext-must-not-appear")
            .expect("write secret");
        assert_eq!(
            store
                .secret("USQUE_TEST_SECRET")
                .expect("read secret")
                .as_ref()
                .map(|value| value.as_str()),
            Some("plaintext-must-not-appear")
        );
        store
            .create_user("admin", "correct-horse-password", Role::Admin)
            .expect("create admin");
        store
            .create_user("proxy", "proxy-user-password", Role::ProxyUser)
            .expect("create proxy user");
        store
            .create_user("viewer", "viewer-user-password", Role::Viewer)
            .expect("create viewer");
        assert!(
            store
                .authenticate_web("admin", "correct-horse-password")
                .expect("admin login")
                .is_some()
        );
        assert!(
            store
                .authenticate_web("proxy", "proxy-user-password")
                .expect("proxy web rejection")
                .is_none()
        );
        assert!(
            store
                .authenticate_proxy("proxy", "proxy-user-password", &[])
                .expect("proxy login")
                .is_some()
        );
        assert!(
            store
                .authenticate_proxy("viewer", "viewer-user-password", &[])
                .expect("viewer proxy rejection")
                .is_none()
        );
        assert!(
            store
                .authenticate_web("admin", "wrong-password")
                .expect("wrong password rejection")
                .is_none()
        );
        let token = store.create_session("admin").expect("create session");
        assert_eq!(
            store
                .session(&token)
                .expect("read session")
                .map(|session| session.username)
                .as_deref(),
            Some("admin")
        );
        store
            .update_user("admin", None, None, Some("a-new-admin-password"))
            .expect("change password");
        assert!(
            store
                .session(&token)
                .expect("invalidated session")
                .is_none()
        );
        assert!(
            store
                .authenticate_web("admin", "a-new-admin-password")
                .expect("new password")
                .is_some()
        );
        let database = fs::read(directory.join("identity.redb")).expect("database bytes");
        assert!(
            !database
                .windows(25)
                .any(|window| window == b"plaintext-must-not-appear")
        );
        drop(store);
        let reopened = IdentityStore::open(&directory).expect("reopen store");
        assert_eq!(
            reopened
                .secret("USQUE_TEST_SECRET")
                .expect("reopened secret")
                .as_ref()
                .map(|value| value.as_str()),
            Some("plaintext-must-not-appear")
        );
        drop(reopened);
        fs::remove_dir_all(directory).expect("remove test database");
    }

    #[test]
    fn captive_users_and_client_grants_enforce_scope_and_revocation() {
        let directory =
            std::env::temp_dir().join(format!("usque-captive-identity-{}", uuid::Uuid::new_v4()));
        let store = IdentityStore::open(&directory).expect("open identity store");
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let listener_events = Arc::clone(&events);
        store.set_portal_grant_listener(move |change| {
            let event = match change {
                PortalGrantChange::Granted(grant) => {
                    format!("granted:{}:{}", grant.portal_id, grant.client_ip)
                }
                PortalGrantChange::Revoked {
                    portal_id,
                    client_ip,
                } => format!("revoked:{portal_id}:{client_ip}"),
            };
            listener_events
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push(event);
        });
        store
            .create_captive_user("guest", "guest-portal-password")
            .expect("create captive user");
        assert!(
            store
                .authenticate_web("guest", "guest-portal-password")
                .expect("web rejection")
                .is_none()
        );
        assert!(
            store
                .authenticate_proxy("guest", "guest-portal-password", &[])
                .expect("proxy rejection")
                .is_none()
        );
        assert!(
            store
                .authenticate_captive_user("guest", "guest-portal-password", &["guest".to_owned()])
                .expect("portal login")
                .is_some()
        );
        assert!(
            store
                .authenticate_captive_user("guest", "guest-portal-password", &["other".to_owned()])
                .expect("scope rejection")
                .is_none()
        );
        let client = "192.168.50.10".parse().expect("client IP");
        let grant = store
            .create_portal_grant("guest-portal", "guest", client, 60)
            .expect("create grant");
        assert_eq!(grant.username, "guest");
        assert!(
            store
                .portal_authorized("guest-portal", client, &[])
                .expect("authorized client")
                .is_some()
        );
        assert!(
            store
                .portal_authorized("other-portal", client, &[])
                .expect("wrong portal")
                .is_none()
        );
        assert_eq!(store.list_portal_grants().expect("list grants").len(), 1);
        store
            .update_captive_user("guest", Some(false), None)
            .expect("disable user");
        assert!(
            store
                .portal_authorized("guest-portal", client, &[])
                .expect("revoked grant")
                .is_none()
        );
        assert!(
            store
                .authenticate_captive_user("guest", "guest-portal-password", &[])
                .expect("disabled rejection")
                .is_none()
        );
        store
            .update_captive_user("guest", Some(true), Some("new-portal-password"))
            .expect("enable user");
        assert!(
            store
                .authenticate_captive_user("guest", "new-portal-password", &[])
                .expect("new password")
                .is_some()
        );
        store
            .create_portal_grant("guest-portal", "guest", client, 60)
            .expect("new grant");
        assert!(
            store
                .revoke_portal_grant("guest-portal", client)
                .expect("revoke grant")
        );
        assert!(store.list_portal_grants().expect("empty grants").is_empty());
        store
            .create_portal_grant("guest-portal", "guest", client, 60)
            .expect("bulk grant");
        store.clear_portal_grants().expect("clear grants");
        let events = events.lock().unwrap_or_else(|error| error.into_inner());
        assert_eq!(events.len(), 6);
        assert_eq!(
            events.first().map(String::as_str),
            Some("granted:guest-portal:192.168.50.10")
        );
        assert_eq!(
            events.last().map(String::as_str),
            Some("revoked:guest-portal:192.168.50.10")
        );
        drop(events);
        assert!(store.delete_captive_user("guest").expect("delete user"));
        drop(store);
        fs::remove_dir_all(directory).expect("remove test database");
    }

    #[test]
    fn persists_atomic_configuration_and_flows_for_thirty_days() {
        let directory =
            std::env::temp_dir().join(format!("usque-flow-identity-{}", uuid::Uuid::new_v4()));
        let store = IdentityStore::open(&directory).expect("open identity store");
        let config: Config = serde_yaml::from_str(include_str!("../../../config.example.yaml"))
            .expect("template configuration");
        for secret in config_secrets(&config) {
            store
                .put_secret(&secret.env, "test-secret-value")
                .expect("seed configuration secret");
        }
        assert_eq!(
            store.save_config(&config).expect("initial configuration"),
            1
        );
        assert_eq!(
            store
                .save_config(&config)
                .expect("next configuration revision"),
            2
        );

        let flow = usque_gateway_core::FlowMetadata::new(
            usque_gateway_core::Protocol::Tcp,
            "test",
            std::net::SocketAddr::from(([192, 168, 50, 10], 50000)),
            usque_gateway_core::TargetAddress::Domain {
                host: "sensitive-flow-host.example".to_owned(),
                port: 443,
            },
        );
        let mut recent = FlowEvent::decision(&flow, "allow", "test");
        recent.timestamp = now().to_string();
        let mut expired = FlowEvent::decision(&flow, "allow", "test");
        expired.timestamp = now()
            .saturating_sub(FLOW_RETENTION_SECONDS + 60)
            .to_string();
        assert_eq!(
            store
                .append_flow_events(&[recent, expired])
                .expect("append flows"),
            2
        );
        assert_eq!(store.flow_count().expect("flow count"), 2);
        assert_eq!(
            store
                .flow_events_since(now().saturating_sub(60))
                .expect("recent flows")
                .len(),
            1
        );
        let database = fs::read(directory.join("identity.redb")).expect("database bytes");
        assert!(
            !database
                .windows(27)
                .any(|window| window == b"sensitive-flow-host.example")
        );
        assert_eq!(store.purge_expired_flows().expect("purge flows"), 1);
        assert_eq!(store.flow_count().expect("remaining flow count"), 1);
        drop(store);

        let reopened = IdentityStore::open(&directory).expect("reopen store");
        assert_eq!(
            reopened
                .load_config()
                .expect("load configuration")
                .map(|config| config.version),
            Some(1)
        );
        assert_eq!(reopened.flow_count().expect("reopened flow count"), 1);
        drop(reopened);
        fs::remove_dir_all(directory).expect("remove test database");
    }

    #[test]
    fn imports_application_catalog_and_svg_icons() {
        let directory =
            std::env::temp_dir().join(format!("usque-app-catalog-{}", uuid::Uuid::new_v4()));
        let store = IdentityStore::open(&directory).expect("open identity store");
        let definitions = vec![ApplicationDefinition {
            id: 1,
            human_id: "exampleApp".to_owned(),
            name: "Example App".to_owned(),
            application_type: None,
            application_type_description: None,
            hostnames: vec!["example.com".to_owned()],
            support_domains: vec![],
            port_protocols: vec![],
            ip_subnets: vec![],
        }];
        let icons = vec![ApplicationIcon {
            slug: "example-app".to_owned(),
            human_id: "exampleApp".to_owned(),
            name: "Example App".to_owned(),
            source_url: "https://example.com/icon.svg".to_owned(),
            bytes: 42,
        }];
        store
            .put_object(
                "definitions-000.json",
                "cloudflare_application_definitions",
                &serde_json::to_vec(&definitions).expect("definitions"),
            )
            .expect("store definitions");
        store
            .put_object(
                "icons.json",
                "cloudflare_application_icons",
                &serde_json::to_vec(&icons).expect("icons"),
            )
            .expect("store icon manifest");
        store
            .put_object(
                "app-icon-example-app.svg",
                "image/svg+xml",
                b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>",
            )
            .expect("store SVG");
        store
            .refresh_application_catalog()
            .expect("refresh catalog");
        assert_eq!(
            usque_gateway_core::classification::domain_application("api.example.com").as_deref(),
            Some("Example App")
        );
        assert_eq!(
            usque_gateway_core::classification::application_icon_slug("Example App").as_deref(),
            Some("example-app")
        );
        assert!(
            store
                .application_icon("example-app")
                .expect("load SVG")
                .is_some()
        );
        drop(store);
        let reopened = IdentityStore::open(&directory).expect("reopen store");
        assert_eq!(
            usque_gateway_core::classification::domain_application("api.example.com").as_deref(),
            Some("Example App")
        );
        drop(reopened);
        usque_gateway_core::classification::install_application_catalog(&[], &[]);
        fs::remove_dir_all(directory).expect("remove test database");
    }
}

#[cfg(test)]
mod mitm_tests {
    use super::*;
    use crate::model::{
        MitmDirection, MitmMessageKind, MitmPacketDirection, MitmSavedResponseMatcher,
    };

    fn flow(id: &str, started_at: u64) -> MitmFlowRecord {
        let mut flow = MitmFlowRecord::new(id, "profile-a", started_at);
        flow.protocol = "http/1.1".to_owned();
        flow.host = Some("example.com".to_owned());
        flow.url = Some(format!("https://example.com/{id}"));
        flow.api_path = Some(format!("/{id}"));
        flow.method = Some("GET".to_owned());
        flow.status = Some(200);
        flow
    }

    fn message(flow_id: &str, sequence: u64) -> MitmMessageRecord {
        MitmMessageRecord {
            flow_id: flow_id.to_owned(),
            sequence,
            timestamp: now(),
            kind: MitmMessageKind::HttpRequest,
            direction: MitmDirection::ClientToServer,
            headers: vec![MitmHeader {
                name: "accept".to_owned(),
                value: "*/*".to_owned(),
            }],
            original_headers: Vec::new(),
            method: Some("GET".to_owned()),
            url: Some("https://example.com/".to_owned()),
            status: None,
            body_sequence: Some(sequence),
            truncated: false,
        }
    }

    fn body(flow_id: &str, data: Vec<u8>) -> MitmBodyRecord {
        MitmBodyRecord {
            flow_id: flow_id.to_owned(),
            sequence: 1,
            kind: MitmBodyKind::Request,
            variant: MitmPayloadVariant::Original,
            content_type: Some("application/octet-stream".to_owned()),
            original_len: data.len() as u64,
            truncated: false,
            data,
        }
    }

    fn packet(flow_id: &str, data: Vec<u8>) -> MitmPacketRecord {
        MitmPacketRecord {
            flow_id: flow_id.to_owned(),
            sequence: 1,
            timestamp: now(),
            direction: MitmPacketDirection::Outbound,
            source: None,
            destination: None,
            protocol: Some(6),
            tcp_flags: Some(0x18),
            tcp_sequence: Some(42),
            original_len: data.len() as u64,
            truncated: false,
            data,
        }
    }

    fn saved(id: &str, created_at: u64, body: Vec<u8>) -> MitmSavedResponse {
        MitmSavedResponse {
            id: id.to_owned(),
            profile_id: "profile-a".to_owned(),
            name: "saved response".to_owned(),
            created_at,
            updated_at: created_at,
            matcher: MitmSavedResponseMatcher {
                method: "GET".to_owned(),
                scheme: "https".to_owned(),
                authority: "example.com".to_owned(),
                port: Some(443),
                path: "/".to_owned(),
                query: None,
                client_ip: None,
                request_body_sha256: None,
            },
            status: 200,
            headers: vec![MitmHeader {
                name: "content-type".to_owned(),
                value: "application/octet-stream".to_owned(),
            }],
            body,
        }
    }

    #[test]
    fn mitm_ca_and_binary_payloads_are_encrypted_and_reopen() {
        let directory =
            std::env::temp_dir().join(format!("usque-mitm-encryption-{}", uuid::Uuid::new_v4()));
        let store = IdentityStore::open(&directory).expect("open identity store");
        let certificate = b"test-ca-certificate-private-marker";
        let private_key = b"test-ca-private-key-plaintext-marker";
        let metadata = store
            .put_mitm_ca(
                certificate,
                private_key,
                now().saturating_sub(60),
                now() + 3600,
                MITM_CA_ALGORITHM,
            )
            .expect("store CA");
        assert_eq!(metadata.generation, 1);
        assert_eq!(metadata.certificate_sha256.len(), 64);
        assert_eq!(
            store.mitm_ca_certificate().expect("public CA").as_deref(),
            Some(certificate.as_slice())
        );
        assert_eq!(
            store
                .mitm_ca_material()
                .expect("CA material")
                .expect("active CA")
                .private_key_pkcs8
                .as_slice(),
            private_key
        );
        assert_eq!(
            store
                .put_mitm_ca(
                    certificate,
                    private_key,
                    now().saturating_sub(60),
                    now() + 3600,
                    MITM_CA_ALGORITHM
                )
                .expect("rotate CA")
                .generation,
            2
        );

        let retention = MitmRetentionPolicy::default();
        store
            .put_mitm_flow(&flow("flow-a", now()), &retention)
            .expect("store flow");
        store
            .put_mitm_message(&message("flow-a", 1), &retention)
            .expect("store message");
        let plaintext_body = vec![0, 1, 2, 3, 4, 0xff, b'X'];
        store
            .put_mitm_body(&body("flow-a", plaintext_body.clone()), 4, &retention)
            .expect("store body");
        let plaintext_packet = b"raw-packet-plaintext-marker".to_vec();
        store
            .put_mitm_packet(&packet("flow-a", plaintext_packet.clone()), 8, &retention)
            .expect("store packet");
        store
            .put_mitm_message(&message("flow-a", 1), &retention)
            .expect("update message");
        store
            .put_mitm_body(&body("flow-a", plaintext_body.clone()), 4, &retention)
            .expect("update body");
        store
            .put_mitm_packet(&packet("flow-a", plaintext_packet.clone()), 8, &retention)
            .expect("update packet");

        let stored_body = store
            .mitm_body(
                "flow-a",
                1,
                MitmBodyKind::Request,
                MitmPayloadVariant::Original,
            )
            .expect("read body")
            .expect("stored body");
        assert_eq!(stored_body.data, plaintext_body[..4]);
        assert!(stored_body.truncated);
        assert_eq!(stored_body.original_len, plaintext_body.len() as u64);
        let packet_metadata = store
            .mitm_packets("flow-a", None, 10)
            .expect("read packets")
            .remove(0);
        assert_eq!(packet_metadata.captured_len, 8);
        assert!(packet_metadata.truncated);
        let stored_packet = store
            .mitm_packet("flow-a", 1)
            .expect("read packet")
            .expect("packet exists");
        assert_eq!(stored_packet.data, plaintext_packet[..8]);
        let stats = store.mitm_storage_stats().expect("storage stats");
        assert_eq!(
            (stats.flows, stats.messages, stats.bodies, stats.packets),
            (1, 1, 1, 1)
        );

        let body_key = mitm_body_storage_key(
            "flow-a",
            1,
            MitmBodyKind::Request,
            MitmPayloadVariant::Original,
        );
        let read = store.inner.db.begin_read().expect("read transaction");
        let table = read.open_table(MITM_BODIES).expect("body table");
        let encrypted = table
            .get(body_key.as_slice())
            .expect("body value")
            .expect("body exists")
            .value()
            .to_vec();
        assert!(
            store
                .decrypt_blob::<MitmBodyRecord>("mitm-packet:v1", body_key, &encrypted)
                .is_err()
        );
        drop(table);
        drop(read);

        let database = fs::read(directory.join("identity.redb")).expect("database bytes");
        for plaintext in [
            certificate.as_slice(),
            private_key.as_slice(),
            plaintext_body.as_slice(),
            plaintext_packet.as_slice(),
        ] {
            assert!(
                !database
                    .windows(plaintext.len())
                    .any(|window| window == plaintext)
            );
        }
        drop(store);
        let reopened = IdentityStore::open(&directory).expect("reopen identity store");
        assert_eq!(
            reopened
                .mitm_ca_metadata()
                .expect("CA metadata")
                .expect("active CA")
                .generation,
            2
        );
        assert_eq!(
            reopened
                .mitm_body(
                    "flow-a",
                    1,
                    MitmBodyKind::Request,
                    MitmPayloadVariant::Original
                )
                .expect("reopened body")
                .expect("body exists")
                .data,
            plaintext_body[..4]
        );
        assert_eq!(
            reopened.mitm_storage_stats().expect("reopened stats"),
            stats
        );
        drop(reopened);
        fs::remove_dir_all(directory).expect("remove test database");
    }

    #[test]
    fn mitm_flow_keyset_pagination_is_stable_and_filtered() {
        let directory =
            std::env::temp_dir().join(format!("usque-mitm-pagination-{}", uuid::Uuid::new_v4()));
        let store = IdentityStore::open(&directory).expect("open identity store");
        let retention = MitmRetentionPolicy::default();
        let base = now().saturating_sub(20);
        for index in 0..6 {
            store
                .put_mitm_flow(&flow(&format!("flow-{index}"), base + index), &retention)
                .expect("store flow");
        }
        let first = store
            .list_mitm_flows(&MitmFlowQuery {
                limit: Some(2),
                ..MitmFlowQuery::default()
            })
            .expect("first page");
        assert_eq!(
            first
                .flows
                .iter()
                .map(|flow| flow.id.as_str())
                .collect::<Vec<_>>(),
            ["flow-5", "flow-4"]
        );
        assert!(first.next_cursor.is_some());
        store
            .put_mitm_flow(&flow("flow-new", base + 20), &retention)
            .expect("concurrent insert");
        let second = store
            .list_mitm_flows(&MitmFlowQuery {
                cursor: first.next_cursor,
                limit: Some(2),
                ..MitmFlowQuery::default()
            })
            .expect("second page");
        assert_eq!(
            second
                .flows
                .iter()
                .map(|flow| flow.id.as_str())
                .collect::<Vec<_>>(),
            ["flow-3", "flow-2"]
        );
        let third = store
            .list_mitm_flows(&MitmFlowQuery {
                cursor: second.next_cursor,
                limit: Some(2),
                ..MitmFlowQuery::default()
            })
            .expect("third page");
        assert_eq!(
            third
                .flows
                .iter()
                .map(|flow| flow.id.as_str())
                .collect::<Vec<_>>(),
            ["flow-1", "flow-0"]
        );
        assert!(third.next_cursor.is_none());

        let mut matching = flow("matching", base + 30);
        matching.profile_id = "profile-b".to_owned();
        matching.host = Some("API.Example.COM".to_owned());
        matching.method = Some("POST".to_owned());
        matching.api_path = Some("/v1/Items".to_owned());
        matching.status = Some(201);
        matching.modified = true;
        matching.replayed = true;
        store
            .put_mitm_flow(&matching, &retention)
            .expect("store matching flow");
        let filtered = store
            .list_mitm_flows(&MitmFlowQuery {
                profile_id: Some("profile-b".to_owned()),
                host: Some("api.example.com".to_owned()),
                path_contains: Some("items".to_owned()),
                method: Some("post".to_owned()),
                status: Some(201),
                modified: Some(true),
                replayed: Some(true),
                ..MitmFlowQuery::default()
            })
            .expect("filtered page");
        assert_eq!(filtered.flows, vec![matching]);
        assert!(
            store
                .list_mitm_flows(&MitmFlowQuery {
                    cursor: Some("not a cursor".to_owned()),
                    ..MitmFlowQuery::default()
                })
                .is_err()
        );
        drop(store);
        fs::remove_dir_all(directory).expect("remove test database");
    }

    #[test]
    fn mitm_retention_enforces_age_count_bytes_and_zero() {
        let directory =
            std::env::temp_dir().join(format!("usque-mitm-retention-{}", uuid::Uuid::new_v4()));
        let store = IdentityStore::open(&directory).expect("open identity store");
        let mut retention = MitmRetentionPolicy {
            max_age_seconds: 1000,
            cleanup_batch_size: 1,
            ..MitmRetentionPolicy::default()
        };
        store
            .put_mitm_flow(&flow("old", now() - 100), &retention)
            .expect("store old flow");
        store
            .put_mitm_message(&message("old", 1), &retention)
            .expect("store old message");
        store
            .put_mitm_body(&body("old", b"old-body".to_vec()), 1024, &retention)
            .expect("store old body");
        store
            .put_mitm_packet(&packet("old", b"old-packet".to_vec()), 1024, &retention)
            .expect("store old packet");
        store
            .put_mitm_flow(&flow("recent", now()), &retention)
            .expect("store recent flow");
        retention.max_age_seconds = 50;
        let cleanup = store.cleanup_mitm_storage(&retention).expect("age cleanup");
        assert_eq!(
            (
                cleanup.flows,
                cleanup.messages,
                cleanup.bodies,
                cleanup.packets
            ),
            (1, 1, 1, 1)
        );
        assert!(store.mitm_flow("old").expect("old flow lookup").is_none());
        assert!(
            store
                .mitm_flow("recent")
                .expect("recent flow lookup")
                .is_some()
        );

        retention.max_age_seconds = 1000;
        retention.max_flows = 2;
        for id in ["one", "two", "three"] {
            store
                .put_mitm_flow(&flow(id, now()), &retention)
                .expect("count-limited flow");
        }
        assert_eq!(store.mitm_storage_stats().expect("count stats").flows, 2);
        let before = store
            .mitm_storage_stats()
            .expect("byte stats")
            .ciphertext_bytes;
        retention.max_flows = 10;
        retention.max_ciphertext_bytes = before - 1;
        let cleanup = store
            .cleanup_mitm_storage(&retention)
            .expect("byte cleanup");
        assert_eq!(cleanup.flows, 1);
        assert!(
            store
                .mitm_storage_stats()
                .expect("remaining bytes")
                .ciphertext_bytes
                < before
        );

        retention.max_age_seconds = 0;
        retention.max_ciphertext_bytes = MitmRetentionPolicy::default().max_ciphertext_bytes;
        let result = store
            .put_mitm_flow(&flow("memory-only", now()), &retention)
            .expect("zero-retention write");
        assert!(!result.stored);
        assert_eq!(store.mitm_storage_stats().expect("empty stats").flows, 0);
        assert!(
            store
                .mitm_storage_stats()
                .expect("deletion stats")
                .deleted
                .flows
                >= 3
        );
        drop(store);
        fs::remove_dir_all(directory).expect("remove test database");
    }

    #[test]
    fn mitm_saved_responses_survive_flow_retention_and_have_independent_quotas() {
        let directory =
            std::env::temp_dir().join(format!("usque-mitm-saved-{}", uuid::Uuid::new_v4()));
        let store = IdentityStore::open(&directory).expect("open identity store");
        let retention = MitmRetentionPolicy::default();
        store
            .put_mitm_flow(&flow("flow-a", now()), &retention)
            .expect("store flow");
        let first = saved("saved-a", now().saturating_sub(20), vec![0, 1, 2, 0xff]);
        store
            .put_mitm_saved_response(&first, 1024, &retention)
            .expect("save response");
        store
            .put_mitm_saved_response(&first, 1024, &retention)
            .expect("update saved response");
        assert_eq!(
            store
                .mitm_storage_stats()
                .expect("saved stats")
                .saved_responses,
            1
        );
        assert!(store.delete_mitm_flow("flow-a").expect("delete flow"));
        assert_eq!(
            store
                .mitm_saved_response("saved-a")
                .expect("load saved")
                .expect("saved exists")
                .body,
            first.body
        );
        assert_eq!(
            store
                .list_mitm_saved_responses(Some("profile-a"))
                .expect("list saved")[0]
                .body_len,
            4
        );

        let zero_flow_retention = MitmRetentionPolicy {
            max_age_seconds: 0,
            ..MitmRetentionPolicy::default()
        };
        store
            .cleanup_mitm_storage(&zero_flow_retention)
            .expect("purge flows only");
        assert!(
            store
                .mitm_saved_response("saved-a")
                .expect("saved survives")
                .is_some()
        );

        let second = saved("saved-b", now(), b"new-body".to_vec());
        store
            .put_mitm_saved_response(&second, 1024, &retention)
            .expect("save second response");
        let no_saved_cleanup = MitmRetentionPolicy {
            max_saved_responses: 0,
            max_saved_response_bytes: 0,
            ..MitmRetentionPolicy::default()
        };
        let cleanup = store
            .cleanup_mitm_storage(&no_saved_cleanup)
            .expect("periodic cleanup is non-destructive for saves");
        assert_eq!(cleanup.saved_responses, 0);
        assert_eq!(
            store
                .mitm_storage_stats()
                .expect("saved stats")
                .saved_responses,
            2
        );
        assert!(
            store
                .mitm_saved_response("saved-a")
                .expect("saved A retained")
                .is_some()
        );
        assert!(
            store
                .mitm_saved_response("saved-b")
                .expect("saved B retained")
                .is_some()
        );

        let count_quota = MitmRetentionPolicy {
            max_saved_responses: 1,
            ..MitmRetentionPolicy::default()
        };
        let before_failed_save = store
            .mitm_storage_stats()
            .expect("stats before failed save");
        let third = saved("saved-c", now(), b"third-body".to_vec());
        assert!(
            store
                .put_mitm_saved_response(&third, 1024, &count_quota)
                .is_err()
        );
        assert_eq!(
            store.mitm_storage_stats().expect("stats after failed save"),
            before_failed_save
        );
        assert!(
            store
                .mitm_saved_response("saved-a")
                .expect("saved A intact")
                .is_some()
        );
        assert!(
            store
                .mitm_saved_response("saved-b")
                .expect("saved B intact")
                .is_some()
        );
        assert!(
            store
                .mitm_saved_response("saved-c")
                .expect("failed save absent")
                .is_none()
        );

        let byte_quota = MitmRetentionPolicy {
            max_saved_response_bytes: before_failed_save.saved_response_bytes,
            ..MitmRetentionPolicy::default()
        };
        let mut larger = first.clone();
        larger.body = vec![0x5a; 4096];
        assert!(
            store
                .put_mitm_saved_response(&larger, 8192, &byte_quota)
                .is_err()
        );
        assert_eq!(
            store
                .mitm_storage_stats()
                .expect("stats after failed update"),
            before_failed_save
        );
        assert_eq!(
            store
                .mitm_saved_response("saved-a")
                .expect("load original")
                .expect("original retained")
                .body,
            first.body
        );
        assert!(
            store
                .delete_mitm_saved_response("saved-a")
                .expect("delete saved A")
        );
        assert!(
            store
                .delete_mitm_saved_response("saved-b")
                .expect("delete saved B")
        );
        assert_eq!(
            store
                .mitm_storage_stats()
                .expect("empty saved stats")
                .saved_responses,
            0
        );
        drop(store);
        fs::remove_dir_all(directory).expect("remove test database");
    }
}

#[cfg(test)]
mod mitm_profile_retention_tests {
    use super::*;
    use crate::model::{
        MitmDirection, MitmMessageKind, MitmPacketDirection, MitmSavedResponseMatcher,
    };

    fn profile_flow(profile_id: &str, id: &str, started_at: u64) -> MitmFlowRecord {
        MitmFlowRecord::new(id, profile_id, started_at)
    }

    fn profile_message(flow_id: &str) -> MitmMessageRecord {
        MitmMessageRecord {
            flow_id: flow_id.to_owned(),
            sequence: 1,
            timestamp: now(),
            kind: MitmMessageKind::HttpRequest,
            direction: MitmDirection::ClientToServer,
            headers: Vec::new(),
            original_headers: Vec::new(),
            method: None,
            url: None,
            status: None,
            body_sequence: Some(1),
            truncated: false,
        }
    }

    fn profile_body(flow_id: &str) -> MitmBodyRecord {
        MitmBodyRecord {
            flow_id: flow_id.to_owned(),
            sequence: 1,
            kind: MitmBodyKind::Request,
            variant: MitmPayloadVariant::Original,
            content_type: None,
            original_len: 4,
            truncated: false,
            data: flow_id.as_bytes()[..4].to_vec(),
        }
    }

    fn profile_packet(flow_id: &str) -> MitmPacketRecord {
        MitmPacketRecord {
            flow_id: flow_id.to_owned(),
            sequence: 1,
            timestamp: now(),
            direction: MitmPacketDirection::Outbound,
            source: None,
            destination: None,
            protocol: None,
            tcp_flags: None,
            tcp_sequence: None,
            original_len: 4,
            truncated: false,
            data: flow_id.as_bytes()[..4].to_vec(),
        }
    }

    fn profile_saved(profile_id: &str, id: &str) -> MitmSavedResponse {
        MitmSavedResponse {
            id: id.to_owned(),
            profile_id: profile_id.to_owned(),
            name: id.to_owned(),
            created_at: now(),
            updated_at: now(),
            matcher: MitmSavedResponseMatcher {
                method: "GET".to_owned(),
                scheme: "https".to_owned(),
                authority: "example.com".to_owned(),
                port: Some(443),
                path: "/".to_owned(),
                query: None,
                client_ip: None,
                request_body_sha256: None,
            },
            status: 200,
            headers: Vec::new(),
            body: b"saved".to_vec(),
        }
    }

    fn capture_scoped(
        store: &IdentityStore,
        flow: &MitmFlowRecord,
        global: &MitmRetentionPolicy,
        profile: &MitmRetentionPolicy,
    ) {
        store
            .put_mitm_flow_scoped(flow, global, profile)
            .expect("scoped flow");
        store
            .put_mitm_message_scoped(&profile_message(&flow.id), global, profile)
            .expect("scoped message");
        store
            .put_mitm_body_scoped(&profile_body(&flow.id), 1024, global, profile)
            .expect("scoped body");
        store
            .put_mitm_packet_scoped(&profile_packet(&flow.id), 1024, global, profile)
            .expect("scoped packet");
    }

    fn profile_stats(store: &IdentityStore, profile_id: &str) -> MitmProfileStorageStats {
        store
            .list_mitm_profile_storage_stats()
            .expect("profile stats")
            .into_iter()
            .find(|stats| stats.profile_id == profile_id)
            .expect("requested profile stats")
    }

    fn assert_capture_exists(store: &IdentityStore, flow_id: &str) {
        assert!(store.mitm_flow(flow_id).expect("flow exists").is_some());
        assert_eq!(
            store
                .mitm_messages(flow_id, None, 10)
                .expect("messages")
                .len(),
            1
        );
        assert!(
            store
                .mitm_body(
                    flow_id,
                    1,
                    MitmBodyKind::Request,
                    MitmPayloadVariant::Original
                )
                .expect("body")
                .is_some()
        );
        assert!(store.mitm_packet(flow_id, 1).expect("packet").is_some());
    }

    #[test]
    fn profile_retention_does_not_evict_other_profiles_or_saved_responses() {
        let directory = std::env::temp_dir().join(format!(
            "usque-mitm-profile-retention-{}",
            uuid::Uuid::new_v4()
        ));
        let store = IdentityStore::open(&directory).expect("open identity store");
        let global = MitmRetentionPolicy::default();
        let relaxed = MitmRetentionPolicy {
            max_age_seconds: 1000,
            cleanup_batch_size: 1,
            ..MitmRetentionPolicy::default()
        };
        capture_scoped(
            &store,
            &profile_flow("profile-a", "a-old", now() - 100),
            &global,
            &relaxed,
        );
        capture_scoped(
            &store,
            &profile_flow("profile-b", "b-old", now() - 100),
            &global,
            &relaxed,
        );
        store
            .put_mitm_saved_response(&profile_saved("profile-a", "saved-a"), 1024, &global)
            .expect("saved A");
        store
            .put_mitm_saved_response(&profile_saved("profile-b", "saved-b"), 1024, &global)
            .expect("saved B");
        drop(store);

        let store = IdentityStore::open(&directory).expect("reopen identity store");
        let short = MitmRetentionPolicy {
            max_age_seconds: 50,
            cleanup_batch_size: 1,
            ..MitmRetentionPolicy::default()
        };
        let cleanup = store
            .cleanup_mitm_profile("profile-a", &short)
            .expect("scoped age cleanup");
        assert_eq!(
            (
                cleanup.flows,
                cleanup.messages,
                cleanup.bodies,
                cleanup.packets
            ),
            (1, 1, 1, 1)
        );
        assert_eq!(cleanup.saved_responses, 0);
        assert!(store.mitm_flow("a-old").expect("A expired").is_none());
        assert_capture_exists(&store, "b-old");
        assert_eq!(
            store
                .mitm_storage_stats()
                .expect("saved stats")
                .saved_responses,
            2
        );

        capture_scoped(
            &store,
            &profile_flow("profile-a", "a-count-1", now() - 10),
            &global,
            &relaxed,
        );
        capture_scoped(
            &store,
            &profile_flow("profile-b", "b-count", now()),
            &global,
            &relaxed,
        );
        let one_flow = MitmRetentionPolicy {
            max_flows: 1,
            cleanup_batch_size: 1,
            ..MitmRetentionPolicy::default()
        };
        capture_scoped(
            &store,
            &profile_flow("profile-a", "a-count-2", now()),
            &global,
            &one_flow,
        );
        assert_eq!(profile_stats(&store, "profile-a").flows, 1);
        assert!(
            store
                .mitm_flow("a-count-1")
                .expect("old A evicted")
                .is_none()
        );
        assert_capture_exists(&store, "a-count-2");
        assert_eq!(profile_stats(&store, "profile-b").flows, 2);
        assert_capture_exists(&store, "b-old");
        assert_capture_exists(&store, "b-count");
        assert_eq!(
            store
                .mitm_storage_stats()
                .expect("saved stats")
                .saved_responses,
            2
        );

        let a_bytes = profile_stats(&store, "profile-a").ciphertext_bytes;
        let b_stats = profile_stats(&store, "profile-b");
        let byte_limit = MitmRetentionPolicy {
            max_ciphertext_bytes: a_bytes - 1,
            cleanup_batch_size: 1,
            ..MitmRetentionPolicy::default()
        };
        let cleanup = store
            .cleanup_mitm_profile("profile-a", &byte_limit)
            .expect("scoped byte cleanup");
        assert_eq!(cleanup.flows, 1);
        assert_eq!(cleanup.saved_responses, 0);
        assert_eq!(profile_stats(&store, "profile-a").flows, 0);
        assert_eq!(profile_stats(&store, "profile-b"), b_stats);
        assert!(
            store
                .mitm_saved_response("saved-a")
                .expect("saved A survives")
                .is_some()
        );
        assert!(
            store
                .mitm_saved_response("saved-b")
                .expect("saved B survives")
                .is_some()
        );
        drop(store);
        fs::remove_dir_all(directory).expect("remove test database");
    }

    #[test]
    fn scoped_append_still_enforces_global_retention() {
        let directory =
            std::env::temp_dir().join(format!("usque-mitm-scoped-global-{}", uuid::Uuid::new_v4()));
        let store = IdentityStore::open(&directory).expect("open identity store");
        let global = MitmRetentionPolicy {
            max_flows: 2,
            ..MitmRetentionPolicy::default()
        };
        let profile = MitmRetentionPolicy {
            max_flows: 10,
            ..MitmRetentionPolicy::default()
        };
        store
            .put_mitm_flow_scoped(
                &profile_flow("profile-b", "b-oldest", now() - 20),
                &global,
                &profile,
            )
            .expect("B flow");
        store
            .put_mitm_flow_scoped(
                &profile_flow("profile-a", "a-first", now() - 10),
                &global,
                &profile,
            )
            .expect("first A flow");
        let result = store
            .put_mitm_flow_scoped(
                &profile_flow("profile-a", "a-second", now()),
                &global,
                &profile,
            )
            .expect("second A flow");
        assert!(result.stored);
        assert_eq!(result.cleanup.flows, 1);
        assert!(
            store
                .mitm_flow("b-oldest")
                .expect("global oldest evicted")
                .is_none()
        );
        assert!(
            store
                .mitm_flow("a-first")
                .expect("first A retained")
                .is_some()
        );
        assert!(
            store
                .mitm_flow("a-second")
                .expect("second A retained")
                .is_some()
        );
        assert_eq!(store.mitm_storage_stats().expect("global stats").flows, 2);
        drop(store);
        fs::remove_dir_all(directory).expect("remove test database");
    }
}

#[cfg(test)]
mod mitm_audit_tests {
    use super::*;
    use crate::model::{MitmDirection, MitmMessageKind, MitmSavedResponseMatcher};

    #[test]
    fn reopen_never_applies_default_mitm_retention() {
        let directory = std::env::temp_dir().join(format!(
            "usque-mitm-reopen-retention-{}",
            uuid::Uuid::new_v4()
        ));
        let store = IdentityStore::open(&directory).expect("open identity store");
        let older_than_default = now() - 30 * 24 * 60 * 60;
        let retention = MitmRetentionPolicy {
            max_age_seconds: 60 * 24 * 60 * 60,
            ..MitmRetentionPolicy::default()
        };
        store
            .put_mitm_flow(
                &MitmFlowRecord::new("old-flow", "profile-a", older_than_default),
                &retention,
            )
            .expect("store old flow");
        drop(store);

        let reopened = IdentityStore::open(&directory).expect("reopen identity store");
        assert!(
            reopened
                .mitm_flow("old-flow")
                .expect("old flow survives reopen")
                .is_some()
        );
        assert_eq!(reopened.mitm_storage_stats().expect("stats").flows, 1);
        drop(reopened);
        fs::remove_dir_all(directory).expect("remove test database");
    }

    #[test]
    fn original_and_forwarded_headers_persist_and_old_messages_default() {
        let directory = std::env::temp_dir().join(format!(
            "usque-mitm-original-headers-{}",
            uuid::Uuid::new_v4()
        ));
        let store = IdentityStore::open(&directory).expect("open identity store");
        let retention = MitmRetentionPolicy::default();
        store
            .put_mitm_flow(
                &MitmFlowRecord::new("flow-a", "profile-a", now()),
                &retention,
            )
            .expect("store flow");
        let message = MitmMessageRecord {
            flow_id: "flow-a".to_owned(),
            sequence: 1,
            timestamp: now(),
            kind: MitmMessageKind::HttpRequest,
            direction: MitmDirection::ClientToServer,
            headers: vec![MitmHeader {
                name: "x-example".to_owned(),
                value: "forwarded".to_owned(),
            }],
            original_headers: vec![MitmHeader {
                name: "x-example".to_owned(),
                value: "original".to_owned(),
            }],
            method: Some("GET".to_owned()),
            url: None,
            status: None,
            body_sequence: None,
            truncated: false,
        };
        store
            .put_mitm_message(&message, &retention)
            .expect("store message");
        let stored = store
            .mitm_messages("flow-a", None, 10)
            .expect("read messages")
            .remove(0);
        assert_eq!(stored.headers, message.headers);
        assert_eq!(stored.original_headers, message.original_headers);

        let mut legacy_json = serde_json::to_value(&message).expect("serialize message");
        legacy_json
            .as_object_mut()
            .expect("message object")
            .remove("original_headers");
        let legacy: MitmMessageRecord =
            serde_json::from_value(legacy_json).expect("deserialize legacy message");
        assert!(legacy.original_headers.is_empty());
        assert_eq!(legacy.headers, message.headers);
        drop(store);
        fs::remove_dir_all(directory).expect("remove test database");
    }

    #[test]
    fn ca_snapshot_restore_is_exact_and_validated() {
        let directory =
            std::env::temp_dir().join(format!("usque-mitm-ca-restore-{}", uuid::Uuid::new_v4()));
        let store = IdentityStore::open(&directory).expect("open identity store");
        let original_certificate = b"original-ca-certificate";
        let original_key = b"original-ca-private-key";
        store
            .put_mitm_ca(
                original_certificate,
                original_key,
                now() - 60,
                now() + 3600,
                MITM_CA_ALGORITHM,
            )
            .expect("store original CA");
        let mut snapshot = store
            .mitm_ca_material()
            .expect("snapshot")
            .expect("original CA");
        store
            .put_mitm_ca(
                b"rotated-ca-certificate",
                b"rotated-ca-private-key",
                now() - 30,
                now() + 7200,
                MITM_CA_ALGORITHM,
            )
            .expect("rotate CA");
        assert_eq!(
            store
                .mitm_ca_metadata()
                .expect("metadata")
                .expect("active CA")
                .generation,
            2
        );

        let fingerprint = snapshot.metadata.certificate_sha256.clone();
        snapshot.metadata.certificate_sha256 = "invalid".to_owned();
        assert!(store.restore_mitm_ca(&snapshot).is_err());
        assert_eq!(
            store
                .mitm_ca_metadata()
                .expect("metadata")
                .expect("active CA")
                .generation,
            2
        );
        snapshot.metadata.certificate_sha256 = fingerprint;
        store
            .restore_mitm_ca(&snapshot)
            .expect("restore exact snapshot");
        let restored = store
            .mitm_ca_material()
            .expect("restored material")
            .expect("active CA");
        assert_eq!(restored.metadata, snapshot.metadata);
        assert_eq!(restored.certificate_der, original_certificate);
        assert_eq!(restored.private_key_pkcs8.as_slice(), original_key);
        drop(store);
        fs::remove_dir_all(directory).expect("remove test database");
    }

    #[test]
    fn selective_age_purge_supports_profile_scope_and_retains_saved_responses() {
        let directory =
            std::env::temp_dir().join(format!("usque-mitm-age-purge-{}", uuid::Uuid::new_v4()));
        let store = IdentityStore::open(&directory).expect("open identity store");
        let retention = MitmRetentionPolicy::default();
        let cutoff = now() - 50;
        for (id, profile, timestamp) in [
            ("a-old", "profile-a", now() - 100),
            ("a-boundary", "profile-a", cutoff),
            ("b-old", "profile-b", now() - 100),
            ("b-new", "profile-b", now()),
        ] {
            store
                .put_mitm_flow(&MitmFlowRecord::new(id, profile, timestamp), &retention)
                .expect("store flow");
        }
        let saved = MitmSavedResponse {
            id: "saved-a".to_owned(),
            profile_id: "profile-a".to_owned(),
            name: "saved".to_owned(),
            created_at: now(),
            updated_at: now(),
            matcher: MitmSavedResponseMatcher {
                method: "GET".to_owned(),
                scheme: "https".to_owned(),
                authority: "example.com".to_owned(),
                port: Some(443),
                path: "/".to_owned(),
                query: None,
                client_ip: None,
                request_body_sha256: None,
            },
            status: 200,
            headers: Vec::new(),
            body: b"saved".to_vec(),
        };
        store
            .put_mitm_saved_response(&saved, 1024, &retention)
            .expect("save response");

        let cleanup = store
            .purge_mitm_flows_older_than(cutoff, Some("profile-a"))
            .expect("profile age purge");
        assert_eq!(cleanup.flows, 1);
        assert_eq!(cleanup.saved_responses, 0);
        assert!(store.mitm_flow("a-old").expect("A old purged").is_none());
        assert!(
            store
                .mitm_flow("a-boundary")
                .expect("cutoff retained")
                .is_some()
        );
        assert!(store.mitm_flow("b-old").expect("B old retained").is_some());
        assert!(
            store
                .mitm_saved_response("saved-a")
                .expect("saved retained")
                .is_some()
        );

        let cleanup = store
            .purge_mitm_flows_older_than(cutoff, None)
            .expect("global age purge");
        assert_eq!(cleanup.flows, 1);
        assert!(store.mitm_flow("b-old").expect("B old purged").is_none());
        assert!(
            store
                .mitm_flow("a-boundary")
                .expect("A boundary retained")
                .is_some()
        );
        assert!(store.mitm_flow("b-new").expect("B new retained").is_some());
        assert!(
            store
                .mitm_saved_response("saved-a")
                .expect("saved still retained")
                .is_some()
        );
        drop(store);
        fs::remove_dir_all(directory).expect("remove test database");
    }
}

#[cfg(test)]
mod mitm_websocket_message_tests {
    use super::*;
    use crate::model::{MitmDirection, MitmMessageKind};

    #[test]
    fn websocket_message_kind_is_snake_case_and_persistent() {
        assert_eq!(
            serde_json::to_string(&MitmMessageKind::WebSocketMessage).expect("serialize kind"),
            "\"web_socket_message\""
        );
        assert_eq!(
            serde_json::from_str::<MitmMessageKind>("\"web_socket_frame\"").expect("legacy kind"),
            MitmMessageKind::WebSocketFrame
        );
        assert_eq!(
            serde_json::from_str::<MitmMessageKind>("\"web_socket_message\"").expect("new kind"),
            MitmMessageKind::WebSocketMessage
        );

        let directory = std::env::temp_dir().join(format!(
            "usque-mitm-websocket-message-{}",
            uuid::Uuid::new_v4()
        ));
        let store = IdentityStore::open(&directory).expect("open identity store");
        let retention = MitmRetentionPolicy::default();
        store
            .put_mitm_flow(
                &MitmFlowRecord::new("flow-a", "profile-a", now()),
                &retention,
            )
            .expect("store flow");
        let message = MitmMessageRecord {
            flow_id: "flow-a".to_owned(),
            sequence: 1,
            timestamp: now(),
            kind: MitmMessageKind::WebSocketMessage,
            direction: MitmDirection::ClientToServer,
            headers: Vec::new(),
            original_headers: Vec::new(),
            method: None,
            url: None,
            status: None,
            body_sequence: Some(1),
            truncated: false,
        };
        store
            .put_mitm_message(&message, &retention)
            .expect("store WebSocket message");
        drop(store);

        let reopened = IdentityStore::open(&directory).expect("reopen identity store");
        let stored = reopened
            .mitm_messages("flow-a", None, 10)
            .expect("read messages")
            .remove(0);
        assert_eq!(stored.kind, MitmMessageKind::WebSocketMessage);
        drop(reopened);
        fs::remove_dir_all(directory).expect("remove test database");
    }
}
