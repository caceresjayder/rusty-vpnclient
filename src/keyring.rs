use std::collections::HashMap;
use std::sync::Mutex;

use anyhow::{bail, Context, Result};
use oo7::dbus::{
    Collection as DbusCollection, Error as DbusError, Service as DbusService,
    ServiceError as DbusServiceError,
};
use oo7::{Keyring, Secret};
use tokio::sync::Mutex as AsyncMutex;
use tracing::warn;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretKind {
    Password,
    WireGuardPrivateKey,
    WireGuardPresharedKey,
}

impl SecretKind {
    pub fn as_attr(self) -> &'static str {
        match self {
            SecretKind::Password => "password",
            SecretKind::WireGuardPrivateKey => "wg_private_key",
            SecretKind::WireGuardPresharedKey => "wg_preshared_key",
        }
    }

    pub fn display_noun(self) -> &'static str {
        match self {
            SecretKind::Password => "password",
            SecretKind::WireGuardPrivateKey => "WireGuard private key",
            SecretKind::WireGuardPresharedKey => "WireGuard preshared key",
        }
    }
}

pub fn secret_attributes(profile: &str, kind: SecretKind) -> Vec<(&'static str, String)> {
    vec![
        ("application", "rusty-vpnclient".to_string()),
        ("profile", profile.to_string()),
        ("kind", kind.as_attr().to_string()),
    ]
}

pub fn secret_label(profile: &str, kind: SecretKind, username: &str, host: &str) -> String {
    let host_part = if host.trim().is_empty() {
        "gateway"
    } else {
        host.trim()
    };
    match kind {
        SecretKind::Password => {
            let user_part = if username.trim().is_empty() {
                "user"
            } else {
                username.trim()
            };
            format!("Rusty VPNClient: {profile} ({user_part}@{host_part})")
        }
        SecretKind::WireGuardPrivateKey => {
            format!("Rusty VPNClient: {profile} (WireGuard key @ {host_part})")
        }
        SecretKind::WireGuardPresharedKey => {
            format!("Rusty VPNClient: {profile} (WireGuard PSK @ {host_part})")
        }
    }
}

pub fn password_attributes(profile: &str) -> Vec<(&'static str, String)> {
    secret_attributes(profile, SecretKind::Password)
}

pub fn password_label(profile: &str, username: &str, host: &str) -> String {
    secret_label(profile, SecretKind::Password, username, host)
}

const SESSION_COLLECTION_PATH: &str = "/org/freedesktop/secrets/collection/session";

fn is_session_collection_path(path: &str) -> bool {
    path == SESSION_COLLECTION_PATH
}

fn is_stale_dbus_error_message(msg: &str) -> bool {
    msg.contains("Object does not exist")
        || msg.contains("UnknownMethod")
        || msg.contains("UnknownObject")
        || msg.contains("NoSuchObject")
        || msg.contains("NoSession")
}

fn is_stale_dbus_error(err: &DbusError) -> bool {
    matches!(
        err,
        DbusError::Deleted
            | DbusError::NotFound(_)
            | DbusError::Service(
                DbusServiceError::NoSession(_) | DbusServiceError::NoSuchObject(_)
            )
    ) || is_stale_dbus_error_message(&err.to_string())
}

fn pick_preferred_collection_index(paths: &[&str]) -> Option<usize> {
    let persistent_indices: Vec<usize> = paths
        .iter()
        .enumerate()
        .filter(|(_, p)| !is_session_collection_path(p))
        .map(|(i, _)| i)
        .collect();
    if let Some(&idx) = persistent_indices
        .iter()
        .find(|&&i| paths[i].ends_with("/login") || paths[i].ends_with("/default"))
    {
        return Some(idx);
    }
    persistent_indices.first().copied()
}

enum KeyringBackend {
    Sandboxed(Keyring),
    Dbus {
        service: DbusService,
        collection: Option<DbusCollection>,
    },
}

/// Resolves an active D-Bus Secret Service collection without assuming `/collection/login` exists.
async fn resolve_dbus_collection(
    service: &DbusService,
    create_if_missing: bool,
) -> Result<Option<DbusCollection>> {
    match service.with_alias(DbusService::DEFAULT_COLLECTION).await {
        Ok(Some(col)) => match col.is_locked().await {
            Ok(_) => {
                if !create_if_missing || !is_session_collection_path(col.path().as_str()) {
                    return Ok(Some(col));
                }
            }
            Err(e) if is_stale_dbus_error(&e) => {
                warn!(
                    "Secret Service default alias {} is unavailable ({e}); probing remaining collections",
                    col.path()
                );
            }
            Err(e) => return Err(e.into()),
        },
        Ok(None) => {}
        Err(e) if is_stale_dbus_error(&e) => {
            warn!("Secret Service ReadAlias(default) failed ({e}); probing remaining collections");
        }
        Err(e) => return Err(e.into()),
    }

    let candidates = match service.collections().await {
        Ok(cols) => cols,
        Err(e) if is_stale_dbus_error(&e) => {
            warn!("Secret Service collections probe hit stale object ({e})");
            Vec::new()
        }
        Err(e) => return Err(e.into()),
    };

    let mut live = Vec::with_capacity(candidates.len());
    for col in candidates {
        match col.is_locked().await {
            Ok(_) => live.push(col),
            Err(e) if is_stale_dbus_error(&e) => {
                warn!(
                    "Ignoring stale Secret Service collection {} ({e})",
                    col.path()
                );
            }
            Err(e) => return Err(e.into()),
        }
    }

    let path_strings: Vec<String> = live.iter().map(|c| c.path().to_string()).collect();
    let path_refs: Vec<&str> = path_strings.iter().map(String::as_str).collect();
    if let Some(idx) = pick_preferred_collection_index(&path_refs) {
        return Ok(Some(live.swap_remove(idx)));
    }

    if !create_if_missing {
        return Ok(live
            .into_iter()
            .find(|c| is_session_collection_path(c.path().as_str())));
    }

    match service
        .create_collection("Default", Some(DbusService::DEFAULT_COLLECTION), None)
        .await
    {
        Ok(col) => {
            if col.is_locked().await.unwrap_or(false) {
                let _ = col.unlock(None).await;
            }
            Ok(Some(col))
        }
        Err(e) => bail!(
            "failed creating default Secret Service keyring collection ({e}). Create or unlock a 'Login' keyring in Passwords & Keys (seahorse), or type your password when connecting."
        ),
    }
}

async fn reconnect_dbus(backend: &mut KeyringBackend, create_if_missing: bool) -> Result<()> {
    let service = DbusService::new().await.context(
        "failed reconnecting to system Secret Service keyring (org.freedesktop.secrets)",
    )?;
    let collection = resolve_dbus_collection(&service, create_if_missing).await?;
    *backend = KeyringBackend::Dbus {
        service,
        collection,
    };
    Ok(())
}

/// System keyring storage backed by FreeDesktop Secret Service (GNOME Keyring / KWallet) via `oo7`.
pub struct SystemKeyring {
    backend: AsyncMutex<KeyringBackend>,
}

impl SystemKeyring {
    pub async fn connect() -> Result<Self> {
        if oo7::ashpd::is_sandboxed() {
            let inner = Keyring::new().await.context(
                "failed connecting to system Secret Service keyring (org.freedesktop.secrets)",
            )?;
            if inner.is_locked().await.unwrap_or(false) {
                inner
                    .unlock()
                    .await
                    .context("failed unlocking system keyring")?;
            }
            return Ok(Self {
                backend: AsyncMutex::new(KeyringBackend::Sandboxed(inner)),
            });
        }

        let service = DbusService::new().await.context(
            "failed connecting to system Secret Service keyring (org.freedesktop.secrets)",
        )?;
        let collection = resolve_dbus_collection(&service, false).await?;
        Ok(Self {
            backend: AsyncMutex::new(KeyringBackend::Dbus {
                service,
                collection,
            }),
        })
    }

    pub async fn save_secret(
        &self,
        profile: &str,
        kind: SecretKind,
        username: &str,
        host: &str,
        value: &str,
    ) -> Result<()> {
        let attrs = secret_attributes(profile, kind);
        let label = secret_label(profile, kind, username, host);
        let mut guard = self.backend.lock().await;

        for attempt in 0..2 {
            match &mut *guard {
                KeyringBackend::Sandboxed(inner) => {
                    if inner.is_locked().await.unwrap_or(false) {
                        inner
                            .unlock()
                            .await
                            .context("failed unlocking system keyring")?;
                    }
                    inner
                        .create_item(&label, &attrs, Secret::text(value), true)
                        .await
                        .with_context(|| {
                            format!(
                                "failed storing {} for profile '{profile}' in keyring",
                                kind.display_noun()
                            )
                        })?;
                    return Ok(());
                }
                KeyringBackend::Dbus {
                    service,
                    collection,
                } => {
                    let needs_persistent = collection
                        .as_ref()
                        .is_none_or(|c| is_session_collection_path(c.path().as_str()));
                    if needs_persistent {
                        match resolve_dbus_collection(service, true).await {
                            Ok(col) => *collection = col,
                            Err(e)
                                if attempt == 0
                                    && is_stale_dbus_error_message(&format!("{e:#}")) =>
                            {
                                warn!("Keyring collection lookup stale during save ({e}); reconnecting");
                                reconnect_dbus(&mut guard, true).await?;
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                    }

                    let Some(col) = collection.as_ref() else {
                        bail!("no persistent Secret Service collection available to save secret");
                    };

                    if col.is_locked().await.unwrap_or(false) {
                        if let Err(e) = col.unlock(None).await {
                            if attempt == 0 && is_stale_dbus_error(&e) {
                                warn!("Keyring collection became stale while unlocking ({e}); reconnecting");
                                reconnect_dbus(&mut guard, true).await?;
                                continue;
                            }
                            return Err(e).context("failed unlocking system keyring");
                        }
                    }

                    match col
                        .create_item(&label, &attrs, Secret::text(value), true, None)
                        .await
                    {
                        Ok(_) => return Ok(()),
                        Err(e) if attempt == 0 && is_stale_dbus_error(&e) => {
                            warn!("Keyring collection became stale during create_item ({e}); reconnecting");
                            reconnect_dbus(&mut guard, true).await?;
                            continue;
                        }
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!(
                                    "failed storing {} for profile '{profile}' in keyring",
                                    kind.display_noun()
                                )
                            });
                        }
                    }
                }
            }
        }
        unreachable!("save_secret loop exits within 2 attempts")
    }

    pub async fn load_secret(&self, profile: &str, kind: SecretKind) -> Result<Option<String>> {
        let attrs = secret_attributes(profile, kind);
        let mut guard = self.backend.lock().await;

        for attempt in 0..2 {
            match &mut *guard {
                KeyringBackend::Sandboxed(inner) => {
                    if inner.is_locked().await.unwrap_or(false) {
                        inner
                            .unlock()
                            .await
                            .context("failed unlocking system keyring")?;
                    }
                    let items = inner.search_items(&attrs).await.with_context(|| {
                        format!("failed searching keyring for profile '{profile}'")
                    })?;
                    let Some(item) = items.into_iter().next() else {
                        return Ok(None);
                    };
                    if item.is_locked().await.unwrap_or(false) {
                        item.unlock().await.with_context(|| {
                            format!("failed unlocking keyring item for '{profile}'")
                        })?;
                    }
                    let secret = item
                        .secret()
                        .await
                        .with_context(|| format!("failed reading secret for '{profile}'"))?;
                    let text = String::from_utf8(secret.as_bytes().to_vec())
                        .context("stored keyring secret is not valid UTF-8")?;
                    return Ok(Some(text));
                }
                KeyringBackend::Dbus {
                    service,
                    collection,
                } => {
                    if collection.is_none() {
                        match resolve_dbus_collection(service, false).await {
                            Ok(col) => *collection = col,
                            Err(e)
                                if attempt == 0
                                    && is_stale_dbus_error_message(&format!("{e:#}")) =>
                            {
                                warn!("Keyring collection lookup stale during load ({e}); reconnecting");
                                reconnect_dbus(&mut guard, false).await?;
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                    }

                    let Some(col) = collection.as_ref() else {
                        return Ok(None);
                    };

                    if col.is_locked().await.unwrap_or(false) {
                        if let Err(e) = col.unlock(None).await {
                            if attempt == 0 && is_stale_dbus_error(&e) {
                                warn!("Keyring collection became stale while unlocking ({e}); reconnecting");
                                reconnect_dbus(&mut guard, false).await?;
                                continue;
                            }
                            return Err(e).context("failed unlocking system keyring");
                        }
                    }

                    let items = match col.search_items(&attrs).await {
                        Ok(items) => items,
                        Err(e) if attempt == 0 && is_stale_dbus_error(&e) => {
                            warn!("Keyring search_items hit stale object ({e}); reconnecting");
                            reconnect_dbus(&mut guard, false).await?;
                            continue;
                        }
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!("failed searching keyring for profile '{profile}'")
                            });
                        }
                    };

                    let Some(item) = items.into_iter().next() else {
                        return Ok(None);
                    };

                    if item.is_locked().await.unwrap_or(false) {
                        if let Err(e) = item.unlock(None).await {
                            if attempt == 0 && is_stale_dbus_error(&e) {
                                warn!(
                                    "Keyring item became stale while unlocking ({e}); reconnecting"
                                );
                                reconnect_dbus(&mut guard, false).await?;
                                continue;
                            }
                            return Err(e).with_context(|| {
                                format!("failed unlocking keyring item for '{profile}'")
                            });
                        }
                    }

                    let secret = match item.secret().await {
                        Ok(s) => s,
                        Err(e) if attempt == 0 && is_stale_dbus_error(&e) => {
                            warn!("Keyring item.secret() hit stale object ({e}); reconnecting");
                            reconnect_dbus(&mut guard, false).await?;
                            continue;
                        }
                        Err(e) => {
                            return Err(e)
                                .with_context(|| format!("failed reading secret for '{profile}'"));
                        }
                    };

                    let text = String::from_utf8(secret.as_bytes().to_vec())
                        .context("stored keyring secret is not valid UTF-8")?;
                    return Ok(Some(text));
                }
            }
        }
        unreachable!("load_secret loop exits within 2 attempts")
    }

    pub async fn has_secret(&self, profile: &str, kind: SecretKind) -> Result<bool> {
        let attrs = secret_attributes(profile, kind);
        let mut guard = self.backend.lock().await;

        for attempt in 0..2 {
            match &mut *guard {
                KeyringBackend::Sandboxed(inner) => {
                    let items = inner.search_items(&attrs).await.with_context(|| {
                        format!("failed querying keyring for profile '{profile}'")
                    })?;
                    return Ok(!items.is_empty());
                }
                KeyringBackend::Dbus {
                    service,
                    collection,
                } => {
                    if collection.is_none() {
                        match resolve_dbus_collection(service, false).await {
                            Ok(col) => *collection = col,
                            Err(e)
                                if attempt == 0
                                    && is_stale_dbus_error_message(&format!("{e:#}")) =>
                            {
                                warn!("Keyring collection lookup stale during has_secret ({e}); reconnecting");
                                reconnect_dbus(&mut guard, false).await?;
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                    }

                    let Some(col) = collection.as_ref() else {
                        return Ok(false);
                    };

                    match col.search_items(&attrs).await {
                        Ok(items) => return Ok(!items.is_empty()),
                        Err(e) if attempt == 0 && is_stale_dbus_error(&e) => {
                            warn!("Keyring has_secret hit stale object ({e}); reconnecting");
                            reconnect_dbus(&mut guard, false).await?;
                            continue;
                        }
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!("failed querying keyring for profile '{profile}'")
                            });
                        }
                    }
                }
            }
        }
        unreachable!("has_secret loop exits within 2 attempts")
    }

    pub async fn delete_secret(&self, profile: &str, kind: SecretKind) -> Result<()> {
        let attrs = secret_attributes(profile, kind);
        let mut guard = self.backend.lock().await;

        for attempt in 0..2 {
            match &mut *guard {
                KeyringBackend::Sandboxed(inner) => {
                    inner.delete(&attrs).await.with_context(|| {
                        format!(
                            "failed deleting keyring {} for '{profile}'",
                            kind.display_noun()
                        )
                    })?;
                    return Ok(());
                }
                KeyringBackend::Dbus {
                    service,
                    collection,
                } => {
                    if collection.is_none() {
                        match resolve_dbus_collection(service, false).await {
                            Ok(col) => *collection = col,
                            Err(e)
                                if attempt == 0
                                    && is_stale_dbus_error_message(&format!("{e:#}")) =>
                            {
                                warn!("Keyring collection lookup stale during delete ({e}); reconnecting");
                                reconnect_dbus(&mut guard, false).await?;
                                continue;
                            }
                            Err(e) => return Err(e),
                        }
                    }

                    let Some(col) = collection.as_ref() else {
                        return Ok(());
                    };

                    let items = match col.search_items(&attrs).await {
                        Ok(items) => items,
                        Err(e) if attempt == 0 && is_stale_dbus_error(&e) => {
                            warn!("Keyring delete search hit stale object ({e}); reconnecting");
                            reconnect_dbus(&mut guard, false).await?;
                            continue;
                        }
                        Err(e) => {
                            return Err(e).with_context(|| {
                                format!(
                                    "failed deleting keyring {} for '{profile}'",
                                    kind.display_noun()
                                )
                            });
                        }
                    };

                    let mut retry_stale = false;
                    for item in items {
                        if let Err(e) = item.delete(None).await {
                            if attempt == 0 && is_stale_dbus_error(&e) {
                                warn!("Keyring item.delete() hit stale object ({e}); reconnecting");
                                reconnect_dbus(&mut guard, false).await?;
                                retry_stale = true;
                                break;
                            }
                            return Err(e).with_context(|| {
                                format!(
                                    "failed deleting keyring {} for '{profile}'",
                                    kind.display_noun()
                                )
                            });
                        }
                    }
                    if retry_stale {
                        continue;
                    }
                    return Ok(());
                }
            }
        }
        unreachable!("delete_secret loop exits within 2 attempts")
    }

    pub async fn delete_all_profile_secrets(&self, profile: &str) -> Result<()> {
        for kind in [
            SecretKind::Password,
            SecretKind::WireGuardPrivateKey,
            SecretKind::WireGuardPresharedKey,
        ] {
            let _ = self.delete_secret(profile, kind).await;
        }
        Ok(())
    }

    pub async fn save_password(
        &self,
        profile: &str,
        username: &str,
        host: &str,
        password: &str,
    ) -> Result<()> {
        self.save_secret(profile, SecretKind::Password, username, host, password)
            .await
    }

    pub async fn load_password(&self, profile: &str) -> Result<Option<String>> {
        self.load_secret(profile, SecretKind::Password).await
    }

    pub async fn has_password(&self, profile: &str) -> Result<bool> {
        self.has_secret(profile, SecretKind::Password).await
    }

    pub async fn delete_password(&self, profile: &str) -> Result<()> {
        self.delete_secret(profile, SecretKind::Password).await
    }
}

/// In-memory secret store for unit testing without mutating the desktop user's live GNOME Keyring.
#[derive(Default)]
pub struct MemorySecretStore {
    entries: Mutex<HashMap<(String, SecretKind), String>>,
}

impl MemorySecretStore {
    pub fn save_secret(&self, profile: &str, kind: SecretKind, value: &str) -> Result<()> {
        let mut map = self
            .entries
            .lock()
            .map_err(|_| anyhow::anyhow!("mutex poisoned"))?;
        map.insert((profile.to_string(), kind), value.to_string());
        Ok(())
    }

    pub fn load_secret(&self, profile: &str, kind: SecretKind) -> Result<Option<String>> {
        let map = self
            .entries
            .lock()
            .map_err(|_| anyhow::anyhow!("mutex poisoned"))?;
        Ok(map.get(&(profile.to_string(), kind)).cloned())
    }

    pub fn has_secret(&self, profile: &str, kind: SecretKind) -> Result<bool> {
        let map = self
            .entries
            .lock()
            .map_err(|_| anyhow::anyhow!("mutex poisoned"))?;
        Ok(map.contains_key(&(profile.to_string(), kind)))
    }

    pub fn delete_secret(&self, profile: &str, kind: SecretKind) -> Result<()> {
        let mut map = self
            .entries
            .lock()
            .map_err(|_| anyhow::anyhow!("mutex poisoned"))?;
        map.remove(&(profile.to_string(), kind));
        Ok(())
    }

    pub fn delete_all_profile_secrets(&self, profile: &str) -> Result<()> {
        for kind in [
            SecretKind::Password,
            SecretKind::WireGuardPrivateKey,
            SecretKind::WireGuardPresharedKey,
        ] {
            self.delete_secret(profile, kind)?;
        }
        Ok(())
    }

    pub fn save_password(&self, profile: &str, password: &str) -> Result<()> {
        self.save_secret(profile, SecretKind::Password, password)
    }

    pub fn load_password(&self, profile: &str) -> Result<Option<String>> {
        self.load_secret(profile, SecretKind::Password)
    }

    pub fn has_password(&self, profile: &str) -> Result<bool> {
        self.has_secret(profile, SecretKind::Password)
    }

    pub fn delete_password(&self, profile: &str) -> Result<()> {
        self.delete_secret(profile, SecretKind::Password)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_attributes_and_label_format() {
        let attrs = password_attributes("work");
        assert_eq!(
            attrs,
            vec![
                ("application", "rusty-vpnclient".to_string()),
                ("profile", "work".to_string()),
                ("kind", "password".to_string()),
            ]
        );
        assert_eq!(
            password_label("work", "alice", "vpn.corp.com"),
            "Rusty VPNClient: work (alice@vpn.corp.com)"
        );
        assert_eq!(
            password_label("lab", "", ""),
            "Rusty VPNClient: lab (user@gateway)"
        );

        let wg_attrs = secret_attributes("mullvad", SecretKind::WireGuardPrivateKey);
        assert_eq!(wg_attrs[2].1, "wg_private_key");
        assert_eq!(
            secret_label(
                "mullvad",
                SecretKind::WireGuardPrivateKey,
                "",
                "198.51.100.1"
            ),
            "Rusty VPNClient: mullvad (WireGuard key @ 198.51.100.1)"
        );
    }

    #[test]
    fn test_memory_secret_store_crud() {
        let store = MemorySecretStore::default();
        assert!(!store.has_password("work").unwrap());
        assert_eq!(store.load_password("work").unwrap(), None);

        store.save_password("work", "s3cr3t!").unwrap();
        assert!(store.has_password("work").unwrap());
        assert_eq!(
            store.load_password("work").unwrap().as_deref(),
            Some("s3cr3t!")
        );

        // Replace existing
        store.save_password("work", "updated").unwrap();
        assert_eq!(
            store.load_password("work").unwrap().as_deref(),
            Some("updated")
        );

        store
            .save_secret("mullvad", SecretKind::WireGuardPrivateKey, "priv==")
            .unwrap();
        store
            .save_secret("mullvad", SecretKind::WireGuardPresharedKey, "psk==")
            .unwrap();
        assert!(store
            .has_secret("mullvad", SecretKind::WireGuardPrivateKey)
            .unwrap());
        assert!(store
            .has_secret("mullvad", SecretKind::WireGuardPresharedKey)
            .unwrap());

        store.delete_all_profile_secrets("mullvad").unwrap();
        assert!(!store
            .has_secret("mullvad", SecretKind::WireGuardPrivateKey)
            .unwrap());
        assert!(!store
            .has_secret("mullvad", SecretKind::WireGuardPresharedKey)
            .unwrap());

        store.delete_password("work").unwrap();
        assert!(!store.has_password("work").unwrap());
        assert_eq!(store.load_password("work").unwrap(), None);
    }

    #[test]
    fn test_is_stale_dbus_error_message() {
        assert!(is_stale_dbus_error_message(
            "DBus error service error org.freedesktop.DBus.Error.UnknownMethod: Object does not exist at path “/org/freedesktop/secrets/collection/login”"
        ));
        assert!(is_stale_dbus_error_message(
            "org.freedesktop.DBus.Error.UnknownObject: No such object"
        ));
        assert!(is_stale_dbus_error_message(
            "org.freedesktop.Secret.Error.NoSuchObject"
        ));
        assert!(is_stale_dbus_error_message(
            "org.freedesktop.Secret.Error.NoSession"
        ));
        assert!(!is_stale_dbus_error_message("Prompt was dismissed"));
        assert!(!is_stale_dbus_error_message("Access denied"));
    }

    #[test]
    fn test_pick_preferred_collection_index() {
        assert_eq!(
            pick_preferred_collection_index(&["/org/freedesktop/secrets/collection/session"]),
            None
        );
        assert_eq!(
            pick_preferred_collection_index(&[
                "/org/freedesktop/secrets/collection/session",
                "/org/freedesktop/secrets/collection/default",
            ]),
            Some(1)
        );
        assert_eq!(
            pick_preferred_collection_index(&[
                "/org/freedesktop/secrets/collection/session",
                "/org/freedesktop/secrets/collection/custom",
                "/org/freedesktop/secrets/collection/login",
            ]),
            Some(2)
        );
        assert_eq!(
            pick_preferred_collection_index(&[
                "/org/freedesktop/secrets/collection/session",
                "/org/freedesktop/secrets/collection/kdewallet",
            ]),
            Some(1)
        );
    }

    #[tokio::test]
    #[ignore]
    async fn test_live_secret_service_handles_missing_login_collection() {
        let kr = SystemKeyring::connect().await.expect("connect to keyring");
        assert!(!kr
            .has_secret("work", SecretKind::Password)
            .await
            .expect("has_secret"));
        assert_eq!(
            kr.load_secret("work", SecretKind::Password)
                .await
                .expect("load_secret"),
            None
        );
        kr.delete_secret("work", SecretKind::Password)
            .await
            .expect("delete_secret");
    }
}
