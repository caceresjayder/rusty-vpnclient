use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use oo7::dbus::{
    Collection as DbusCollection, Error as DbusError, Item as DbusItem, Service as DbusService,
    ServiceError as DbusServiceError,
};
use oo7::{Error as Oo7Error, Keyring, Secret};
use tokio::sync::Mutex as AsyncMutex;
use tracing::warn;

use crate::secret::{SecretBytes, SecretString};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SecretKind {
    Password,
    WireGuardPrivateKey,
    WireGuardPresharedKey,
}

pub const ALL_SECRET_KINDS: [SecretKind; 3] = [
    SecretKind::Password,
    SecretKind::WireGuardPrivateKey,
    SecretKind::WireGuardPresharedKey,
];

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

/// Shared async interface unifying `SystemKeyring` and `MemorySecretStore`.
pub trait SecretStore: Send + Sync {
    fn save_secret(
        &self,
        profile: &str,
        kind: SecretKind,
        username: &str,
        host: &str,
        value: &str,
    ) -> impl Future<Output = Result<()>> + Send;

    fn load_secret(
        &self,
        profile: &str,
        kind: SecretKind,
    ) -> impl Future<Output = Result<Option<SecretString>>> + Send;

    fn has_secret(
        &self,
        profile: &str,
        kind: SecretKind,
    ) -> impl Future<Output = Result<bool>> + Send;

    fn delete_secret(
        &self,
        profile: &str,
        kind: SecretKind,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Attempts to delete every secret kind for `profile` and returns an aggregated error if any fail.
    fn delete_all_profile_secrets(
        &self,
        profile: &str,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            let mut errors = Vec::new();
            for kind in ALL_SECRET_KINDS {
                if let Err(e) = self.delete_secret(profile, kind).await {
                    errors.push(format!("{}: {e:#}", kind.display_noun()));
                }
            }
            if errors.is_empty() {
                Ok(())
            } else {
                bail!(
                    "failed deleting keyring secrets for profile '{profile}': {}",
                    errors.join("; ")
                );
            }
        }
    }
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
            | DbusError::Service(
                DbusServiceError::NoSession(_) | DbusServiceError::NoSuchObject(_)
            )
    ) || is_stale_dbus_error_message(&err.to_string())
}

fn is_stale_oo7_error(err: &Oo7Error) -> bool {
    match err {
        Oo7Error::DBus(e) => is_stale_dbus_error(e),
        Oo7Error::File(_) => is_stale_dbus_error_message(&err.to_string()),
    }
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

/// Selects the best duplicate keyring item deterministically: newest `(modified, created, tie_breaker)`.
fn pick_preferred_item_index(metadata: &[(Duration, Duration, &str)]) -> Option<usize> {
    metadata
        .iter()
        .enumerate()
        .max_by(|(_, a), (_, b)| a.cmp(b))
        .map(|(idx, _)| idx)
}

#[derive(Debug, PartialEq, Eq)]
enum CollectionSelection {
    UseIndex(usize),
    FallbackSession(usize),
    CreateDefault,
    NoneAvailable,
}

fn choose_collection_from_live(paths: &[&str], create_if_missing: bool) -> CollectionSelection {
    if let Some(idx) = pick_preferred_collection_index(paths) {
        return CollectionSelection::UseIndex(idx);
    }
    if !create_if_missing {
        if let Some(idx) = paths.iter().position(|p| is_session_collection_path(p)) {
            return CollectionSelection::FallbackSession(idx);
        }
        return CollectionSelection::NoneAvailable;
    }
    CollectionSelection::CreateDefault
}

fn decode_secret_utf8(secret: &Secret) -> Result<SecretString> {
    let raw = SecretBytes::from(secret.as_bytes().to_vec());
    let text =
        std::str::from_utf8(raw.as_slice()).context("stored keyring secret is not valid UTF-8")?;
    Ok(SecretString::from(text))
}

enum RetryOutcome<T> {
    Done(T),
    Retry(String),
}

trait BackendOps {
    fn reconnect(&mut self, create_if_missing: bool) -> impl Future<Output = Result<()>> + Send;
}

async fn run_with_stale_retry<B, T, F>(
    backend: &mut B,
    create_if_missing: bool,
    op_name: &str,
    mut op: F,
) -> Result<T>
where
    B: BackendOps,
    F: BackendOp<B, Output = T>,
{
    for attempt in 0..2 {
        match op.call(backend).await? {
            RetryOutcome::Done(val) => return Ok(val),
            RetryOutcome::Retry(reason) if attempt == 0 => {
                warn!("Keyring {op_name} hit stale state ({reason}); reconnecting");
                backend.reconnect(create_if_missing).await?;
            }
            RetryOutcome::Retry(reason) => {
                bail!("keyring {op_name} failed after reconnect: {reason}");
            }
        }
    }
    unreachable!("run_with_stale_retry exits within 2 attempts")
}

trait BackendOp<B> {
    type Output;

    fn call(&mut self, backend: &mut B) -> impl Future<Output = Result<RetryOutcome<Self::Output>>> + Send;
}

enum KeyringBackend {
    Sandboxed(Keyring),
    Dbus {
        service: DbusService,
        collection: Option<DbusCollection>,
    },
}

impl BackendOps for KeyringBackend {
    async fn reconnect(&mut self, create_if_missing: bool) -> Result<()> {
        match self {
            KeyringBackend::Sandboxed(_) => {
                let inner = Keyring::new().await.context(
                    "failed reconnecting to system Secret Service keyring (org.freedesktop.secrets)",
                )?;
                if inner
                    .is_locked()
                    .await
                    .context("failed checking system keyring lock state")?
                {
                    inner
                        .unlock()
                        .await
                        .context("failed unlocking system keyring")?;
                }
                *self = KeyringBackend::Sandboxed(inner);
            }
            KeyringBackend::Dbus { .. } => {
                let service = DbusService::new().await.context(
                    "failed reconnecting to system Secret Service keyring (org.freedesktop.secrets)",
                )?;
                let collection = resolve_dbus_collection(&service, create_if_missing).await?;
                *self = KeyringBackend::Dbus {
                    service,
                    collection,
                };
            }
        }
        Ok(())
    }
}

/// Resolves an active D-Bus Secret Service collection without assuming `/collection/login` exists.
/// Even when `create_if_missing == false`, if the `default` alias points to `/collection/session`,
/// persistent collections (`login`/`default`/etc.) are still probed before falling back to `session`.
async fn resolve_dbus_collection(
    service: &DbusService,
    create_if_missing: bool,
) -> Result<Option<DbusCollection>> {
    match service.with_alias(DbusService::DEFAULT_COLLECTION).await {
        Ok(Some(col)) => match col.is_locked().await {
            Ok(_) => {
                if !is_session_collection_path(col.path().as_str()) {
                    return Ok(Some(col));
                }
                // Ephemeral session alias: continue probing persistent collections.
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
    match choose_collection_from_live(&path_refs, create_if_missing) {
        CollectionSelection::UseIndex(idx) | CollectionSelection::FallbackSession(idx) => {
            Ok(Some(live.swap_remove(idx)))
        }
        CollectionSelection::NoneAvailable => Ok(None),
        CollectionSelection::CreateDefault => match service
            .create_collection("Default", Some(DbusService::DEFAULT_COLLECTION), None)
            .await
        {
            Ok(col) => {
                if col
                    .is_locked()
                    .await
                    .context("failed checking lock state of newly created keyring collection")?
                {
                    col.unlock(None)
                        .await
                        .context("failed unlocking newly created keyring collection")?;
                }
                Ok(Some(col))
            }
            Err(e) => bail!(
                "failed creating default Secret Service keyring collection ({e}). Create or unlock a 'Login' keyring in Passwords & Keys (seahorse), or type your password when connecting."
            ),
        },
    }
}

async fn ensure_dbus_collection(
    service: &DbusService,
    collection: &mut Option<DbusCollection>,
    create_if_missing: bool,
) -> Result<RetryOutcome<bool>> {
    let needs_lookup = if create_if_missing {
        collection
            .as_ref()
            .is_none_or(|c| is_session_collection_path(c.path().as_str()))
    } else {
        collection.is_none()
    };

    if needs_lookup {
        match resolve_dbus_collection(service, create_if_missing).await {
            Ok(col) => *collection = col,
            Err(e) if is_stale_dbus_error_message(&format!("{e:#}")) => {
                return Ok(RetryOutcome::Retry(format!("{e:#}")));
            }
            Err(e) => return Err(e),
        }
    }

    Ok(RetryOutcome::Done(collection.is_some()))
}

async fn ensure_sandboxed_unlocked(inner: &Keyring) -> Result<RetryOutcome<()>> {
    match inner.is_locked().await {
        Ok(false) => Ok(RetryOutcome::Done(())),
        Ok(true) => match inner.unlock().await {
            Ok(()) => Ok(RetryOutcome::Done(())),
            Err(e) if is_stale_oo7_error(&e) => Ok(RetryOutcome::Retry(e.to_string())),
            Err(e) => Err(e).context("failed unlocking system keyring"),
        },
        Err(e) if is_stale_oo7_error(&e) => Ok(RetryOutcome::Retry(e.to_string())),
        Err(e) => Err(e).context("failed checking system keyring lock state"),
    }
}

async fn ensure_dbus_collection_unlocked(col: &DbusCollection) -> Result<RetryOutcome<()>> {
    match col.is_locked().await {
        Ok(false) => Ok(RetryOutcome::Done(())),
        Ok(true) => match col.unlock(None).await {
            Ok(()) => Ok(RetryOutcome::Done(())),
            Err(e) if is_stale_dbus_error(&e) => Ok(RetryOutcome::Retry(e.to_string())),
            Err(e) => Err(e).context("failed unlocking system keyring"),
        },
        Err(e) if is_stale_dbus_error(&e) => Ok(RetryOutcome::Retry(e.to_string())),
        Err(e) => Err(e).context("failed checking system keyring lock state"),
    }
}

async fn ensure_sandboxed_item_unlocked(
    item: &oo7::Item,
    profile: &str,
) -> Result<RetryOutcome<()>> {
    match item.is_locked().await {
        Ok(false) => Ok(RetryOutcome::Done(())),
        Ok(true) => match item.unlock().await {
            Ok(()) => Ok(RetryOutcome::Done(())),
            Err(e) if is_stale_oo7_error(&e) => Ok(RetryOutcome::Retry(e.to_string())),
            Err(e) => {
                Err(e).with_context(|| format!("failed unlocking keyring item for '{profile}'"))
            }
        },
        Err(e) if is_stale_oo7_error(&e) => Ok(RetryOutcome::Retry(e.to_string())),
        Err(e) => Err(e)
            .with_context(|| format!("failed checking lock state of keyring item for '{profile}'")),
    }
}

async fn ensure_dbus_item_unlocked(item: &DbusItem, profile: &str) -> Result<RetryOutcome<()>> {
    match item.is_locked().await {
        Ok(false) => Ok(RetryOutcome::Done(())),
        Ok(true) => match item.unlock(None).await {
            Ok(()) => Ok(RetryOutcome::Done(())),
            Err(e) if is_stale_dbus_error(&e) => Ok(RetryOutcome::Retry(e.to_string())),
            Err(e) => {
                Err(e).with_context(|| format!("failed unlocking keyring item for '{profile}'"))
            }
        },
        Err(e) if is_stale_dbus_error(&e) => Ok(RetryOutcome::Retry(e.to_string())),
        Err(e) => Err(e)
            .with_context(|| format!("failed checking lock state of keyring item for '{profile}'")),
    }
}

async fn pick_latest_dbus_item(mut items: Vec<DbusItem>) -> Result<RetryOutcome<Option<DbusItem>>> {
    if items.len() <= 1 {
        return Ok(RetryOutcome::Done(items.into_iter().next()));
    }
    let mut meta = Vec::with_capacity(items.len());
    for item in &items {
        let modified = match item.modified().await {
            Ok(d) => d,
            Err(e) if is_stale_dbus_error(&e) => return Ok(RetryOutcome::Retry(e.to_string())),
            Err(_) => Duration::ZERO,
        };
        let created = match item.created().await {
            Ok(d) => d,
            Err(e) if is_stale_dbus_error(&e) => return Ok(RetryOutcome::Retry(e.to_string())),
            Err(_) => Duration::ZERO,
        };
        meta.push((modified, created, item.path().to_string()));
    }
    let refs: Vec<(Duration, Duration, &str)> = meta
        .iter()
        .map(|(m, c, p)| (*m, *c, p.as_str()))
        .collect();
    let idx = pick_preferred_item_index(&refs).unwrap_or(0);
    Ok(RetryOutcome::Done(Some(items.swap_remove(idx))))
}

async fn pick_latest_sandboxed_item(
    mut items: Vec<oo7::Item>,
) -> Result<RetryOutcome<Option<oo7::Item>>> {
    if items.len() <= 1 {
        return Ok(RetryOutcome::Done(items.into_iter().next()));
    }
    let mut meta = Vec::with_capacity(items.len());
    for item in &items {
        let modified = match item.modified().await {
            Ok(d) => d,
            Err(e) if is_stale_oo7_error(&e) => return Ok(RetryOutcome::Retry(e.to_string())),
            Err(_) => Duration::ZERO,
        };
        let created = match item.created().await {
            Ok(d) => d,
            Err(e) if is_stale_oo7_error(&e) => return Ok(RetryOutcome::Retry(e.to_string())),
            Err(_) => Duration::ZERO,
        };
        let label = match item.label().await {
            Ok(l) => l,
            Err(e) if is_stale_oo7_error(&e) => return Ok(RetryOutcome::Retry(e.to_string())),
            Err(_) => String::new(),
        };
        meta.push((modified, created, label));
    }
    let refs: Vec<(Duration, Duration, &str)> = meta
        .iter()
        .map(|(m, c, l)| (*m, *c, l.as_str()))
        .collect();
    let idx = pick_preferred_item_index(&refs).unwrap_or(0);
    Ok(RetryOutcome::Done(Some(items.swap_remove(idx))))
}

struct SaveOp<'a> {
    profile: &'a str,
    kind: SecretKind,
    label: String,
    attrs: Vec<(&'static str, String)>,
    value: &'a str,
}

impl BackendOp<KeyringBackend> for SaveOp<'_> {
    type Output = ();

    async fn call(&mut self, backend: &mut KeyringBackend) -> Result<RetryOutcome<()>> {
        match backend {
            KeyringBackend::Sandboxed(inner) => {
                if let RetryOutcome::Retry(reason) = ensure_sandboxed_unlocked(inner).await? {
                    return Ok(RetryOutcome::Retry(reason));
                }
                match inner
                    .create_item(&self.label, &self.attrs, Secret::text(self.value), true)
                    .await
                {
                    Ok(()) => Ok(RetryOutcome::Done(())),
                    Err(e) if is_stale_oo7_error(&e) => Ok(RetryOutcome::Retry(e.to_string())),
                    Err(e) => Err(e).with_context(|| {
                        format!(
                            "failed storing {} for profile '{}' in keyring",
                            self.kind.display_noun(),
                            self.profile
                        )
                    }),
                }
            }
            KeyringBackend::Dbus {
                service,
                collection,
            } => {
                match ensure_dbus_collection(service, collection, true).await? {
                    RetryOutcome::Retry(reason) => return Ok(RetryOutcome::Retry(reason)),
                    RetryOutcome::Done(true) => {}
                    RetryOutcome::Done(false) => {
                        bail!("no persistent Secret Service collection available to save secret");
                    }
                }
                let col = collection.as_ref().expect("checked is_some above");
                if let RetryOutcome::Retry(reason) = ensure_dbus_collection_unlocked(col).await? {
                    return Ok(RetryOutcome::Retry(reason));
                }
                match col
                    .create_item(&self.label, &self.attrs, Secret::text(self.value), true, None)
                    .await
                {
                    Ok(_) => Ok(RetryOutcome::Done(())),
                    Err(e) if is_stale_dbus_error(&e) => Ok(RetryOutcome::Retry(e.to_string())),
                    Err(e) => Err(e).with_context(|| {
                        format!(
                            "failed storing {} for profile '{}' in keyring",
                            self.kind.display_noun(),
                            self.profile
                        )
                    }),
                }
            }
        }
    }
}

struct LoadOp<'a> {
    profile: &'a str,
    attrs: Vec<(&'static str, String)>,
}

impl BackendOp<KeyringBackend> for LoadOp<'_> {
    type Output = Option<SecretString>;

    async fn call(
        &mut self,
        backend: &mut KeyringBackend,
    ) -> Result<RetryOutcome<Option<SecretString>>> {
        match backend {
            KeyringBackend::Sandboxed(inner) => {
                if let RetryOutcome::Retry(reason) = ensure_sandboxed_unlocked(inner).await? {
                    return Ok(RetryOutcome::Retry(reason));
                }
                let items = match inner.search_items(&self.attrs).await {
                    Ok(items) => items,
                    Err(e) if is_stale_oo7_error(&e) => return Ok(RetryOutcome::Retry(e.to_string())),
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!("failed searching keyring for profile '{}'", self.profile)
                        });
                    }
                };
                let item = match pick_latest_sandboxed_item(items).await? {
                    RetryOutcome::Done(Some(item)) => item,
                    RetryOutcome::Done(None) => return Ok(RetryOutcome::Done(None)),
                    RetryOutcome::Retry(reason) => return Ok(RetryOutcome::Retry(reason)),
                };
                if let RetryOutcome::Retry(reason) =
                    ensure_sandboxed_item_unlocked(&item, self.profile).await?
                {
                    return Ok(RetryOutcome::Retry(reason));
                }
                let secret = match item.secret().await {
                    Ok(s) => s,
                    Err(e) if is_stale_oo7_error(&e) => return Ok(RetryOutcome::Retry(e.to_string())),
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!("failed reading secret for '{}'", self.profile)
                        });
                    }
                };
                Ok(RetryOutcome::Done(Some(decode_secret_utf8(&secret)?)))
            }
            KeyringBackend::Dbus {
                service,
                collection,
            } => {
                match ensure_dbus_collection(service, collection, false).await? {
                    RetryOutcome::Retry(reason) => return Ok(RetryOutcome::Retry(reason)),
                    RetryOutcome::Done(true) => {}
                    RetryOutcome::Done(false) => return Ok(RetryOutcome::Done(None)),
                }
                let col = collection.as_ref().expect("checked is_some above");
                if let RetryOutcome::Retry(reason) = ensure_dbus_collection_unlocked(col).await? {
                    return Ok(RetryOutcome::Retry(reason));
                }
                let items = match col.search_items(&self.attrs).await {
                    Ok(items) => items,
                    Err(e) if is_stale_dbus_error(&e) => {
                        return Ok(RetryOutcome::Retry(e.to_string()));
                    }
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!("failed searching keyring for profile '{}'", self.profile)
                        });
                    }
                };
                let item = match pick_latest_dbus_item(items).await? {
                    RetryOutcome::Done(Some(item)) => item,
                    RetryOutcome::Done(None) => return Ok(RetryOutcome::Done(None)),
                    RetryOutcome::Retry(reason) => return Ok(RetryOutcome::Retry(reason)),
                };
                if let RetryOutcome::Retry(reason) =
                    ensure_dbus_item_unlocked(&item, self.profile).await?
                {
                    return Ok(RetryOutcome::Retry(reason));
                }
                let secret = match item.secret().await {
                    Ok(s) => s,
                    Err(e) if is_stale_dbus_error(&e) => {
                        return Ok(RetryOutcome::Retry(e.to_string()));
                    }
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!("failed reading secret for '{}'", self.profile)
                        });
                    }
                };
                Ok(RetryOutcome::Done(Some(decode_secret_utf8(&secret)?)))
            }
        }
    }
}

struct HasOp<'a> {
    profile: &'a str,
    attrs: Vec<(&'static str, String)>,
}

impl BackendOp<KeyringBackend> for HasOp<'_> {
    type Output = bool;

    async fn call(&mut self, backend: &mut KeyringBackend) -> Result<RetryOutcome<bool>> {
        match backend {
            KeyringBackend::Sandboxed(inner) => {
                if let RetryOutcome::Retry(reason) = ensure_sandboxed_unlocked(inner).await? {
                    return Ok(RetryOutcome::Retry(reason));
                }
                match inner.search_items(&self.attrs).await {
                    Ok(items) => Ok(RetryOutcome::Done(!items.is_empty())),
                    Err(e) if is_stale_oo7_error(&e) => Ok(RetryOutcome::Retry(e.to_string())),
                    Err(e) => Err(e).with_context(|| {
                        format!("failed querying keyring for profile '{}'", self.profile)
                    }),
                }
            }
            KeyringBackend::Dbus {
                service,
                collection,
            } => {
                match ensure_dbus_collection(service, collection, false).await? {
                    RetryOutcome::Retry(reason) => return Ok(RetryOutcome::Retry(reason)),
                    RetryOutcome::Done(true) => {}
                    RetryOutcome::Done(false) => return Ok(RetryOutcome::Done(false)),
                }
                let col = collection.as_ref().expect("checked is_some above");
                match col.search_items(&self.attrs).await {
                    Ok(items) => Ok(RetryOutcome::Done(!items.is_empty())),
                    Err(e) if is_stale_dbus_error(&e) => Ok(RetryOutcome::Retry(e.to_string())),
                    Err(e) => Err(e).with_context(|| {
                        format!("failed querying keyring for profile '{}'", self.profile)
                    }),
                }
            }
        }
    }
}

struct DeleteOp<'a> {
    profile: &'a str,
    kind: SecretKind,
    attrs: Vec<(&'static str, String)>,
}

impl BackendOp<KeyringBackend> for DeleteOp<'_> {
    type Output = ();

    async fn call(&mut self, backend: &mut KeyringBackend) -> Result<RetryOutcome<()>> {
        match backend {
            KeyringBackend::Sandboxed(inner) => {
                if let RetryOutcome::Retry(reason) = ensure_sandboxed_unlocked(inner).await? {
                    return Ok(RetryOutcome::Retry(reason));
                }
                match inner.delete(&self.attrs).await {
                    Ok(()) => Ok(RetryOutcome::Done(())),
                    Err(e) if is_stale_oo7_error(&e) => Ok(RetryOutcome::Retry(e.to_string())),
                    Err(e) => Err(e).with_context(|| {
                        format!(
                            "failed deleting keyring {} for '{}'",
                            self.kind.display_noun(),
                            self.profile
                        )
                    }),
                }
            }
            KeyringBackend::Dbus {
                service,
                collection,
            } => {
                match ensure_dbus_collection(service, collection, false).await? {
                    RetryOutcome::Retry(reason) => return Ok(RetryOutcome::Retry(reason)),
                    RetryOutcome::Done(true) => {}
                    RetryOutcome::Done(false) => return Ok(RetryOutcome::Done(())),
                }
                let col = collection.as_ref().expect("checked is_some above");
                let items = match col.search_items(&self.attrs).await {
                    Ok(items) => items,
                    Err(e) if is_stale_dbus_error(&e) => {
                        return Ok(RetryOutcome::Retry(e.to_string()));
                    }
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!(
                                "failed deleting keyring {} for '{}'",
                                self.kind.display_noun(),
                                self.profile
                            )
                        });
                    }
                };
                for item in items {
                    if let Err(e) = item.delete(None).await {
                        if is_stale_dbus_error(&e) {
                            return Ok(RetryOutcome::Retry(e.to_string()));
                        }
                        return Err(e).with_context(|| {
                            format!(
                                "failed deleting keyring {} for '{}'",
                                self.kind.display_noun(),
                                self.profile
                            )
                        });
                    }
                }
                Ok(RetryOutcome::Done(()))
            }
        }
    }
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
            if inner
                .is_locked()
                .await
                .context("failed checking system keyring lock state")?
            {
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
        let mut guard = self.backend.lock().await;
        let op = SaveOp {
            profile,
            kind,
            label: secret_label(profile, kind, username, host),
            attrs: secret_attributes(profile, kind),
            value,
        };
        run_with_stale_retry(&mut *guard, true, "save_secret", op).await
    }

    pub async fn load_secret_zeroized(
        &self,
        profile: &str,
        kind: SecretKind,
    ) -> Result<Option<SecretString>> {
        let mut guard = self.backend.lock().await;
        let op = LoadOp {
            profile,
            attrs: secret_attributes(profile, kind),
        };
        run_with_stale_retry(&mut *guard, false, "load_secret", op).await
    }

    pub async fn load_secret(&self, profile: &str, kind: SecretKind) -> Result<Option<String>> {
        Ok(self
            .load_secret_zeroized(profile, kind)
            .await?
            .map(|s| s.expose_secret().to_owned()))
    }

    pub async fn has_secret(&self, profile: &str, kind: SecretKind) -> Result<bool> {
        let mut guard = self.backend.lock().await;
        let op = HasOp {
            profile,
            attrs: secret_attributes(profile, kind),
        };
        run_with_stale_retry(&mut *guard, false, "has_secret", op).await
    }

    pub async fn delete_secret(&self, profile: &str, kind: SecretKind) -> Result<()> {
        let mut guard = self.backend.lock().await;
        let op = DeleteOp {
            profile,
            kind,
            attrs: secret_attributes(profile, kind),
        };
        run_with_stale_retry(&mut *guard, false, "delete_secret", op).await
    }

    pub async fn delete_all_profile_secrets(&self, profile: &str) -> Result<()> {
        SecretStore::delete_all_profile_secrets(self, profile).await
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

impl SecretStore for SystemKeyring {
    async fn save_secret(
        &self,
        profile: &str,
        kind: SecretKind,
        username: &str,
        host: &str,
        value: &str,
    ) -> Result<()> {
        SystemKeyring::save_secret(self, profile, kind, username, host, value).await
    }

    async fn load_secret(
        &self,
        profile: &str,
        kind: SecretKind,
    ) -> Result<Option<SecretString>> {
        SystemKeyring::load_secret_zeroized(self, profile, kind).await
    }

    async fn has_secret(&self, profile: &str, kind: SecretKind) -> Result<bool> {
        SystemKeyring::has_secret(self, profile, kind).await
    }

    async fn delete_secret(&self, profile: &str, kind: SecretKind) -> Result<()> {
        SystemKeyring::delete_secret(self, profile, kind).await
    }
}

/// In-memory secret store for unit testing without mutating the desktop user's live GNOME Keyring.
/// Zeroizes stored values on overwrite, deletion, and drop.
#[derive(Default)]
pub struct MemorySecretStore {
    entries: Mutex<HashMap<(String, SecretKind), SecretString>>,
}

impl fmt::Debug for MemorySecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.entries.lock().map(|m| m.len()).unwrap_or(0);
        f.debug_struct("MemorySecretStore")
            .field("entry_count", &count)
            .finish()
    }
}

impl Drop for MemorySecretStore {
    fn drop(&mut self) {
        if let Ok(map) = self.entries.get_mut() {
            for (_, mut secret) in map.drain() {
                secret.clear();
            }
        }
    }
}

impl MemorySecretStore {
    pub fn save_secret(&self, profile: &str, kind: SecretKind, value: &str) -> Result<()> {
        let mut map = self
            .entries
            .lock()
            .map_err(|_| anyhow::anyhow!("mutex poisoned"))?;
        if let Some(mut old) = map.insert((profile.to_string(), kind), SecretString::from(value)) {
            old.clear();
        }
        Ok(())
    }

    pub fn load_secret(&self, profile: &str, kind: SecretKind) -> Result<Option<String>> {
        let map = self
            .entries
            .lock()
            .map_err(|_| anyhow::anyhow!("mutex poisoned"))?;
        Ok(map
            .get(&(profile.to_string(), kind))
            .map(|s| s.expose_secret().to_owned()))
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
        if let Some(mut old) = map.remove(&(profile.to_string(), kind)) {
            old.clear();
        }
        Ok(())
    }

    pub fn delete_all_profile_secrets(&self, profile: &str) -> Result<()> {
        let mut errors = Vec::new();
        for kind in ALL_SECRET_KINDS {
            if let Err(e) = self.delete_secret(profile, kind) {
                errors.push(format!("{}: {e:#}", kind.display_noun()));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            bail!(
                "failed deleting keyring secrets for profile '{profile}': {}",
                errors.join("; ")
            );
        }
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

impl SecretStore for MemorySecretStore {
    async fn save_secret(
        &self,
        profile: &str,
        kind: SecretKind,
        _username: &str,
        _host: &str,
        value: &str,
    ) -> Result<()> {
        MemorySecretStore::save_secret(self, profile, kind, value)
    }

    async fn load_secret(
        &self,
        profile: &str,
        kind: SecretKind,
    ) -> Result<Option<SecretString>> {
        let map = self
            .entries
            .lock()
            .map_err(|_| anyhow::anyhow!("mutex poisoned"))?;
        Ok(map.get(&(profile.to_string(), kind)).cloned())
    }

    async fn has_secret(&self, profile: &str, kind: SecretKind) -> Result<bool> {
        MemorySecretStore::has_secret(self, profile, kind)
    }

    async fn delete_secret(&self, profile: &str, kind: SecretKind) -> Result<()> {
        MemorySecretStore::delete_secret(self, profile, kind)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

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
    fn test_memory_secret_store_crud_and_debug_redaction() {
        let store = MemorySecretStore::default();
        assert!(!store.has_password("work").unwrap());
        assert_eq!(store.load_password("work").unwrap(), None);

        store.save_password("work", "s3cr3t!").unwrap();
        assert!(!format!("{store:?}").contains("s3cr3t!"));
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
    fn test_is_stale_dbus_error_excludes_not_found() {
        assert!(!is_stale_dbus_error(&DbusError::NotFound(
            "login".to_string()
        )));
        assert!(is_stale_dbus_error(&DbusError::Deleted));
        assert!(is_stale_dbus_error(&DbusError::Service(
            DbusServiceError::NoSession("gone".to_string())
        )));
        assert!(is_stale_dbus_error(&DbusError::Service(
            DbusServiceError::NoSuchObject("gone".to_string())
        )));
        assert!(is_stale_dbus_error_message(
            "DBus error service error org.freedesktop.DBus.Error.UnknownMethod: Object does not exist at path “/org/freedesktop/secrets/collection/login”"
        ));
        assert!(is_stale_dbus_error_message(
            "org.freedesktop.DBus.Error.UnknownObject: No such object"
        ));
        assert!(!is_stale_dbus_error_message("Prompt was dismissed"));
        assert!(!is_stale_dbus_error_message("Access denied"));
    }

    #[test]
    fn test_collection_selection_prefers_persistent_even_on_read() {
        assert_eq!(
            pick_preferred_collection_index(&["/org/freedesktop/secrets/collection/session"]),
            None
        );
        assert_eq!(
            choose_collection_from_live(
                &[
                    "/org/freedesktop/secrets/collection/session",
                    "/org/freedesktop/secrets/collection/login",
                ],
                false
            ),
            CollectionSelection::UseIndex(1)
        );
        assert_eq!(
            choose_collection_from_live(&["/org/freedesktop/secrets/collection/session"], false),
            CollectionSelection::FallbackSession(0)
        );
        assert_eq!(
            choose_collection_from_live(&["/org/freedesktop/secrets/collection/session"], true),
            CollectionSelection::CreateDefault
        );
        assert_eq!(
            choose_collection_from_live(&[], false),
            CollectionSelection::NoneAvailable
        );
    }

    #[test]
    fn test_pick_preferred_item_index_is_deterministic() {
        let items = vec![
            (Duration::from_secs(10), Duration::from_secs(1), "/item/a"),
            (Duration::from_secs(20), Duration::from_secs(1), "/item/b"),
            (Duration::from_secs(20), Duration::from_secs(5), "/item/c"),
            (Duration::from_secs(20), Duration::from_secs(5), "/item/z"),
        ];
        assert_eq!(pick_preferred_item_index(&items), Some(3));
        assert_eq!(pick_preferred_item_index(&[]), None);
    }

    struct FakeBackend {
        locked: bool,
        stale_before_reconnect: bool,
        stay_stale: bool,
        unlock_fails: bool,
        reconnect_count: usize,
        unlock_count: usize,
    }

    impl BackendOps for FakeBackend {
        async fn reconnect(&mut self, _create_if_missing: bool) -> Result<()> {
            self.reconnect_count += 1;
            if !self.stay_stale {
                self.stale_before_reconnect = false;
            }
            Ok(())
        }
    }

    struct FakeLockedOp;

    impl BackendOp<FakeBackend> for FakeLockedOp {
        type Output = &'static str;

        async fn call(
            &mut self,
            backend: &mut FakeBackend,
        ) -> Result<RetryOutcome<&'static str>> {
            if backend.stale_before_reconnect {
                return Ok(RetryOutcome::Retry("NoSuchObject".to_string()));
            }
            if backend.locked {
                backend.unlock_count += 1;
                if backend.unlock_fails {
                    bail!("failed unlocking system keyring");
                }
                backend.locked = false;
            }
            Ok(RetryOutcome::Done("ok"))
        }
    }

    #[tokio::test]
    async fn test_stale_retry_and_locked_collection_behavior() {
        let mut stale_then_ok = FakeBackend {
            locked: true,
            stale_before_reconnect: true,
            stay_stale: false,
            unlock_fails: false,
            reconnect_count: 0,
            unlock_count: 0,
        };
        let res = run_with_stale_retry(&mut stale_then_ok, false, "test_op", FakeLockedOp)
            .await
            .unwrap();
        assert_eq!(res, "ok");
        assert_eq!(stale_then_ok.reconnect_count, 1);
        assert_eq!(stale_then_ok.unlock_count, 1);
        assert!(!stale_then_ok.locked);

        let mut always_stale = FakeBackend {
            locked: false,
            stale_before_reconnect: true,
            stay_stale: true,
            unlock_fails: false,
            reconnect_count: 0,
            unlock_count: 0,
        };
        assert!(
            run_with_stale_retry(&mut always_stale, false, "test_op", FakeLockedOp)
                .await
                .is_err()
        );
        assert_eq!(always_stale.reconnect_count, 1);

        let mut unlock_err = FakeBackend {
            locked: true,
            stale_before_reconnect: false,
            stay_stale: false,
            unlock_fails: true,
            reconnect_count: 0,
            unlock_count: 0,
        };
        assert!(
            run_with_stale_retry(&mut unlock_err, false, "test_op", FakeLockedOp)
                .await
                .is_err()
        );
        assert_eq!(unlock_err.reconnect_count, 0);
        assert_eq!(unlock_err.unlock_count, 1);
    }

    struct PartialFailStore {
        inner: MemorySecretStore,
        fail_kind: SecretKind,
        delete_calls: Arc<AtomicUsize>,
    }

    impl SecretStore for PartialFailStore {
        async fn save_secret(
            &self,
            profile: &str,
            kind: SecretKind,
            username: &str,
            host: &str,
            value: &str,
        ) -> Result<()> {
            SecretStore::save_secret(&self.inner, profile, kind, username, host, value).await
        }

        async fn load_secret(
            &self,
            profile: &str,
            kind: SecretKind,
        ) -> Result<Option<SecretString>> {
            SecretStore::load_secret(&self.inner, profile, kind).await
        }

        async fn has_secret(&self, profile: &str, kind: SecretKind) -> Result<bool> {
            SecretStore::has_secret(&self.inner, profile, kind).await
        }

        async fn delete_secret(&self, profile: &str, kind: SecretKind) -> Result<()> {
            self.delete_calls.fetch_add(1, Ordering::SeqCst);
            if kind == self.fail_kind {
                bail!("simulated keyring delete failure");
            }
            SecretStore::delete_secret(&self.inner, profile, kind).await
        }
    }

    #[tokio::test]
    async fn test_delete_all_profile_secrets_attempts_all_and_aggregates_errors() {
        let calls = Arc::new(AtomicUsize::new(0));
        let store = PartialFailStore {
            inner: MemorySecretStore::default(),
            fail_kind: SecretKind::WireGuardPrivateKey,
            delete_calls: Arc::clone(&calls),
        };
        SecretStore::save_secret(&store, "wg1", SecretKind::Password, "u", "h", "pw")
            .await
            .unwrap();
        SecretStore::save_secret(
            &store,
            "wg1",
            SecretKind::WireGuardPrivateKey,
            "u",
            "h",
            "priv",
        )
        .await
        .unwrap();
        SecretStore::save_secret(
            &store,
            "wg1",
            SecretKind::WireGuardPresharedKey,
            "u",
            "h",
            "psk",
        )
        .await
        .unwrap();

        let err = SecretStore::delete_all_profile_secrets(&store, "wg1")
            .await
            .expect_err("partial failure must return error");
        assert!(format!("{err:#}").contains("WireGuard private key"));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert!(!store.inner.has_secret("wg1", SecretKind::Password).unwrap());
        assert!(store
            .inner
            .has_secret("wg1", SecretKind::WireGuardPrivateKey)
            .unwrap());
        assert!(!store
            .inner
            .has_secret("wg1", SecretKind::WireGuardPresharedKey)
            .unwrap());
    }

    #[test]
    fn test_decode_secret_utf8_handles_valid_and_invalid() {
        let ok = decode_secret_utf8(&Secret::text("s3cr3t")).unwrap();
        assert_eq!(ok.expose_secret(), "s3cr3t");
        assert!(decode_secret_utf8(&Secret::blob([0xff, 0xfe])).is_err());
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
