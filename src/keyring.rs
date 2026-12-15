use std::collections::HashMap;
use std::sync::Mutex;

use anyhow::{Context, Result};
use oo7::{Keyring, Secret};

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

/// System keyring storage backed by FreeDesktop Secret Service (GNOME Keyring / KWallet) via `oo7`.
pub struct SystemKeyring {
    inner: Keyring,
}

impl SystemKeyring {
    pub async fn connect() -> Result<Self> {
        let inner = Keyring::new().await.context(
            "failed connecting to system Secret Service keyring (org.freedesktop.secrets)",
        )?;
        if inner.is_locked().await.unwrap_or(false) {
            inner
                .unlock()
                .await
                .context("failed unlocking system keyring")?;
        }
        Ok(Self { inner })
    }

    pub async fn save_secret(
        &self,
        profile: &str,
        kind: SecretKind,
        username: &str,
        host: &str,
        value: &str,
    ) -> Result<()> {
        if self.inner.is_locked().await.unwrap_or(false) {
            self.inner
                .unlock()
                .await
                .context("failed unlocking system keyring")?;
        }
        let attrs = secret_attributes(profile, kind);
        let label = secret_label(profile, kind, username, host);
        self.inner
            .create_item(&label, &attrs, Secret::text(value), true)
            .await
            .with_context(|| {
                format!(
                    "failed storing {} for profile '{profile}' in keyring",
                    kind.display_noun()
                )
            })?;
        Ok(())
    }

    pub async fn load_secret(&self, profile: &str, kind: SecretKind) -> Result<Option<String>> {
        if self.inner.is_locked().await.unwrap_or(false) {
            self.inner
                .unlock()
                .await
                .context("failed unlocking system keyring")?;
        }
        let attrs = secret_attributes(profile, kind);
        let items = self
            .inner
            .search_items(&attrs)
            .await
            .with_context(|| format!("failed searching keyring for profile '{profile}'"))?;
        let Some(item) = items.into_iter().next() else {
            return Ok(None);
        };
        if item.is_locked().await.unwrap_or(false) {
            item.unlock()
                .await
                .with_context(|| format!("failed unlocking keyring item for '{profile}'"))?;
        }
        let secret = item
            .secret()
            .await
            .with_context(|| format!("failed reading secret for '{profile}'"))?;
        let text = String::from_utf8(secret.as_bytes().to_vec())
            .context("stored keyring secret is not valid UTF-8")?;
        Ok(Some(text))
    }

    pub async fn has_secret(&self, profile: &str, kind: SecretKind) -> Result<bool> {
        let attrs = secret_attributes(profile, kind);
        let items = self
            .inner
            .search_items(&attrs)
            .await
            .with_context(|| format!("failed querying keyring for profile '{profile}'"))?;
        Ok(!items.is_empty())
    }

    pub async fn delete_secret(&self, profile: &str, kind: SecretKind) -> Result<()> {
        let attrs = secret_attributes(profile, kind);
        self.inner.delete(&attrs).await.with_context(|| {
            format!(
                "failed deleting keyring {} for '{profile}'",
                kind.display_noun()
            )
        })?;
        Ok(())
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
}
