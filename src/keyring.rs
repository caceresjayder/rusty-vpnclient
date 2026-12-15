use std::collections::HashMap;
use std::sync::Mutex;

#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::Result;
#[cfg(target_os = "linux")]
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
#[cfg(target_os = "linux")]
pub struct SystemKeyring {
    inner: Keyring,
}

#[cfg(target_os = "linux")]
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

#[cfg(windows)]
fn windows_cred_target(profile: &str, kind: SecretKind) -> String {
    format!("rusty-vpnclient:{profile}:{}", kind.as_attr())
}

/// System keyring storage backed by Windows Credential Manager (`advapi32.dll`).
#[cfg(windows)]
pub struct SystemKeyring;

#[cfg(windows)]
impl SystemKeyring {
    pub async fn connect() -> Result<Self> {
        Ok(Self)
    }

    pub async fn save_secret(
        &self,
        profile: &str,
        kind: SecretKind,
        username: &str,
        host: &str,
        value: &str,
    ) -> Result<()> {
        use windows_sys::Win32::Security::Credentials::{
            CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
        };

        let mut target_w = crate::platform::to_wide_nul(&windows_cred_target(profile, kind));
        let user_str = if username.trim().is_empty() {
            "rusty-vpnclient"
        } else {
            username.trim()
        };
        let mut user_w = crate::platform::to_wide_nul(user_str);
        let mut comment_w =
            crate::platform::to_wide_nul(&secret_label(profile, kind, username, host));
        let mut blob = value.as_bytes().to_vec();

        let cred = CREDENTIALW {
            Flags: 0,
            Type: CRED_TYPE_GENERIC,
            TargetName: target_w.as_mut_ptr(),
            Comment: comment_w.as_mut_ptr(),
            CredentialBlobSize: blob.len() as u32,
            CredentialBlob: blob.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            UserName: user_w.as_mut_ptr(),
            ..Default::default()
        };

        let ok = unsafe { CredWriteW(&cred, 0) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error()).map_err(|e| {
                anyhow::anyhow!(
                    "failed storing {} for profile '{profile}' in Windows Credential Manager: {e}",
                    kind.display_noun()
                )
            });
        }
        Ok(())
    }

    pub async fn load_secret(&self, profile: &str, kind: SecretKind) -> Result<Option<String>> {
        use anyhow::Context;
        use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
        use windows_sys::Win32::Security::Credentials::{
            CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC,
        };

        let target_w = crate::platform::to_wide_nul(&windows_cred_target(profile, kind));
        let mut cred_ptr: *mut CREDENTIALW = std::ptr::null_mut();
        let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NOT_FOUND as i32) {
                return Ok(None);
            }
            return Err(err).with_context(|| {
                format!("failed reading credential for profile '{profile}' from Windows Credential Manager")
            });
        }
        if cred_ptr.is_null() {
            return Ok(None);
        }

        let res = unsafe {
            let len = (*cred_ptr).CredentialBlobSize as usize;
            let bytes = if len == 0 || (*cred_ptr).CredentialBlob.is_null() {
                Vec::new()
            } else {
                std::slice::from_raw_parts((*cred_ptr).CredentialBlob, len).to_vec()
            };
            CredFree(cred_ptr as *const core::ffi::c_void);
            String::from_utf8(bytes).context("stored Windows credential is not valid UTF-8")
        };
        res.map(Some)
    }

    pub async fn has_secret(&self, profile: &str, kind: SecretKind) -> Result<bool> {
        use windows_sys::Win32::Security::Credentials::{
            CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC,
        };

        let target_w = crate::platform::to_wide_nul(&windows_cred_target(profile, kind));
        let mut cred_ptr: *mut CREDENTIALW = std::ptr::null_mut();
        let ok = unsafe { CredReadW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) };
        if ok == 0 {
            return Ok(false);
        }
        if !cred_ptr.is_null() {
            unsafe {
                CredFree(cred_ptr as *const core::ffi::c_void);
            }
        }
        Ok(true)
    }

    pub async fn delete_secret(&self, profile: &str, kind: SecretKind) -> Result<()> {
        use anyhow::Context;
        use windows_sys::Win32::Foundation::ERROR_NOT_FOUND;
        use windows_sys::Win32::Security::Credentials::{CredDeleteW, CRED_TYPE_GENERIC};

        let target_w = crate::platform::to_wide_nul(&windows_cred_target(profile, kind));
        let ok = unsafe { CredDeleteW(target_w.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_NOT_FOUND as i32) {
                return Err(err).with_context(|| {
                    format!(
                        "failed deleting Windows credential {} for '{profile}'",
                        kind.display_noun()
                    )
                });
            }
        }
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

#[cfg(all(not(target_os = "linux"), not(windows)))]
pub struct SystemKeyring;

#[cfg(all(not(target_os = "linux"), not(windows)))]
impl SystemKeyring {
    pub async fn connect() -> Result<Self> {
        anyhow::bail!("system keyring is not implemented on this platform")
    }
    pub async fn save_secret(
        &self,
        _profile: &str,
        _kind: SecretKind,
        _username: &str,
        _host: &str,
        _value: &str,
    ) -> Result<()> {
        anyhow::bail!("system keyring is not implemented on this platform")
    }
    pub async fn load_secret(&self, _profile: &str, _kind: SecretKind) -> Result<Option<String>> {
        Ok(None)
    }
    pub async fn has_secret(&self, _profile: &str, _kind: SecretKind) -> Result<bool> {
        Ok(false)
    }
    pub async fn delete_secret(&self, _profile: &str, _kind: SecretKind) -> Result<()> {
        Ok(())
    }
    pub async fn delete_all_profile_secrets(&self, _profile: &str) -> Result<()> {
        Ok(())
    }
    pub async fn save_password(
        &self,
        _profile: &str,
        _username: &str,
        _host: &str,
        _password: &str,
    ) -> Result<()> {
        anyhow::bail!("system keyring is not implemented on this platform")
    }
    pub async fn load_password(&self, _profile: &str) -> Result<Option<String>> {
        Ok(None)
    }
    pub async fn has_password(&self, _profile: &str) -> Result<bool> {
        Ok(false)
    }
    pub async fn delete_password(&self, _profile: &str) -> Result<()> {
        Ok(())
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
