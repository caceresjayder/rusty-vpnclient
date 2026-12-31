use std::fmt;
use std::ops::Deref;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Redacted, zeroizing wrapper for sensitive UTF-8 strings (passwords, keys, tokens).
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    pub fn clear(&mut self) {
        self.0.zeroize();
        self.0.clear();
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Deref for SecretString {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for SecretString {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl Zeroize for SecretString {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Redacted, zeroizing wrapper for sensitive raw byte buffers.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn into_vec(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }

    pub fn clear(&mut self) {
        self.0.zeroize();
        self.0.clear();
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Deref for SecretBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for SecretBytes {
    fn from(value: Vec<u8>) -> Self {
        Self(value)
    }
}

impl Zeroize for SecretBytes {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secret_string_redaction_and_clear() {
        let mut s = SecretString::from("super-secret-value");
        assert_eq!(format!("{s:?}"), "[REDACTED]");
        assert_eq!(s.expose_secret(), "super-secret-value");
        assert_eq!(s.as_ref(), "super-secret-value");
        assert_eq!(&*s, "super-secret-value");

        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(json, "\"super-secret-value\"");
        let parsed: SecretString = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, s);

        s.clear();
        assert!(s.expose_secret().is_empty());

        let from_owned = SecretString::from(String::from("owned"));
        assert_eq!(from_owned.expose_secret(), "owned");
    }

    #[test]
    fn test_secret_bytes_redaction_and_into_vec() {
        let mut b = SecretBytes::from(vec![1u8, 2, 3, 4]);
        assert_eq!(format!("{b:?}"), "[REDACTED]");
        assert_eq!(b.as_slice(), &[1, 2, 3, 4]);
        assert_eq!(b.as_ref(), &[1, 2, 3, 4]);
        assert_eq!(&*b, &[1, 2, 3, 4]);

        b.clear();
        assert!(b.as_slice().is_empty());

        let owned = SecretBytes::from(vec![9u8, 8, 7]).into_vec();
        assert_eq!(owned, vec![9, 8, 7]);
    }
}
