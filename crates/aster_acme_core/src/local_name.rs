//! Portable managed-directory names shared by account and certificate identities.
//! This is a pure naming rule, not filesystem access or Windows ACL policy.

use serde::{Deserialize, Serialize};
use std::{fmt, marker::PhantomData, str::FromStr};

/// Accept one ASCII component that can be represented on Unix and Windows.
/// Owners may impose narrower alphabets and lengths. DOS device names remain
/// reserved even with an extension; wildcard DNS identifiers are not file names.
#[must_use]
pub fn valid_component(value: &str) -> bool {
    if value.is_empty()
        || value.len() > 253
        || matches!(value, "." | "..")
        || value.ends_with(['.', ' '])
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return false;
    }
    let stem = value
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        && !matches!(
            stem.strip_prefix("COM")
                .or_else(|| stem.strip_prefix("LPT")),
            Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9")
        )
}

/// The rule every local identifier shares (account, DNS provider profile and
/// deployment names): 1..=64 ASCII letters, digits, `-` and `_`, and a portable
/// component, so DOS device names such as `CON` and `NUL` are refused too.
fn valid_local_id(value: &str) -> bool {
    value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        && valid_component(value)
}

/// What a [`LocalId`] names; selects the type and its refusal text.
pub trait LocalIdKind {
    /// Human name used in [`InvalidLocalId`].
    const NAME: &'static str;
}

/// Kind marker of [`AccountName`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Account {}
/// Kind marker of [`ProviderName`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Provider {}
/// Kind marker of [`DeploymentId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Deployment {}

impl LocalIdKind for Account {
    const NAME: &'static str = "account name";
}
impl LocalIdKind for Provider {
    const NAME: &'static str = "DNS provider profile name";
}
impl LocalIdKind for Deployment {
    const NAME: &'static str = "deployment ID";
}

/// A local identifier checked once, when it is built.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LocalId<K> {
    value: String,
    kind: PhantomData<K>,
}

/// Local account name.
pub type AccountName = LocalId<Account>;
/// DNS provider profile name.
pub type ProviderName = LocalId<Provider>;
/// Certificate deployment ID.
pub type DeploymentId = LocalId<Deployment>;

/// A string that is not a valid local identifier; never echoes the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{kind} must be 1 to 64 ASCII letters, digits, '-' or '_', and not a reserved device name")]
pub struct InvalidLocalId {
    kind: &'static str,
}

impl<K> LocalId<K> {
    /// The identifier as stored.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.value
    }
}

impl<K: LocalIdKind> TryFrom<String> for LocalId<K> {
    type Error = InvalidLocalId;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if valid_local_id(&value) {
            Ok(Self {
                value,
                kind: PhantomData,
            })
        } else {
            Err(InvalidLocalId { kind: K::NAME })
        }
    }
}

impl<K: LocalIdKind> FromStr for LocalId<K> {
    type Err = InvalidLocalId;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::try_from(value.to_owned())
    }
}

impl<K> From<LocalId<K>> for String {
    fn from(id: LocalId<K>) -> Self {
        id.value
    }
}

impl<K> fmt::Display for LocalId<K> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.value)
    }
}

impl<K> Serialize for LocalId<K> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.value)
    }
}

impl<'de, K: LocalIdKind> Deserialize<'de> for LocalId<K> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::try_from(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests;
