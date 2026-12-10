//! Discoverable credentials as reported by credential management.

use std::fmt;

use ciborium::Value;

use crate::cbor::{Fields, ValueExt};
use crate::error::{Error, Result};

/// Storage counters from `getCredsMetadata`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialsMetadata {
    /// Discoverable credentials currently stored.
    pub existing: u64,
    /// How many more fit, by the authenticator's own estimate.
    pub remaining: u64,
}

/// A relying party (a site) with at least one discoverable credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelyingParty {
    /// The RP ID, such as `github.com`. Some authenticators omit it.
    pub id: Option<String>,
    /// The human-readable name, if the site gave one.
    pub name: Option<String>,
    /// SHA-256 of the RP ID, which identifies the party in later requests.
    pub id_hash: [u8; 32],
}

impl RelyingParty {
    pub(crate) fn from_cbor(value: &Value) -> Result<Self> {
        let fields = Fields::of(value)?;
        let entity = fields.get(0x03).map(Fields::of).transpose()?;
        let text = |key| {
            entity
                .and_then(|e| e.get_text_key(key))
                .and_then(Value::as_text)
                .map(str::to_owned)
        };
        let id_hash = fields
            .get(0x04)
            .and_then(Value::as_bytes)
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            .ok_or(Error::Malformed("relying party without an ID hash"))?;
        Ok(Self { id: text("id"), name: text("name"), id_hash })
    }
}

/// One discoverable credential (a passkey).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    /// The account it belongs to.
    pub user: User,
    /// Identifies the credential for deletion.
    pub id: CredentialId,
    /// The credProtect level (1 to 3), if the authenticator reports it.
    pub cred_protect: Option<u8>,
}

impl Credential {
    pub(crate) fn from_cbor(value: &Value) -> Result<Self> {
        let fields = Fields::of(value)?;
        let user = Fields::of(fields.get(0x06).ok_or(Error::Malformed("credential without a user"))?)?;
        let descriptor =
            Fields::of(fields.get(0x07).ok_or(Error::Malformed("credential without an ID"))?)?;
        let text = |key| user.get_text_key(key).and_then(Value::as_text).map(str::to_owned);
        Ok(Self {
            user: User {
                id: user
                    .get_text_key("id")
                    .and_then(Value::as_bytes)
                    .cloned()
                    .ok_or(Error::Malformed("user without an ID"))?,
                name: text("name"),
                display_name: text("displayName"),
            },
            id: CredentialId(
                descriptor
                    .get_text_key("id")
                    .and_then(Value::as_bytes)
                    .cloned()
                    .ok_or(Error::Malformed("credential descriptor without an ID"))?,
            ),
            // largeBlobKey (0x0B) is a secret and is deliberately not read.
            cred_protect: fields
                .get(0x0a)
                .and_then(Value::uint)
                .and_then(|n| u8::try_from(n).ok()),
        })
    }
}

/// The account a credential belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    /// The site's opaque user handle.
    pub id: Vec<u8>,
    /// The account name, such as an email address.
    pub name: Option<String>,
    /// The name shown to people.
    pub display_name: Option<String>,
}

/// A credential ID.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CredentialId(pub Vec<u8>);

impl fmt::Debug for CredentialId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CredentialId({} bytes)", self.0.len())
    }
}
