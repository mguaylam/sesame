//! `authenticatorGetInfo` (CTAP 2.1, section 6.4).

use std::collections::BTreeMap;
use std::fmt;

use ciborium::Value;

use crate::cbor::{Fields, ValueExt};
use crate::error::{Error, Result};
use crate::pin::PinProtocol;

/// What an authenticator says about itself.
///
/// Only `versions` and `aaguid` are mandatory; everything else is optional
/// and left empty or `None` when absent.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthenticatorInfo {
    /// Supported protocol versions, such as `FIDO_2_1` or `U2F_V2`.
    pub versions: Vec<String>,
    /// Supported extensions, such as `credProtect` or `hmac-secret`.
    pub extensions: Vec<String>,
    /// The authenticator model identifier.
    pub aaguid: Aaguid,
    /// Options and their current state, such as `clientPin` or `rk`.
    pub options: BTreeMap<String, bool>,
    /// The largest message the authenticator accepts, in bytes.
    pub max_msg_size: Option<u64>,
    /// PIN/UV auth protocols, in the authenticator's order of preference.
    pub pin_uv_auth_protocols: Vec<u64>,
    /// The most credential IDs accepted in one list.
    pub max_credential_count_in_list: Option<u64>,
    /// The longest credential ID the authenticator issues, in bytes.
    pub max_credential_id_length: Option<u64>,
    /// Transports, such as `nfc` or `usb`.
    pub transports: Vec<String>,
    /// Supported COSE algorithm identifiers, such as -7 for ES256.
    pub algorithms: Vec<i64>,
    /// Whether the authenticator demands a PIN change before anything else.
    pub force_pin_change: Option<bool>,
    /// The current minimum PIN length, in Unicode code points.
    pub min_pin_length: Option<u64>,
    /// The firmware version.
    pub firmware_version: Option<u64>,
    /// How many more discoverable credentials fit, by the authenticator's
    /// own estimate.
    pub remaining_discoverable_credentials: Option<u64>,
}

impl AuthenticatorInfo {
    /// Parses the CBOR body of a getInfo response.
    pub(crate) fn from_cbor(value: &Value) -> Result<Self> {
        let fields = Fields::of(value)?;
        let text_list = |key| -> Vec<String> {
            fields
                .get(key)
                .and_then(Value::as_array)
                .map(|items| items.iter().filter_map(|v| v.as_text().map(str::to_owned)).collect())
                .unwrap_or_default()
        };
        let uint = |key| fields.get(key).and_then(Value::uint);

        let versions = text_list(0x01);
        if versions.is_empty() {
            return Err(Error::Malformed("getInfo without versions"));
        }
        let aaguid = fields
            .get(0x03)
            .and_then(Value::as_bytes)
            .and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
            .map(Aaguid)
            .ok_or(Error::Malformed("getInfo without a valid AAGUID"))?;
        let options = match fields.get(0x04) {
            Some(value) => Fields::of(value)?
                .text_entries()
                .filter_map(|(name, v)| Some((name.to_owned(), v.as_bool()?)))
                .collect(),
            None => BTreeMap::new(),
        };
        let pin_uv_auth_protocols = fields
            .get(0x06)
            .and_then(Value::as_array)
            .map(|items| items.iter().filter_map(Value::uint).collect())
            .unwrap_or_default();
        let algorithms = fields
            .get(0x0a)
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| Fields::of(item).ok()?.get_text_key("alg")?.sint())
                    .collect()
            })
            .unwrap_or_default();

        Ok(Self {
            versions,
            extensions: text_list(0x02),
            aaguid,
            options,
            max_msg_size: uint(0x05),
            pin_uv_auth_protocols,
            max_credential_count_in_list: uint(0x07),
            max_credential_id_length: uint(0x08),
            transports: text_list(0x09),
            algorithms,
            force_pin_change: fields.get(0x0c).and_then(Value::as_bool),
            min_pin_length: uint(0x0d),
            firmware_version: uint(0x0e),
            remaining_discoverable_credentials: uint(0x14),
        })
    }

    /// The state of option `name`, or `None` if the authenticator does not
    /// list it.
    pub fn option(&self, name: &str) -> Option<bool> {
        self.options.get(name).copied()
    }

    /// Whether the authenticator supports a PIN at all.
    pub fn supports_pin(&self) -> bool {
        self.option("clientPin").is_some()
    }

    /// Whether a PIN is currently set.
    pub fn pin_is_set(&self) -> bool {
        self.option("clientPin") == Some(true)
    }

    /// The minimum length of a new PIN, in code points (4 unless the
    /// authenticator says otherwise).
    pub fn min_pin_length(&self) -> usize {
        self.min_pin_length
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(4)
    }

    /// Whether `other` reports the same model, firmware and capabilities:
    /// what one authenticator reached two ways, such as a card and the
    /// USB device a bridge makes of it, looks like. Settings and counters
    /// that change with use are left out. Two keys of one model and
    /// firmware look the same too.
    pub fn looks_like(&self, other: &Self) -> bool {
        self.aaguid == other.aaguid
            && self.versions == other.versions
            && self.extensions == other.extensions
            && self.pin_uv_auth_protocols == other.pin_uv_auth_protocols
            && self.algorithms == other.algorithms
            && self.firmware_version == other.firmware_version
            && self.max_credential_id_length == other.max_credential_id_length
    }

    /// Whether the authenticator requires user verification (the PIN, on
    /// a card) for every operation, if it reports it.
    pub fn always_uv(&self) -> Option<bool> {
        self.option("alwaysUv")
    }

    /// Whether `alwaysUv` can be switched with `authenticatorConfig`.
    pub fn can_toggle_always_uv(&self) -> bool {
        self.option("authnrCfg") == Some(true) && self.always_uv().is_some() && self.pin_is_set()
    }

    /// Whether the authenticator can list and delete discoverable
    /// credentials, in the final or the pre-release form.
    pub fn supports_credential_management(&self) -> bool {
        self.option("credMgmt") == Some(true) || self.option("credentialMgmtPreview") == Some(true)
    }

    /// The PIN/UV auth protocol to use: 2 when offered, else 1.
    ///
    /// CTAP 2.0 authenticators that support a PIN but list no protocol
    /// implicitly speak protocol 1.
    pub fn preferred_pin_protocol(&self) -> Option<PinProtocol> {
        if !self.supports_pin() {
            return None;
        }
        let offers = |n| self.pin_uv_auth_protocols.contains(&n);
        if offers(2) {
            Some(PinProtocol::Two)
        } else if offers(1) || self.pin_uv_auth_protocols.is_empty() {
            Some(PinProtocol::One)
        } else {
            None
        }
    }
}

/// An authenticator model identifier (a UUID).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Aaguid(pub [u8; 16]);

impl fmt::Display for Aaguid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, byte) in self.0.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Aaguid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Aaguid({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::{bytes, decode, int, map};

    fn text(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn sample() -> Value {
        map(vec![
            (0x01, Value::Array(vec![text("FIDO_2_0"), text("FIDO_2_1")])),
            (0x02, Value::Array(vec![text("credProtect"), text("hmac-secret")])),
            (0x03, bytes(&[0x11; 16])),
            (
                0x04,
                Value::Map(vec![
                    (text("rk"), Value::Bool(true)),
                    (text("clientPin"), Value::Bool(true)),
                    (text("credMgmt"), Value::Bool(true)),
                ]),
            ),
            (0x06, Value::Array(vec![int(2), int(1)])),
            (
                0x0a,
                Value::Array(vec![Value::Map(vec![
                    (text("alg"), int(-7)),
                    (text("type"), text("public-key")),
                ])]),
            ),
            (0x0d, int(4)),
            (0x14, int(81)),
        ])
    }

    #[test]
    fn parses_a_typical_response() {
        let info = AuthenticatorInfo::from_cbor(&sample()).unwrap();
        assert_eq!(info.versions, ["FIDO_2_0", "FIDO_2_1"]);
        assert_eq!(info.extensions, ["credProtect", "hmac-secret"]);
        assert_eq!(info.aaguid.to_string(), "11111111-1111-1111-1111-111111111111");
        assert!(info.pin_is_set());
        assert!(info.supports_credential_management());
        assert_eq!(info.algorithms, [-7]);
        assert_eq!(info.min_pin_length(), 4);
        assert_eq!(info.remaining_discoverable_credentials, Some(81));
        assert_eq!(info.preferred_pin_protocol(), Some(PinProtocol::Two));
    }

    #[test]
    fn missing_versions_are_rejected() {
        let value = map(vec![(0x03, bytes(&[0; 16]))]);
        assert!(AuthenticatorInfo::from_cbor(&value).is_err());
    }

    #[test]
    fn protocol_one_is_implied_for_ctap_2_0() {
        let info = AuthenticatorInfo {
            options: BTreeMap::from([("clientPin".to_owned(), false)]),
            ..Default::default()
        };
        assert_eq!(info.preferred_pin_protocol(), Some(PinProtocol::One));
        assert!(!info.pin_is_set());
    }

    #[test]
    fn no_pin_support_means_no_protocol() {
        assert_eq!(AuthenticatorInfo::default().preferred_pin_protocol(), None);
    }

    #[test]
    fn decodes_from_bytes() {
        let encoded = crate::cbor::encode(&sample());
        let info = AuthenticatorInfo::from_cbor(&decode(&encoded).unwrap()).unwrap();
        assert_eq!(info.pin_uv_auth_protocols, [2, 1]);
    }
}
