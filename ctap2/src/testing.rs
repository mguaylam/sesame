//! An in-memory authenticator for tests, written from the specification.
//!
//! It keeps a PIN, a retry counter, a PIN token and a few passkeys, checks
//! every MAC, and records the commands it receives so that tests can prove
//! what was (and was not) sent. The app's demo mode uses it too, with
//! [`FakeAuthenticator::demo`].

use std::collections::VecDeque;

use ciborium::Value;
use sha2::{Digest, Sha256};

use crate::cbor::{self, Fields, ValueExt};
use crate::error::Error;
use crate::pin::PinProtocol;
use crate::pin::protocol::authenticator_side::AuthenticatorSide;
use crate::transport::{Channel, Command, Transport, TransportError};

pub struct FakeCredential {
    pub user_id: Vec<u8>,
    pub name: &'static str,
    pub display_name: &'static str,
    pub credential_id: Vec<u8>,
}

pub struct FakeAuthenticator {
    pub pin: Option<String>,
    pub retries: u64,
    pub protocols: Vec<u64>,
    pub token_with_permissions: bool,
    /// The alwaysUv option, or `None` when not reported (and not
    /// configurable).
    pub always_uv: Option<bool>,
    pub parties: Vec<(&'static str, Vec<FakeCredential>)>,
    pub aaguid: [u8; 16],
    /// More getInfo fields, by key.
    details: Vec<(i64, Value)>,
    /// Every request received, as (command, subcommand).
    pub log: Vec<(Command, i64)>,
    consecutive_failures: u8,
    key: AuthenticatorSide,
    token: Option<(PinProtocol, Vec<u8>, u64)>,
    pending: VecDeque<Value>,
}

const OK: u8 = 0x00;
const ERR_NO_CREDENTIALS: u8 = 0x2e;
const ERR_NOT_ALLOWED: u8 = 0x30;
const ERR_PIN_INVALID: u8 = 0x31;
const ERR_PIN_BLOCKED: u8 = 0x32;
const ERR_PIN_AUTH_INVALID: u8 = 0x33;
const ERR_PIN_AUTH_BLOCKED: u8 = 0x34;
const ERR_PIN_NOT_SET: u8 = 0x35;
const ERR_PIN_REQUIRED: u8 = 0x36;
const ERR_PIN_POLICY_VIOLATION: u8 = 0x37;
const ERR_UNAUTHORIZED_PERMISSION: u8 = 0x40;

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

impl FakeAuthenticator {
    pub fn new() -> Self {
        Self {
            pin: Some("1234".to_owned()),
            retries: 8,
            protocols: vec![2, 1],
            token_with_permissions: true,
            always_uv: Some(true),
            parties: vec![
                (
                    "github.com",
                    vec![
                        FakeCredential {
                            user_id: vec![1],
                            name: "alex",
                            display_name: "Alex",
                            credential_id: vec![0xc1; 64],
                        },
                        FakeCredential {
                            user_id: vec![2],
                            name: "alex-work",
                            display_name: "Alex (work)",
                            credential_id: vec![0xc2; 64],
                        },
                    ],
                ),
                (
                    "webauthn.io",
                    vec![FakeCredential {
                        user_id: vec![3],
                        name: "test",
                        display_name: "test",
                        credential_id: vec![0xc3; 64],
                    }],
                ),
            ],
            aaguid: [0xaa; 16],
            details: Vec::new(),
            log: Vec::new(),
            consecutive_failures: 0,
            key: AuthenticatorSide::new(0x24),
            token: None,
            pending: VecDeque::new(),
        }
    }

    /// A key that looks like FIDO2Applet on a Java Card, with made-up
    /// passkeys, for the demo mode. Its PIN is 123456.
    pub fn demo() -> Self {
        let credential = |id: u8, name, display_name| FakeCredential {
            user_id: vec![id],
            name,
            display_name,
            credential_id: vec![id; 64],
        };
        Self {
            pin: Some("123456".to_owned()),
            parties: vec![
                ("github.com", vec![credential(1, "camille", "Camille Tremblay")]),
                ("gitlab.gnome.org", vec![credential(2, "ctremblay", "Camille Tremblay")]),
                ("id.fedoraproject.org", vec![credential(3, "ctremblay", "Camille Tremblay")]),
                (
                    "webauthn.io",
                    vec![credential(4, "camille", "Camille"), credential(5, "camille-test", "Camille (test)")],
                ),
            ],
            aaguid: [0x5e, 0x5a, 0x3e, 0x00, 0xd3, 0x40, 0x4b, 0x1e, 0x9c, 0x2b, 0x51, 0x7a, 0x8f, 0x06, 0xc4, 0x21],
            details: vec![
                (0x02, Value::Array(vec![text("credProtect"), text("hmac-secret")])),
                (0x05, cbor::int(1200)),
                (
                    0x0a,
                    Value::Array(vec![Value::Map(vec![(text("alg"), cbor::int(-7)), (text("type"), text("public-key"))])]),
                ),
                (0x0d, cbor::int(4)),
                (0x0e, cbor::int(2)),
                (0x14, cbor::int(50)),
            ],
            ..Self::new()
        }
    }

    /// Forgets the PIN token, as a card reset or SELECT would.
    pub fn forget_token(&mut self) {
        self.token = None;
    }

    fn info(&self) -> Value {
        let mut options = vec![
            (text("rk"), Value::Bool(true)),
            (text("clientPin"), Value::Bool(self.pin.is_some())),
            (text("credMgmt"), Value::Bool(true)),
            (text("pinUvAuthToken"), Value::Bool(self.token_with_permissions)),
        ];
        if let Some(always_uv) = self.always_uv {
            options.push((text("authnrCfg"), Value::Bool(true)));
            options.push((text("alwaysUv"), Value::Bool(always_uv)));
        }
        let mut fields = vec![
            (0x01, Value::Array(vec![text("FIDO_2_0"), text("FIDO_2_1")])),
            (0x03, cbor::bytes(&self.aaguid)),
            (0x04, Value::Map(options)),
            (0x06, Value::Array(self.protocols.iter().map(|&p| cbor::int(p as i64)).collect())),
        ];
        fields.extend(self.details.iter().cloned());
        fields.sort_by_key(|(key, _)| *key);
        cbor::map(fields)
    }

    fn client_pin(&mut self, request: Fields<'_>) -> Result<Value, u8> {
        // Like FIDO2Applet, insist on pinUvAuthProtocol in every request.
        if !matches!(request.get(0x01).and_then(Value::sint), Some(1 | 2)) {
            return Err(0x14);
        }
        let subcommand = request.get(0x02).and_then(Value::sint).ok_or(0x14u8)?;
        match subcommand {
            0x01 => Ok(cbor::map(vec![(0x03, cbor::int(self.retries as i64))])),
            0x02 => Ok(cbor::map(vec![(0x01, self.key.cose_key())])),
            0x03 => {
                if self.pin.is_some() {
                    return Err(ERR_PIN_REQUIRED);
                }
                let (protocol, shared) = self.agree(request)?;
                let new_pin_enc = request.get(0x05).and_then(Value::as_bytes).ok_or(0x14u8)?;
                Self::check_mac(protocol, &shared, new_pin_enc, request)?;
                self.pin = Some(Self::decrypt_new_pin(protocol, &shared, new_pin_enc)?);
                self.token = None;
                Ok(Value::Null)
            }
            0x04 => {
                if self.pin.is_none() {
                    return Err(ERR_PIN_NOT_SET);
                }
                let (protocol, shared) = self.agree(request)?;
                let new_pin_enc = request.get(0x05).and_then(Value::as_bytes).ok_or(0x14u8)?;
                let pin_hash_enc = request.get(0x06).and_then(Value::as_bytes).ok_or(0x14u8)?;
                Self::check_mac(protocol, &shared, &[new_pin_enc.as_slice(), pin_hash_enc].concat(), request)?;
                self.check_pin_hash(protocol, &shared, pin_hash_enc)?;
                self.pin = Some(Self::decrypt_new_pin(protocol, &shared, new_pin_enc)?);
                self.token = None;
                Ok(Value::Null)
            }
            0x05 | 0x09 => {
                if self.pin.is_none() {
                    return Err(ERR_PIN_NOT_SET);
                }
                let (protocol, shared) = self.agree(request)?;
                let encrypted = request.get(0x06).and_then(Value::as_bytes).ok_or(0x14u8)?;
                self.check_pin_hash(protocol, &shared, encrypted)?;
                let permissions = match subcommand {
                    0x09 => request.get(0x09).and_then(Value::uint).ok_or(0x14u8)?,
                    _ => 0x04,
                };
                let token = vec![0x77; 32];
                let encrypted = AuthenticatorSide::encrypt(protocol, &shared, &token);
                self.token = Some((protocol, token, permissions));
                Ok(cbor::map(vec![(0x02, cbor::bytes(&encrypted))]))
            }
            _ => Err(0x3e),
        }
    }

    /// Reads the protocol and derives the shared secret of a request.
    fn agree(&self, request: Fields<'_>) -> Result<(PinProtocol, Vec<u8>), u8> {
        let protocol = match request.get(0x01).and_then(Value::sint) {
            Some(1) => PinProtocol::One,
            Some(2) => PinProtocol::Two,
            _ => return Err(0x02),
        };
        Ok((protocol, self.key.shared(protocol, request.get(0x03).ok_or(0x14u8)?)))
    }

    fn check_mac(protocol: PinProtocol, shared: &[u8], message: &[u8], request: Fields<'_>) -> Result<(), u8> {
        let expected = AuthenticatorSide::mac(protocol, shared, message);
        if request.get(0x04).and_then(Value::as_bytes) != Some(&expected) {
            return Err(ERR_PIN_AUTH_INVALID);
        }
        Ok(())
    }

    /// Checks an encrypted PIN hash, counting failures like a real key.
    fn check_pin_hash(&mut self, protocol: PinProtocol, shared: &[u8], encrypted: &[u8]) -> Result<(), u8> {
        if self.retries == 0 {
            return Err(ERR_PIN_BLOCKED);
        }
        if self.consecutive_failures >= 3 {
            return Err(ERR_PIN_AUTH_BLOCKED);
        }
        let pin = self.pin.as_deref().ok_or(ERR_PIN_NOT_SET)?;
        let pin_hash = AuthenticatorSide::decrypt(protocol, shared, encrypted);
        if pin_hash != Sha256::digest(pin.as_bytes())[..16] {
            self.retries -= 1;
            self.consecutive_failures += 1;
            self.token = None;
            return Err(match (self.retries, self.consecutive_failures) {
                (0, _) => ERR_PIN_BLOCKED,
                (_, 3..) => ERR_PIN_AUTH_BLOCKED,
                _ => ERR_PIN_INVALID,
            });
        }
        self.retries = 8;
        self.consecutive_failures = 0;
        Ok(())
    }

    fn decrypt_new_pin(protocol: PinProtocol, shared: &[u8], encrypted: &[u8]) -> Result<String, u8> {
        let expected_len = match protocol {
            PinProtocol::One => 64,
            PinProtocol::Two => 80,
        };
        if encrypted.len() != expected_len {
            return Err(ERR_PIN_POLICY_VIOLATION);
        }
        let padded = AuthenticatorSide::decrypt(protocol, shared, encrypted);
        let end = padded.iter().position(|&b| b == 0).ok_or(ERR_PIN_POLICY_VIOLATION)?;
        if end < 4 || padded[end..].iter().any(|&b| b != 0) {
            return Err(ERR_PIN_POLICY_VIOLATION);
        }
        String::from_utf8(padded[..end].to_vec()).map_err(|_| ERR_PIN_POLICY_VIOLATION)
    }

    fn check_token(&self, request: Fields<'_>, subcommand: i64) -> Result<(), u8> {
        let (protocol, token, permissions) = self.token.as_ref().ok_or(ERR_PIN_AUTH_INVALID)?;
        let mut message = vec![subcommand as u8];
        if let Some(params) = request.get(0x02) {
            message.extend_from_slice(&cbor::encode(params));
        }
        let expected = AuthenticatorSide::mac(*protocol, token, &message);
        if request.get(0x03).and_then(Value::sint) != Some(protocol.number().into())
            || request.get(0x04).and_then(Value::as_bytes) != Some(&expected)
        {
            return Err(ERR_PIN_AUTH_INVALID);
        }
        if permissions & 0x04 == 0 {
            return Err(ERR_UNAUTHORIZED_PERMISSION);
        }
        Ok(())
    }

    /// Like FIDO2Applet: only the alwaysUv toggle, with an `acfg` token.
    fn config(&mut self, request: Fields<'_>) -> Result<Value, u8> {
        let subcommand = request.get(0x01).and_then(Value::sint).ok_or(0x14u8)?;
        if subcommand != 0x02 || self.always_uv.is_none() {
            return Err(0x02);
        }
        let (protocol, token, permissions) = self.token.as_ref().ok_or(ERR_PIN_REQUIRED)?;
        let mut message = vec![0xff; 32];
        message.extend_from_slice(&[0x0d, 0x02]);
        let expected = AuthenticatorSide::mac(*protocol, token, &message);
        if request.get(0x03).and_then(Value::sint) != Some(protocol.number().into())
            || request.get(0x04).and_then(Value::as_bytes) != Some(&expected)
        {
            return Err(ERR_PIN_AUTH_INVALID);
        }
        if permissions & 0x20 == 0 {
            return Err(ERR_PIN_AUTH_INVALID);
        }
        self.always_uv = self.always_uv.map(|on| !on);
        self.token = None;
        Ok(Value::Null)
    }

    fn credential_management(&mut self, request: Fields<'_>) -> Result<Value, u8> {
        let subcommand = request.get(0x01).and_then(Value::sint).ok_or(0x14u8)?;
        match subcommand {
            0x01 => {
                self.check_token(request, subcommand)?;
                let count = self.parties.iter().map(|(_, c)| c.len()).sum::<usize>();
                Ok(cbor::map(vec![(0x01, cbor::int(count as i64)), (0x02, cbor::int(50))]))
            }
            0x02 => {
                self.check_token(request, subcommand)?;
                let total = self.parties.len();
                let mut responses: VecDeque<Value> = self
                    .parties
                    .iter()
                    .enumerate()
                    .map(|(i, (rp, _))| {
                        let mut entries = vec![
                            (0x03, Value::Map(vec![(text("id"), text(rp))])),
                            (0x04, cbor::bytes(&Sha256::digest(rp.as_bytes()))),
                        ];
                        if i == 0 {
                            entries.push((0x05, cbor::int(total as i64)));
                        }
                        cbor::map(entries)
                    })
                    .collect();
                let first = responses.pop_front().ok_or(ERR_NO_CREDENTIALS)?;
                self.pending = responses;
                Ok(first)
            }
            0x04 => {
                self.check_token(request, subcommand)?;
                let hash = request
                    .get(0x02)
                    .and_then(|p| Fields::of(p).ok()?.get(0x01).cloned())
                    .and_then(|v| v.as_bytes().cloned())
                    .ok_or(0x14u8)?;
                let credentials = self
                    .parties
                    .iter()
                    .find(|(rp, _)| Sha256::digest(rp.as_bytes())[..] == hash[..])
                    .map(|(_, c)| c)
                    .ok_or(ERR_NO_CREDENTIALS)?;
                let total = credentials.len();
                let mut responses: VecDeque<Value> = credentials
                    .iter()
                    .enumerate()
                    .map(|(i, c)| {
                        let mut entries = vec![
                            (
                                0x06,
                                Value::Map(vec![
                                    (text("id"), cbor::bytes(&c.user_id)),
                                    (text("name"), text(c.name)),
                                    (text("displayName"), text(c.display_name)),
                                ]),
                            ),
                            (
                                0x07,
                                Value::Map(vec![
                                    (text("id"), cbor::bytes(&c.credential_id)),
                                    (text("type"), text("public-key")),
                                ]),
                            ),
                            (0x08, self.key.cose_key()),
                        ];
                        if i == 0 {
                            entries.push((0x09, cbor::int(total as i64)));
                        }
                        entries.push((0x0a, cbor::int(2)));
                        entries.push((0x0b, cbor::bytes(&[0xee; 32])));
                        cbor::map(entries)
                    })
                    .collect();
                let first = responses.pop_front().ok_or(ERR_NO_CREDENTIALS)?;
                self.pending = responses;
                Ok(first)
            }
            0x03 | 0x05 => self.pending.pop_front().ok_or(ERR_NOT_ALLOWED),
            0x06 => {
                self.check_token(request, subcommand)?;
                let id = request
                    .get(0x02)
                    .and_then(|p| Fields::of(p).ok()?.get(0x02).cloned())
                    .and_then(|d| Fields::of(&d).ok()?.get_text_key("id").and_then(Value::as_bytes).cloned())
                    .ok_or(0x14u8)?;
                let before: usize = self.parties.iter().map(|(_, c)| c.len()).sum();
                for (_, credentials) in &mut self.parties {
                    credentials.retain(|c| c.credential_id != id);
                }
                self.parties.retain(|(_, c)| !c.is_empty());
                let after: usize = self.parties.iter().map(|(_, c)| c.len()).sum();
                // Like FIDO2Applet, any write invalidates the PIN token.
                self.token = None;
                if before == after { Err(ERR_NO_CREDENTIALS) } else { Ok(Value::Null) }
            }
            _ => Err(0x3e),
        }
    }
}

impl Default for FakeAuthenticator {
    fn default() -> Self {
        Self::new()
    }
}

impl Transport for FakeAuthenticator {
    fn exclusive(&mut self, work: &mut dyn FnMut(&mut dyn Channel) -> Result<(), Error>) -> Result<(), Error> {
        work(self)
    }
}

impl Channel for FakeAuthenticator {
    fn transact(&mut self, command: Command, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        let request = if payload.is_empty() { None } else { Some(cbor::decode(payload).unwrap()) };
        let fields = request.as_ref().map(|r| Fields::of(r).unwrap());
        let subcommand = match command {
            Command::ClientPin => fields.and_then(|f| f.get(0x02)).and_then(Value::sint),
            _ => fields.and_then(|f| f.get(0x01)).and_then(Value::sint),
        };
        self.log.push((command, subcommand.unwrap_or(0)));
        // Any command other than "get next" ends an enumeration.
        if !(command == Command::CredentialManagement && matches!(subcommand, Some(0x03 | 0x05))) {
            self.pending.clear();
        }
        let result = match command {
            Command::GetInfo => Ok(self.info()),
            Command::ClientPin => self.client_pin(fields.unwrap()),
            Command::CredentialManagement => self.credential_management(fields.unwrap()),
            Command::CredentialManagementPreview => Err(0x01),
            Command::AuthenticatorConfig => self.config(fields.unwrap()),
        };
        Ok(match result {
            Ok(Value::Null) => vec![OK],
            Ok(body) => [vec![OK], cbor::encode(&body)].concat(),
            Err(status) => vec![status],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Authenticator, Error, Permissions, Pin, Status};

    fn pin_token_attempts(fake: &FakeAuthenticator) -> usize {
        fake.log
            .iter()
            .filter(|(c, s)| *c == Command::ClientPin && matches!(s, 0x05 | 0x09))
            .count()
    }

    fn open(fake: FakeAuthenticator) -> Authenticator<FakeAuthenticator> {
        Authenticator::new(fake).unwrap()
    }

    #[test]
    fn reads_info_and_retries_without_a_pin() {
        let mut authenticator = open(FakeAuthenticator::new());
        assert!(authenticator.info().pin_is_set());
        assert!(authenticator.info().supports_credential_management());
        let retries = authenticator.pin_retries().unwrap();
        assert_eq!(retries.retries, 8);
        assert!(!retries.power_cycle_required);
    }

    #[test]
    fn lists_passkeys_with_every_protocol_variant() {
        for (protocols, with_permissions) in
            [(vec![2, 1], true), (vec![2, 1], false), (vec![1], true), (vec![1], false)]
        {
            let mut fake = FakeAuthenticator::new();
            fake.protocols = protocols;
            fake.token_with_permissions = with_permissions;
            let mut authenticator = open(fake);

            let token = authenticator
                .pin_token(&Pin::new("1234").unwrap(), Permissions::CREDENTIAL_MANAGEMENT)
                .unwrap();
            let metadata = authenticator.credentials_metadata(&token).unwrap();
            assert_eq!((metadata.existing, metadata.remaining), (3, 50));

            let parties = authenticator.relying_parties(&token).unwrap();
            let ids: Vec<_> = parties.iter().map(|p| p.id.as_deref().unwrap()).collect();
            assert_eq!(ids, ["github.com", "webauthn.io"]);

            let credentials = authenticator.credentials(&token, &parties[0]).unwrap();
            let names: Vec<_> = credentials.iter().map(|c| c.user.name.as_deref().unwrap()).collect();
            assert_eq!(names, ["alex", "alex-work"]);
            assert_eq!(credentials[0].user.display_name.as_deref(), Some("Alex"));
            assert_eq!(credentials[0].id.0, vec![0xc1; 64]);
            assert_eq!(credentials[0].cred_protect, Some(2));
        }
    }

    #[test]
    fn prefers_protocol_two() {
        let mut authenticator = open(FakeAuthenticator::new());
        let token = authenticator
            .pin_token(&Pin::new("1234").unwrap(), Permissions::CREDENTIAL_MANAGEMENT)
            .unwrap();
        assert_eq!(token.protocol(), crate::pin::PinProtocol::Two);
    }

    #[test]
    fn a_wrong_pin_costs_one_attempt_and_is_never_retried() {
        let mut authenticator = open(FakeAuthenticator::new());
        let error = authenticator
            .pin_token(&Pin::new("9999").unwrap(), Permissions::CREDENTIAL_MANAGEMENT)
            .unwrap_err();
        assert_eq!(error.status(), Some(Status::PinInvalid));
        assert_eq!(authenticator.pin_retries().unwrap().retries, 7);
        assert_eq!(pin_token_attempts(&authenticator.into_transport()), 1);
    }

    #[test]
    fn three_wrong_pins_in_a_row_require_a_power_cycle() {
        let mut authenticator = open(FakeAuthenticator::new());
        let wrong = Pin::new("0000").unwrap();
        let statuses: Vec<_> = (0..4)
            .map(|_| {
                authenticator
                    .pin_token(&wrong, Permissions::CREDENTIAL_MANAGEMENT)
                    .unwrap_err()
                    .status()
            })
            .collect();
        assert_eq!(
            statuses,
            [
                Some(Status::PinInvalid),
                Some(Status::PinInvalid),
                Some(Status::PinAuthBlocked),
                Some(Status::PinAuthBlocked)
            ]
        );
    }

    #[test]
    fn an_invalidated_token_is_reported_not_renewed() {
        let mut authenticator = open(FakeAuthenticator::new());
        let token = authenticator
            .pin_token(&Pin::new("1234").unwrap(), Permissions::CREDENTIAL_MANAGEMENT)
            .unwrap();
        let mut fake = authenticator.into_transport();
        fake.forget_token();
        let mut authenticator = Authenticator::new(fake).unwrap();
        let error = authenticator.relying_parties(&token).unwrap_err();
        assert_eq!(error.status(), Some(Status::PinAuthInvalid));
        assert_eq!(pin_token_attempts(&authenticator.into_transport()), 1);
    }

    #[test]
    fn no_passkeys_is_an_empty_list() {
        let mut fake = FakeAuthenticator::new();
        fake.parties.clear();
        let mut authenticator = open(fake);
        let token = authenticator
            .pin_token(&Pin::new("1234").unwrap(), Permissions::CREDENTIAL_MANAGEMENT)
            .unwrap();
        assert!(authenticator.relying_parties(&token).unwrap().is_empty());
    }

    #[test]
    fn nothing_is_sent_when_no_pin_is_set() {
        let mut fake = FakeAuthenticator::new();
        fake.pin = None;
        let mut authenticator = open(fake);
        let error = authenticator
            .pin_token(&Pin::new("1234").unwrap(), Permissions::CREDENTIAL_MANAGEMENT)
            .unwrap_err();
        assert_eq!(error.status(), Some(Status::PinNotSet));
        let fake = authenticator.into_transport();
        assert!(fake.log.iter().all(|(c, _)| *c == Command::GetInfo));
    }

    fn config_writes(fake: &FakeAuthenticator) -> usize {
        fake.log.iter().filter(|(c, _)| *c == Command::AuthenticatorConfig).count()
    }

    #[test]
    fn switches_always_uv_both_ways_with_either_protocol() {
        for protocols in [vec![2, 1], vec![1]] {
            let mut fake = FakeAuthenticator::new();
            fake.protocols = protocols;
            let mut authenticator = open(fake);
            assert!(authenticator.info().can_toggle_always_uv());
            let pin = Pin::new("1234").unwrap();
            let token = authenticator.pin_token(&pin, Permissions::AUTHENTICATOR_CONFIG).unwrap();
            authenticator.set_always_uv(&token, false).unwrap();
            assert_eq!(authenticator.info().always_uv(), Some(false));
            // The write spent the token, like on FIDO2Applet.
            let token = authenticator.pin_token(&pin, Permissions::AUTHENTICATOR_CONFIG).unwrap();
            authenticator.set_always_uv(&token, true).unwrap();
            assert_eq!(authenticator.info().always_uv(), Some(true));
            assert_eq!(config_writes(&authenticator.into_transport()), 2);
        }
    }

    #[test]
    fn never_toggles_a_setting_that_already_matches() {
        let mut authenticator = open(FakeAuthenticator::new());
        let token = authenticator
            .pin_token(&Pin::new("1234").unwrap(), Permissions::AUTHENTICATOR_CONFIG)
            .unwrap();
        // The card says alwaysUv is on: asking for on must not flip it off.
        authenticator.set_always_uv(&token, true).unwrap();
        let fake = authenticator.into_transport();
        assert_eq!(fake.always_uv, Some(true));
        assert_eq!(config_writes(&fake), 0);
    }

    #[test]
    fn config_needs_the_acfg_permission() {
        let mut authenticator = open(FakeAuthenticator::new());
        let token = authenticator
            .pin_token(&Pin::new("1234").unwrap(), Permissions::CREDENTIAL_MANAGEMENT)
            .unwrap();
        let error = authenticator.set_always_uv(&token, false).unwrap_err();
        assert_eq!(error.status(), Some(Status::PinAuthInvalid));
        assert_eq!(authenticator.into_transport().always_uv, Some(true));
    }

    #[test]
    fn config_is_refused_without_authnr_cfg() {
        let mut fake = FakeAuthenticator::new();
        fake.always_uv = None;
        let mut authenticator = open(fake);
        let token = authenticator
            .pin_token(&Pin::new("1234").unwrap(), Permissions::AUTHENTICATOR_CONFIG)
            .unwrap();
        assert!(matches!(authenticator.set_always_uv(&token, false), Err(Error::Unsupported(_))));
        assert_eq!(config_writes(&authenticator.into_transport()), 0);
    }

    fn client_pin_writes(fake: &FakeAuthenticator) -> usize {
        fake.log
            .iter()
            .filter(|(c, s)| *c == Command::ClientPin && matches!(s, 0x03 | 0x04))
            .count()
    }

    #[test]
    fn sets_a_first_pin_with_either_protocol() {
        for protocols in [vec![2, 1], vec![1]] {
            let mut fake = FakeAuthenticator::new();
            fake.pin = None;
            fake.protocols = protocols;
            let mut authenticator = open(fake);
            authenticator.set_pin(&Pin::new("clé-4321").unwrap()).unwrap();
            assert!(authenticator.info().pin_is_set());
            assert!(authenticator.pin_token(&Pin::new("clé-4321").unwrap(), Permissions::CREDENTIAL_MANAGEMENT).is_ok());
            assert_eq!(authenticator.into_transport().pin.as_deref(), Some("clé-4321"));
        }
    }

    #[test]
    fn invalid_new_pins_are_never_sent() {
        let mut fake = FakeAuthenticator::new();
        fake.pin = None;
        let mut authenticator = open(fake);
        let error = authenticator.set_pin(&Pin::new("123").unwrap()).unwrap_err();
        assert!(matches!(error, Error::Pin(crate::PinError::TooShort { min: 4 })));
        let error = authenticator
            .change_pin(&Pin::new("1234").unwrap(), &Pin::new("5678").unwrap())
            .unwrap_err();
        assert_eq!(error.status(), Some(Status::PinNotSet));
        assert_eq!(client_pin_writes(&authenticator.into_transport()), 0);
    }

    #[test]
    fn set_pin_refuses_to_replace_an_existing_pin() {
        let mut authenticator = open(FakeAuthenticator::new());
        let error = authenticator.set_pin(&Pin::new("5678").unwrap()).unwrap_err();
        assert_eq!(error.status(), Some(Status::NotAllowed));
        assert_eq!(client_pin_writes(&authenticator.into_transport()), 0);
    }

    #[test]
    fn changes_the_pin_with_either_protocol() {
        for protocols in [vec![2, 1], vec![1]] {
            let mut fake = FakeAuthenticator::new();
            fake.protocols = protocols;
            let mut authenticator = open(fake);
            authenticator
                .change_pin(&Pin::new("1234").unwrap(), &Pin::new("5678").unwrap())
                .unwrap();
            let fake = authenticator.into_transport();
            assert_eq!(fake.pin.as_deref(), Some("5678"));
            assert_eq!(fake.retries, 8);
        }
    }

    #[test]
    fn a_wrong_current_pin_costs_one_attempt_and_changes_nothing() {
        let mut authenticator = open(FakeAuthenticator::new());
        let error = authenticator
            .change_pin(&Pin::new("0000").unwrap(), &Pin::new("5678").unwrap())
            .unwrap_err();
        assert_eq!(error.status(), Some(Status::PinInvalid));
        let fake = authenticator.into_transport();
        assert_eq!(fake.pin.as_deref(), Some("1234"));
        assert_eq!(fake.retries, 7);
        assert_eq!(client_pin_writes(&fake), 1);
    }

    #[test]
    fn deletes_a_passkey_and_reports_the_spent_token() {
        let mut authenticator = open(FakeAuthenticator::new());
        let pin = Pin::new("1234").unwrap();
        let token = authenticator.pin_token(&pin, Permissions::CREDENTIAL_MANAGEMENT).unwrap();
        let parties = authenticator.relying_parties(&token).unwrap();
        let credentials = authenticator.credentials(&token, &parties[0]).unwrap();
        authenticator.delete_credential(&token, &credentials[0].id).unwrap();

        // The write spent the token, as on FIDO2Applet.
        let error = authenticator.relying_parties(&token).unwrap_err();
        assert_eq!(error.status(), Some(Status::PinAuthInvalid));

        let token = authenticator.pin_token(&pin, Permissions::CREDENTIAL_MANAGEMENT).unwrap();
        let parties = authenticator.relying_parties(&token).unwrap();
        let remaining = authenticator.credentials(&token, &parties[0]).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].user.name.as_deref(), Some("alex-work"));
    }

    #[test]
    fn deleting_a_missing_passkey_fails() {
        let mut authenticator = open(FakeAuthenticator::new());
        let token = authenticator
            .pin_token(&Pin::new("1234").unwrap(), Permissions::CREDENTIAL_MANAGEMENT)
            .unwrap();
        let error = authenticator
            .delete_credential(&token, &crate::CredentialId(vec![0xff; 64]))
            .unwrap_err();
        assert_eq!(error.status(), Some(Status::NoCredentials));
    }
}
