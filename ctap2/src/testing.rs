//! An in-memory authenticator for tests, written from the specification.
//!
//! It keeps a PIN, a retry counter, a PIN token and a few passkeys, checks
//! every MAC, and records the commands it receives so that tests can prove
//! what was (and was not) sent.

use std::collections::VecDeque;

use ciborium::Value;
use sha2::{Digest, Sha256};

use crate::cbor::{self, Fields, ValueExt};
use crate::error::Error;
use crate::pin::PinProtocol;
use crate::pin::protocol::tests::AuthenticatorSide;
use crate::transport::{Channel, Command, Transport, TransportError};

pub(crate) struct FakeCredential {
    pub user_id: Vec<u8>,
    pub name: &'static str,
    pub display_name: &'static str,
    pub credential_id: Vec<u8>,
}

pub(crate) struct FakeAuthenticator {
    pub pin: Option<&'static str>,
    pub retries: u64,
    pub protocols: Vec<u64>,
    pub token_with_permissions: bool,
    pub parties: Vec<(&'static str, Vec<FakeCredential>)>,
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
const ERR_UNAUTHORIZED_PERMISSION: u8 = 0x40;

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

impl FakeAuthenticator {
    pub(crate) fn new() -> Self {
        Self {
            pin: Some("1234"),
            retries: 8,
            protocols: vec![2, 1],
            token_with_permissions: true,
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
            log: Vec::new(),
            consecutive_failures: 0,
            key: AuthenticatorSide::new(0x24),
            token: None,
            pending: VecDeque::new(),
        }
    }

    /// Forgets the PIN token, as a card reset or SELECT would.
    pub(crate) fn forget_token(&mut self) {
        self.token = None;
    }

    fn info(&self) -> Value {
        cbor::map(vec![
            (0x01, Value::Array(vec![text("FIDO_2_0"), text("FIDO_2_1")])),
            (0x03, cbor::bytes(&[0xaa; 16])),
            (
                0x04,
                Value::Map(vec![
                    (text("rk"), Value::Bool(true)),
                    (text("clientPin"), Value::Bool(self.pin.is_some())),
                    (text("credMgmt"), Value::Bool(true)),
                    (text("pinUvAuthToken"), Value::Bool(self.token_with_permissions)),
                ]),
            ),
            (0x06, Value::Array(self.protocols.iter().map(|&p| cbor::int(p as i64)).collect())),
        ])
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
            0x05 | 0x09 => {
                let pin = self.pin.ok_or(ERR_PIN_NOT_SET)?;
                if self.retries == 0 {
                    return Err(ERR_PIN_BLOCKED);
                }
                if self.consecutive_failures >= 3 {
                    return Err(ERR_PIN_AUTH_BLOCKED);
                }
                let protocol = match request.get(0x01).and_then(Value::sint) {
                    Some(1) => PinProtocol::One,
                    Some(2) => PinProtocol::Two,
                    _ => return Err(0x02),
                };
                let shared = self.key.shared(protocol, request.get(0x03).ok_or(0x14u8)?);
                let encrypted = request.get(0x06).and_then(Value::as_bytes).ok_or(0x14u8)?;
                let pin_hash = AuthenticatorSide::decrypt(protocol, &shared, encrypted);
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
            _ => Err(0x3e),
        }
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
        };
        Ok(match result {
            Ok(body) => [vec![OK], cbor::encode(&body)].concat(),
            Err(status) => vec![status],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Authenticator, Permissions, Pin, Status};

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
}
