//! High-level operations on one authenticator.

use ciborium::Value;
use zeroize::Zeroizing;

use crate::cbor::{self, Fields, ValueExt};
use crate::credentials::{Credential, CredentialId, CredentialsMetadata, RelyingParty};
use crate::error::{Error, Result};
use crate::info::AuthenticatorInfo;
use crate::pin::{Permissions, Pin, PinProtocol, PinRetries, PinToken};
use crate::status::Status;
use crate::transport::{Channel, Command, Transport};

/// `authenticatorClientPIN` subcommands (CTAP 2.1, section 6.5.5).
mod client_pin {
    pub const GET_PIN_RETRIES: i64 = 0x01;
    pub const GET_KEY_AGREEMENT: i64 = 0x02;
    pub const SET_PIN: i64 = 0x03;
    pub const CHANGE_PIN: i64 = 0x04;
    pub const GET_PIN_TOKEN: i64 = 0x05;
    pub const GET_PIN_UV_AUTH_TOKEN_USING_PIN_WITH_PERMISSIONS: i64 = 0x09;
}

/// `authenticatorCredentialManagement` subcommands (CTAP 2.1, section 6.8).
mod cred_mgmt {
    pub const GET_CREDS_METADATA: u8 = 0x01;
    pub const ENUMERATE_RPS_BEGIN: u8 = 0x02;
    pub const ENUMERATE_RPS_GET_NEXT_RP: u8 = 0x03;
    pub const ENUMERATE_CREDENTIALS_BEGIN: u8 = 0x04;
    pub const ENUMERATE_CREDENTIALS_GET_NEXT_CREDENTIAL: u8 = 0x05;
    pub const DELETE_CREDENTIAL: u8 = 0x06;
}

/// `authenticatorConfig` subcommands (CTAP 2.1, section 6.11). Only the
/// alwaysUv toggle is used: no enterprise attestation, no PIN policy.
mod config {
    pub const TOGGLE_ALWAYS_UV: u8 = 0x02;
}

/// An authenticator reached through a [`Transport`].
pub struct Authenticator<T> {
    transport: T,
    info: AuthenticatorInfo,
}

impl<T: Transport> Authenticator<T> {
    /// Opens an authenticator by asking for its info.
    pub fn new(mut transport: T) -> Result<Self> {
        let info = run(&mut transport, fetch_info)?;
        Ok(Self { transport, info })
    }

    /// The info read when the authenticator was opened or last refreshed.
    pub fn info(&self) -> &AuthenticatorInfo {
        &self.info
    }

    /// Reads the info again, for example after the PIN changed.
    pub fn refresh_info(&mut self) -> Result<&AuthenticatorInfo> {
        self.info = run(&mut self.transport, fetch_info)?;
        Ok(&self.info)
    }

    /// Reads the PIN retry counter. This never uses up an attempt.
    pub fn pin_retries(&mut self) -> Result<PinRetries> {
        let protocol = self.info.preferred_pin_protocol().ok_or(Error::Unsupported("a PIN"))?;
        run(&mut self.transport, |channel| {
            // CTAP 2.1 makes the protocol optional here, but FIDO2Applet
            // rejects any clientPIN request that does not start with it.
            let request = cbor::map(vec![
                (0x01, cbor::int(protocol.number().into())),
                (0x02, cbor::int(client_pin::GET_PIN_RETRIES)),
            ]);
            let response = call(channel, Command::ClientPin, &request)?;
            let fields = Fields::of(&response)?;
            Ok(PinRetries {
                retries: fields
                    .get(0x03)
                    .and_then(Value::uint)
                    .ok_or(Error::Malformed("getPINRetries without pinRetries"))?,
                power_cycle_required: fields.get(0x04).and_then(Value::as_bool).unwrap_or(false),
            })
        })
    }

    /// Exchanges `pin` for a token with `permissions`.
    ///
    /// A wrong PIN uses up an attempt and fails with
    /// [`Status::PinInvalid`]. This method never retries.
    pub fn pin_token(&mut self, pin: &Pin, permissions: Permissions) -> Result<PinToken> {
        let protocol = self.info.preferred_pin_protocol().ok_or(Error::Unsupported("a PIN"))?;
        if !self.info.pin_is_set() {
            return Err(Error::Status(Status::PinNotSet));
        }
        let with_permissions = self.info.option("pinUvAuthToken") == Some(true);
        run(&mut self.transport, |channel| {
            let (platform_key, shared) = key_agreement(channel, protocol)?;
            let pin_hash_enc = shared.encrypt(&pin.hash()[..])?;

            let mut entries = vec![
                (0x01, cbor::int(protocol.number().into())),
                (
                    0x02,
                    cbor::int(if with_permissions {
                        client_pin::GET_PIN_UV_AUTH_TOKEN_USING_PIN_WITH_PERMISSIONS
                    } else {
                        client_pin::GET_PIN_TOKEN
                    }),
                ),
                (0x03, platform_key),
                (0x06, cbor::bytes(&pin_hash_enc)),
            ];
            if with_permissions {
                entries.push((0x09, cbor::int(permissions.bits().into())));
            }
            let response = call(channel, Command::ClientPin, &cbor::map(entries))?;
            let encrypted = Fields::of(&response)?
                .get(0x02)
                .and_then(Value::as_bytes)
                .ok_or(Error::Malformed("no pinUvAuthToken in the response"))?;
            let token = shared.decrypt(encrypted)?;
            let valid_length = match protocol {
                PinProtocol::One => token.len() == 16 || token.len() == 32,
                PinProtocol::Two => token.len() == 32,
            };
            if !valid_length {
                return Err(Error::Malformed("pinUvAuthToken has an invalid length"));
            }
            Ok(PinToken::new(protocol, token, permissions))
        })
    }

    /// How many discoverable credentials are stored, and how many more fit.
    pub fn credentials_metadata(&mut self, token: &PinToken) -> Result<CredentialsMetadata> {
        let command = self.credential_management_command()?;
        run(&mut self.transport, |channel| {
            let response = cred_mgmt_call(channel, command, token, cred_mgmt::GET_CREDS_METADATA, None)?;
            let fields = Fields::of(&response)?;
            let count = |key| fields.get(key).and_then(Value::uint);
            Ok(CredentialsMetadata {
                existing: count(0x01).ok_or(Error::Malformed("metadata without a credential count"))?,
                remaining: count(0x02).ok_or(Error::Malformed("metadata without remaining space"))?,
            })
        })
    }

    /// Lists the relying parties that have discoverable credentials.
    pub fn relying_parties(&mut self, token: &PinToken) -> Result<Vec<RelyingParty>> {
        let command = self.credential_management_command()?;
        run(&mut self.transport, |channel| {
            let first = match cred_mgmt_call(channel, command, token, cred_mgmt::ENUMERATE_RPS_BEGIN, None) {
                Err(Error::Status(Status::NoCredentials)) => return Ok(Vec::new()),
                other => other?,
            };
            let total = Fields::of(&first)?
                .get(0x05)
                .and_then(Value::uint)
                .ok_or(Error::Malformed("enumerateRPsBegin without totalRPs"))?;
            let mut parties = vec![RelyingParty::from_cbor(&first)?];
            for _ in 1..total {
                let request = cbor::map(vec![(0x01, cbor::int(cred_mgmt::ENUMERATE_RPS_GET_NEXT_RP.into()))]);
                let next = call(channel, command, &request)?;
                parties.push(RelyingParty::from_cbor(&next)?);
            }
            Ok(parties)
        })
    }

    /// Lists the discoverable credentials of one relying party.
    pub fn credentials(&mut self, token: &PinToken, party: &RelyingParty) -> Result<Vec<Credential>> {
        let command = self.credential_management_command()?;
        run(&mut self.transport, |channel| {
            let params = cbor::map(vec![(0x01, cbor::bytes(&party.id_hash))]);
            let first = match cred_mgmt_call(
                channel,
                command,
                token,
                cred_mgmt::ENUMERATE_CREDENTIALS_BEGIN,
                Some(params),
            ) {
                Err(Error::Status(Status::NoCredentials)) => return Ok(Vec::new()),
                other => other?,
            };
            let total = Fields::of(&first)?
                .get(0x09)
                .and_then(Value::uint)
                .ok_or(Error::Malformed("enumerateCredentialsBegin without totalCredentials"))?;
            let mut credentials = vec![Credential::from_cbor(&first)?];
            for _ in 1..total {
                let request = cbor::map(vec![(
                    0x01,
                    cbor::int(cred_mgmt::ENUMERATE_CREDENTIALS_GET_NEXT_CREDENTIAL.into()),
                )]);
                let next = call(channel, command, &request)?;
                credentials.push(Credential::from_cbor(&next)?);
            }
            Ok(credentials)
        })
    }

    /// Sets the first PIN of an authenticator that has none.
    ///
    /// This writes to the authenticator.
    pub fn set_pin(&mut self, new: &Pin) -> Result<()> {
        let protocol = self.info.preferred_pin_protocol().ok_or(Error::Unsupported("a PIN"))?;
        if self.info.pin_is_set() {
            return Err(Error::Status(Status::NotAllowed));
        }
        new.check_new(self.info.min_pin_length())?;
        run(&mut self.transport, |channel| {
            let (platform_key, shared) = key_agreement(channel, protocol)?;
            let new_pin_enc = shared.encrypt(&new.padded()[..])?;
            let request = cbor::map(vec![
                (0x01, cbor::int(protocol.number().into())),
                (0x02, cbor::int(client_pin::SET_PIN)),
                (0x03, platform_key),
                (0x04, cbor::bytes(&shared.authenticate(&new_pin_enc))),
                (0x05, cbor::bytes(&new_pin_enc)),
            ]);
            call_raw(channel, Command::ClientPin, &cbor::encode(&request)).map(drop)
        })?;
        self.pin_was_set();
        Ok(())
    }

    /// Replaces the PIN.
    ///
    /// A wrong `current` PIN uses up an attempt and fails with
    /// [`Status::PinInvalid`]; this method never retries. Every PIN token
    /// becomes invalid. This writes to the authenticator.
    pub fn change_pin(&mut self, current: &Pin, new: &Pin) -> Result<()> {
        let protocol = self.info.preferred_pin_protocol().ok_or(Error::Unsupported("a PIN"))?;
        if !self.info.pin_is_set() {
            return Err(Error::Status(Status::PinNotSet));
        }
        // Not every authenticator checks its own minimum when changing.
        new.check_new(self.info.min_pin_length())?;
        run(&mut self.transport, |channel| {
            let (platform_key, shared) = key_agreement(channel, protocol)?;
            let new_pin_enc = shared.encrypt(&new.padded()[..])?;
            let pin_hash_enc = shared.encrypt(&current.hash()[..])?;
            let param = shared.authenticate(&[new_pin_enc.as_slice(), &pin_hash_enc].concat());
            let request = cbor::map(vec![
                (0x01, cbor::int(protocol.number().into())),
                (0x02, cbor::int(client_pin::CHANGE_PIN)),
                (0x03, platform_key),
                (0x04, cbor::bytes(&param)),
                (0x05, cbor::bytes(&new_pin_enc)),
                (0x06, cbor::bytes(&pin_hash_enc)),
            ]);
            call_raw(channel, Command::ClientPin, &cbor::encode(&request)).map(drop)
        })?;
        self.pin_was_set();
        Ok(())
    }

    /// Deletes a discoverable credential.
    ///
    /// Some authenticators, FIDO2Applet among them, invalidate the PIN
    /// token after any write: the next request with it then fails with
    /// [`Status::PinAuthInvalid`]. This writes to the authenticator.
    pub fn delete_credential(&mut self, token: &PinToken, id: &CredentialId) -> Result<()> {
        let command = self.credential_management_command()?;
        run(&mut self.transport, |channel| {
            let descriptor = cbor::text_map(vec![
                ("id", cbor::bytes(&id.0)),
                ("type", Value::Text("public-key".into())),
            ]);
            let params = cbor::map(vec![(0x02, descriptor)]);
            let request = cred_mgmt_request(token, cred_mgmt::DELETE_CREDENTIAL, Some(params));
            call_raw(channel, command, &cbor::encode(&request)).map(drop)
        })
    }

    /// Makes the authenticator require the PIN for every operation, or
    /// not, as `on` says.
    ///
    /// CTAP only offers a toggle, so the current setting is read first and
    /// nothing is sent when it already matches; the setting is read again
    /// afterwards to check the result. `token` needs
    /// [`Permissions::AUTHENTICATOR_CONFIG`]. This writes to the
    /// authenticator.
    pub fn set_always_uv(&mut self, token: &PinToken, on: bool) -> Result<()> {
        if !self.info.can_toggle_always_uv() {
            return Err(Error::Unsupported("switching alwaysUv"));
        }
        if self.refresh_info()?.always_uv() == Some(on) {
            return Ok(());
        }
        run(&mut self.transport, |channel| {
            let subcommand = config::TOGGLE_ALWAYS_UV;
            // authenticate(token, 32 × 0xff ‖ 0x0d ‖ subCommand)
            let mut message = Zeroizing::new(vec![0xff; 32]);
            message.push(Command::AuthenticatorConfig.byte());
            message.push(subcommand);
            let request = cbor::map(vec![
                (0x01, cbor::int(subcommand.into())),
                (0x03, cbor::int(token.protocol().number().into())),
                (0x04, cbor::bytes(&token.authenticate(&message))),
            ]);
            call_raw(channel, Command::AuthenticatorConfig, &cbor::encode(&request)).map(drop)
        })?;
        if self.refresh_info()?.always_uv() == Some(on) {
            Ok(())
        } else {
            Err(Error::Malformed("alwaysUv did not change"))
        }
    }

    /// Records that a PIN is now set, without asking the authenticator.
    fn pin_was_set(&mut self) {
        self.info.options.insert("clientPin".to_owned(), true);
        if self.info.force_pin_change.is_some() {
            self.info.force_pin_change = Some(false);
        }
    }

    /// Gives the transport back.
    pub fn into_transport(self) -> T {
        self.transport
    }

    fn credential_management_command(&self) -> Result<Command> {
        if self.info.option("credMgmt") == Some(true) {
            Ok(Command::CredentialManagement)
        } else if self.info.option("credentialMgmtPreview") == Some(true) {
            Ok(Command::CredentialManagementPreview)
        } else {
            Err(Error::Unsupported("credential management"))
        }
    }
}

/// Runs `work` in one exclusive section of `transport` and returns its
/// result.
fn run<T: Transport, R>(transport: &mut T, work: impl FnOnce(&mut dyn Channel) -> Result<R>) -> Result<R> {
    let mut work = Some(work);
    let mut result = None;
    transport.exclusive(&mut |channel| {
        let work = work.take().expect("exclusive runs its closure once");
        result = Some(work(channel)?);
        Ok(())
    })?;
    Ok(result.expect("exclusive returned success without running"))
}

fn fetch_info(channel: &mut dyn Channel) -> Result<AuthenticatorInfo> {
    let response = call_raw(channel, Command::GetInfo, &[])?.ok_or(Error::Malformed("empty getInfo"))?;
    AuthenticatorInfo::from_cbor(&response)
}

/// Sends a request and returns the decoded response body, which must exist.
fn call(channel: &mut dyn Channel, command: Command, request: &Value) -> Result<Value> {
    call_raw(channel, command, &cbor::encode(request))?.ok_or(Error::Malformed("empty response"))
}

/// Sends an encoded request, checks the status byte and decodes the body.
fn call_raw(channel: &mut dyn Channel, command: Command, payload: &[u8]) -> Result<Option<Value>> {
    let reply = channel.transact(command, payload)?;
    let (&status, body) = reply.split_first().ok_or(Error::Malformed("reply without a status byte"))?;
    if let Some(status) = Status::from_byte(status) {
        log::debug!("{command} failed: {status}");
        return Err(Error::Status(status));
    }
    log::debug!("{command} succeeded ({} bytes)", body.len());
    if body.is_empty() { Ok(None) } else { cbor::decode(body).map(Some) }
}

fn key_agreement(channel: &mut dyn Channel, protocol: PinProtocol) -> Result<(Value, crate::pin::SharedSecret)> {
    let request = cbor::map(vec![
        (0x01, cbor::int(protocol.number().into())),
        (0x02, cbor::int(client_pin::GET_KEY_AGREEMENT)),
    ]);
    let response = call(channel, Command::ClientPin, &request)?;
    let peer = Fields::of(&response)?
        .get(0x01)
        .ok_or(Error::Malformed("getKeyAgreement without a key"))?;
    protocol.encapsulate(peer)
}

/// Sends a credential management subcommand authenticated with `token`
/// and returns its response body.
fn cred_mgmt_call(
    channel: &mut dyn Channel,
    command: Command,
    token: &PinToken,
    subcommand: u8,
    params: Option<Value>,
) -> Result<Value> {
    call(channel, command, &cred_mgmt_request(token, subcommand, params))
}

/// Builds a credential management request authenticated with `token`.
fn cred_mgmt_request(token: &PinToken, subcommand: u8, params: Option<Value>) -> Value {
    let mut message = Zeroizing::new(vec![subcommand]);
    if let Some(params) = &params {
        message.extend_from_slice(&cbor::encode(params));
    }
    let mut entries = vec![(0x01, cbor::int(subcommand.into()))];
    if let Some(params) = params {
        entries.push((0x02, params));
    }
    entries.push((0x03, cbor::int(token.protocol().number().into())));
    entries.push((0x04, cbor::bytes(&token.authenticate(&message))));
    cbor::map(entries)
}
