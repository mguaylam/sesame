// SPDX-License-Identifier: GPL-3.0-or-later

//! The PIN changes of the OpenPGP and PIV applications, in words and in
//! APDUs.

use iso7816::{Card, Secret, SecretError, openpgp, piv};

use crate::change_pin_dialog::{Attempts, DialogSpec};
use crate::confirm::Question;
use crate::format;
use crate::i18n::gettext;

/// One PIN change on a card application.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CardPinKind {
    OpenPgpUser,
    OpenPgpAdmin,
    /// Set a new user PIN with the admin PIN.
    OpenPgpUnblock,
    PivPin,
    PivPuk,
    /// Set a new PIN with the PUK.
    PivUnblock,
}

/// What the card applications report, as last read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CardApps {
    pub openpgp: Option<openpgp::Status>,
    pub piv: Option<piv::Status>,
}

impl CardApps {
    pub fn is_empty(&self) -> bool {
        self.openpgp.is_none() && self.piv.is_none()
    }
}

impl CardPinKind {
    pub fn dialog(self, apps: &CardApps) -> DialogSpec {
        let (title, current, new, repeat) = match self {
            Self::OpenPgpUser => (
                gettext("OpenPGP User PIN"),
                gettext("Current User PIN"),
                gettext("New User PIN"),
                gettext("Repeat New User PIN"),
            ),
            Self::OpenPgpAdmin => (
                gettext("OpenPGP Admin PIN"),
                gettext("Current Admin PIN"),
                gettext("New Admin PIN"),
                gettext("Repeat New Admin PIN"),
            ),
            Self::OpenPgpUnblock => (
                gettext("Unblock the User PIN"),
                gettext("Admin PIN"),
                gettext("New User PIN"),
                gettext("Repeat New User PIN"),
            ),
            Self::PivPin => (
                gettext("PIV PIN"),
                gettext("Current PIN"),
                gettext("New PIN"),
                gettext("Repeat New PIN"),
            ),
            Self::PivPuk => (
                gettext("PIV PUK"),
                gettext("Current PUK"),
                gettext("New PUK"),
                gettext("Repeat New PUK"),
            ),
            Self::PivUnblock => (
                gettext("Unblock the PIV PIN"),
                gettext("PUK"),
                gettext("New PIN"),
                gettext("Repeat New PIN"),
            ),
        };
        let action = match self {
            Self::OpenPgpUnblock | Self::PivUnblock => gettext("_Unblock"),
            _ => gettext("_Change"),
        };
        let (min, max) = self.lengths(apps);
        let hint = if min == max {
            format::plural("The new secret needs {} character.", "The new secret needs {} characters.", min as u64)
        } else if max >= 127 {
            format::plural(
                "The new secret needs at least {} character.",
                "The new secret needs at least {} characters.",
                min as u64,
            )
        } else {
            gettext("The new secret needs {min} to {max} characters.")
                .replace("{min}", &min.to_string())
                .replace("{max}", &max.to_string())
        };
        DialogSpec { title, action, current_label: Some(current), new_label: new, repeat_label: repeat, hint }
    }

    /// The shortest and longest new secret, in bytes.
    fn lengths(self, apps: &CardApps) -> (usize, usize) {
        let max = |pin: openpgp::Pin| {
            apps.openpgp
                .as_ref()
                .map_or(127, |status| usize::from(status.counter(pin).max_length))
        };
        match self {
            Self::OpenPgpUser | Self::OpenPgpUnblock => (openpgp::USER_PIN_MIN, max(openpgp::Pin::User)),
            Self::OpenPgpAdmin => (openpgp::ADMIN_PIN_MIN, max(openpgp::Pin::Admin)),
            Self::PivPin | Self::PivPuk | Self::PivUnblock => (piv::MIN_LENGTH, piv::MAX_LENGTH),
        }
    }

    /// The attempts left for the secret typed in the first field.
    pub fn attempts(self, apps: &CardApps) -> Attempts {
        let left = |tries: u8| if tries == 0 { Attempts::Blocked } else { Attempts::Left(tries.into()) };
        match self {
            Self::OpenPgpUser => apps.openpgp.as_ref().map_or(Attempts::Reading, |s| left(s.user.tries)),
            Self::OpenPgpAdmin | Self::OpenPgpUnblock => {
                apps.openpgp.as_ref().map_or(Attempts::Reading, |s| left(s.admin.tries))
            }
            Self::PivPin => match apps.piv {
                Some(piv::Status { pin_tries: Some(tries) }) => left(tries),
                Some(piv::Status { pin_tries: None }) => Attempts::NotReported,
                None => Attempts::Reading,
            },
            // PIV has no standard way to read the PUK counter.
            Self::PivPuk | Self::PivUnblock => Attempts::NotReported,
        }
    }

    /// Checks a new secret before anything is sent.
    pub fn check_new(self, new: &Secret, apps: &CardApps) -> Result<(), String> {
        let (min, max) = self.lengths(apps);
        new.check_length(min, max).map_err(|error| secret_message(error, min, max))
    }

    pub fn question(self) -> Question {
        let keep = gettext("Keep the card in the reader until it is done.");
        let (heading, body, action) = match self {
            Self::OpenPgpUser => (
                gettext("Change the OpenPGP User PIN?"),
                gettext("GnuPG will ask for the new PIN to sign, decrypt and authenticate."),
                gettext("_Change PIN"),
            ),
            Self::OpenPgpAdmin => (
                gettext("Change the OpenPGP Admin PIN?"),
                gettext("The new admin PIN manages the card and unblocks the user PIN. Keep it somewhere safe."),
                gettext("_Change PIN"),
            ),
            Self::OpenPgpUnblock => (
                gettext("Unblock the User PIN?"),
                gettext("The user PIN will be replaced by the new one, with all its attempts back."),
                gettext("_Unblock"),
            ),
            Self::PivPin => (
                gettext("Change the PIV PIN?"),
                gettext("Applications that use the PIV keys will ask for the new PIN."),
                gettext("_Change PIN"),
            ),
            Self::PivPuk => (
                gettext("Change the PIV PUK?"),
                gettext("The new PUK unblocks the PIV PIN. Keep it somewhere safe."),
                gettext("_Change PUK"),
            ),
            Self::PivUnblock => (
                gettext("Unblock the PIV PIN?"),
                gettext("The PIN will be replaced by the new one, with all its attempts back."),
                gettext("_Unblock"),
            ),
        };
        Question { heading, body: format!("{body} {keep}"), action, destructive: false }
    }

    pub fn done(self) -> String {
        match self {
            Self::OpenPgpUser => gettext("User PIN changed"),
            Self::OpenPgpAdmin => gettext("Admin PIN changed"),
            Self::OpenPgpUnblock => gettext("User PIN unblocked"),
            Self::PivPin => gettext("PIV PIN changed"),
            Self::PivPuk => gettext("PIV PUK changed"),
            Self::PivUnblock => gettext("PIV PIN unblocked"),
        }
    }

    /// Performs the change. This writes to the card.
    pub fn run(self, card: &mut dyn Card, authority: &Secret, new: &Secret) -> iso7816::Result<()> {
        match self {
            Self::OpenPgpUser => openpgp::change_pin(card, openpgp::Pin::User, authority, new),
            Self::OpenPgpAdmin => openpgp::change_pin(card, openpgp::Pin::Admin, authority, new),
            Self::OpenPgpUnblock => openpgp::reset_user_pin(card, authority, new),
            Self::PivPin => piv::change(card, piv::Pin::Pin, authority, new),
            Self::PivPuk => piv::change(card, piv::Pin::Puk, authority, new),
            Self::PivUnblock => piv::unblock_pin(card, authority, new),
        }
    }
}

/// Why a secret was refused, in words for people.
pub fn secret_message(error: SecretError, min: usize, max: usize) -> String {
    match error {
        SecretError::Empty => gettext("Fill in every field."),
        SecretError::TooShort { .. } if max < 127 => gettext("The new secret needs {min} to {max} characters.")
            .replace("{min}", &min.to_string())
            .replace("{max}", &max.to_string()),
        SecretError::TooShort { min } => format::plural(
            "The new secret needs at least {} character.",
            "The new secret needs at least {} characters.",
            min as u64,
        ),
        SecretError::TooLong { max } => {
            format::plural("This secret has at most {} character.", "This secret has at most {} characters.", max as u64)
        }
        SecretError::InvalidCharacter => gettext("This PIN contains a character that is not allowed."),
    }
}

/// What went wrong on a card application, in words for people.
pub fn error_message(error: &iso7816::Error) -> String {
    use iso7816::Error;
    match error {
        Error::WrongPin { .. } => gettext("Wrong PIN."),
        Error::Blocked => gettext("Blocked: no attempt left."),
        Error::Removed => gettext("The security key was removed."),
        Error::Busy => gettext("Another application is using the security key. Try again in a moment."),
        Error::ServiceUnavailable => gettext("The smart card service is not available."),
        Error::Unsupported(_) => {
            gettext("This card turns PINs into keys before checking them, which Sésame does not support yet.")
        }
        Error::Secret(error) => secret_message(*error, 0, 127),
        other => gettext("The security key could not complete the request ({}).").replace("{}", &other.to_string()),
    }
}
