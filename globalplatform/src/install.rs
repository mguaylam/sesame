// SPDX-License-Identifier: GPL-3.0-or-later

//! Loads a package and creates an instance of its applet
//! (GlobalPlatform Card Specification 2.3.1, 11.5 INSTALL and 11.6 LOAD),
//! and deletes applets and packages (11.2 DELETE).
//!
//! An installation is three steps through one secure channel: INSTALL
//! [for load] announces the package, LOAD sends it in blocks, INSTALL [for
//! install and make selectable] creates the instance. If the second or
//! third step fails, the package is deleted with whatever instance it may
//! have, so that a failed installation leaves the card as it was. The
//! caller must have checked that the package was not on the card before
//! (see [`crate::compat`]): the cleanup deletes the package by its AID.

use thiserror::Error;

use crate::apdu::{CLA_GP, Command, SW_OK};
use crate::cap::CapFile;
use crate::error::Error;
use crate::registry::{AdminView, read_with};
use crate::scp::Session;
use crate::tlv;

const INS_INSTALL: u8 = 0xe6;
const INS_LOAD: u8 = 0xe8;
const INS_DELETE: u8 = 0xe4;

const INSTALL_FOR_LOAD: u8 = 0x02;
const INSTALL_AND_MAKE_SELECTABLE: u8 = 0x0c;

/// P2 of DELETE: delete the object and the objects related to it, such as
/// the instances of a package.
const DELETE_RELATED: u8 = 0x80;

/// What to install.
pub struct Plan<'a> {
    /// The package.
    pub cap: &'a CapFile,
    /// The applet class to make an instance of, one of `cap.applets`.
    pub applet: &'a [u8],
    /// The AID of the new instance.
    pub instance: &'a [u8],
    /// Its privileges (first byte), usually none.
    pub privileges: u8,
    /// Parameters for the applet itself, passed in tag C9.
    pub parameters: &'a [u8],
}

/// Where an installation stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// INSTALL [for load]: nothing was written.
    Announce,
    /// LOAD.
    Load,
    /// INSTALL [for install and make selectable].
    Create,
    /// Reading the registry once installed: the installation succeeded.
    Refresh,
}

/// What happened to a partly installed package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cleanup {
    /// Nothing was written, or the card discards an unfinished load.
    NotNeeded,
    /// The package was deleted.
    Done,
    /// Deleting it failed: it may still be on the card.
    Failed(Error),
}

/// A failed installation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("installation failed at {step:?}: {error}")]
pub struct Failure {
    /// The step that failed.
    pub step: Step,
    /// Why.
    pub error: Error,
    /// What became of what was loaded.
    pub cleanup: Cleanup,
}

/// Installs `plan` through `session`, then reads the registry again.
///
/// Each command is sent once. Sizes are checked before anything is sent:
/// a plan that cannot be expressed in short APDUs fails at
/// [`Step::Announce`] without touching the card.
pub fn install(session: &mut Session<'_>, plan: &Plan<'_>) -> Result<AdminView, Failure> {
    let fail = |step, error, cleanup| Failure { step, error, cleanup };

    let blocks = load_blocks(plan.cap.load_file(), session.max_data());
    let announce = install_for_load_data(&plan.cap.package.aid, session.isd());
    let create = install_data(plan);
    let (Some(blocks), Some(announce), Some(create)) = (blocks, announce, create) else {
        return Err(fail(Step::Announce, Error::Malformed("installation data too long"), Cleanup::NotNeeded));
    };
    if !plan.cap.applets.iter().any(|a| a == plan.applet) {
        return Err(fail(Step::Announce, Error::Malformed("no such applet in the package"), Cleanup::NotNeeded));
    }

    expect_ok(session, &Command::new(CLA_GP, INS_INSTALL, INSTALL_FOR_LOAD, 0x00, &announce, false))
        .map_err(|error| fail(Step::Announce, error, Cleanup::NotNeeded))?;

    let count = blocks.len();
    for (number, block) in blocks.iter().enumerate() {
        let last = if number + 1 == count { 0x80 } else { 0x00 };
        let command = Command::new(CLA_GP, INS_LOAD, last, number as u8, block, false);
        if let Err(error) = expect_ok(session, &command) {
            // A card keeps nothing of an unfinished load; one that failed
            // on the last block may have kept the package.
            let cleanup = if last == 0x80 { undo(session, &plan.cap.package.aid) } else { Cleanup::NotNeeded };
            return Err(fail(Step::Load, error, cleanup));
        }
    }

    let command = Command::new(CLA_GP, INS_INSTALL, INSTALL_AND_MAKE_SELECTABLE, 0x00, &create, false);
    if let Err(error) = expect_ok(session, &command) {
        let cleanup = undo(session, &plan.cap.package.aid);
        return Err(fail(Step::Create, error, cleanup));
    }

    read_with(session).map_err(|error| fail(Step::Refresh, error, Cleanup::NotNeeded))
}

/// Deletes an application or a package, once. With `related`, a package
/// goes with its instances; without, the card refuses to delete a
/// package that still has some.
///
/// What an application holds, such as the passkeys of FIDO2, is erased
/// with it for good.
pub fn delete(session: &mut Session<'_>, aid: &[u8], related: bool) -> Result<(), Error> {
    let data = tlv::encode(0x4f, aid);
    let p2 = if related { DELETE_RELATED } else { 0x00 };
    expect_ok(session, &Command::new(CLA_GP, INS_DELETE, 0x00, p2, &data, false))
}

/// Deletes `aid` as [`delete`] does, then reads the registry again.
pub fn remove(session: &mut Session<'_>, aid: &[u8], related: bool) -> Result<AdminView, Error> {
    delete(session, aid, related)?;
    read_with(session)
}

fn undo(session: &mut Session<'_>, package: &[u8]) -> Cleanup {
    match delete(session, package, true) {
        Ok(()) => Cleanup::Done,
        Err(error) => {
            log::debug!("deleting a partly installed package failed: {error}");
            Cleanup::Failed(error)
        }
    }
}

fn expect_ok(session: &mut Session<'_>, command: &Command) -> Result<(), Error> {
    match session.send(command)?.sw {
        SW_OK => Ok(()),
        sw => Err(Error::StatusWord(sw)),
    }
}

/// Appends a field with a one-byte length.
fn field(out: &mut Vec<u8>, value: &[u8]) -> Option<()> {
    out.push(u8::try_from(value.len()).ok()?);
    out.extend_from_slice(value);
    Some(())
}

/// INSTALL [for load]: package, security domain, and no hash, parameters
/// or token.
fn install_for_load_data(package: &[u8], isd: &[u8]) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    field(&mut data, package)?;
    field(&mut data, isd)?;
    data.extend_from_slice(&[0x00, 0x00, 0x00]);
    (data.len() <= 255).then_some(data)
}

/// INSTALL [for install and make selectable].
fn install_data(plan: &Plan<'_>) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    field(&mut data, &plan.cap.package.aid)?;
    field(&mut data, plan.applet)?;
    field(&mut data, plan.instance)?;
    field(&mut data, &[plan.privileges])?;
    let parameters = tlv::encode(0xc9, plan.parameters);
    field(&mut data, &parameters)?;
    data.push(0x00); // no token
    (data.len() <= 255).then_some(data)
}

/// The load file in tag C4, cut into blocks of `size` bytes, if it fits
/// in the 256 blocks that LOAD can number.
fn load_blocks(load_file: &[u8], size: usize) -> Option<Vec<Vec<u8>>> {
    let data = tlv::encode(0xc4, load_file);
    let blocks: Vec<Vec<u8>> = data.chunks(size).map(<[u8]>::to_vec).collect();
    (blocks.len() <= 256).then_some(blocks)
}

/// Fills bytes `range` of `template` with random bytes: for applets whose
/// instance AID carries a serial number, such as OpenPGP.
pub fn with_random_bytes(template: &[u8], range: std::ops::Range<usize>) -> Result<Vec<u8>, Error> {
    let mut aid = template.to_vec();
    let bytes = aid.get_mut(range).ok_or(Error::Malformed("range outside the AID"))?;
    getrandom::fill(bytes).map_err(|_| Error::Random)?;
    Ok(aid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cap::samples;
    use crate::scp;
    use crate::testing::FakeIsd;

    const INSTANCE: [u8; 8] = [0xa0, 0, 0, 0, 1, 1, 1, 9];

    fn hello() -> CapFile {
        CapFile::parse(&samples::hello()).unwrap()
    }

    fn plan(cap: &CapFile) -> Plan<'_> {
        Plan { cap, applet: &cap.applets[0], instance: &INSTANCE, privileges: 0, parameters: &[] }
    }

    fn card() -> FakeIsd {
        FakeIsd::guarded().with_scp03(FakeIsd::sample_registry())
    }

    #[test]
    fn cuts_the_load_file_into_numbered_blocks() {
        let blocks = load_blocks(&[0x55; 500], 223).unwrap();
        assert_eq!(blocks.len(), 3);
        assert_eq!(&blocks[0][..4], [0xc4, 0x82, 0x01, 0xf4]);
        assert_eq!(blocks.iter().map(Vec::len).sum::<usize>(), 504);
        assert!(load_blocks(&vec![0; 223 * 256], 223).is_none());
    }

    #[test]
    fn writes_the_install_commands() {
        assert_eq!(
            install_for_load_data(&[0xa0, 0, 0, 0, 1, 1], &[0xa0, 0, 0, 1, 0x51, 0, 0, 0]).unwrap(),
            [6, 0xa0, 0, 0, 0, 1, 1, 8, 0xa0, 0, 0, 1, 0x51, 0, 0, 0, 0, 0, 0]
        );
        let cap = hello();
        assert_eq!(
            install_data(&plan(&cap)).unwrap(),
            [
                &[6, 0xa0, 0, 0, 0, 1, 1][..],
                &[7, 0xa0, 0, 0, 0, 1, 1, 1],
                &[8, 0xa0, 0, 0, 0, 1, 1, 1, 9],
                &[1, 0],
                &[2, 0xc9, 0],
                &[0]
            ]
            .concat()
        );
    }

    #[test]
    fn installs_a_package_and_its_instance() {
        let mut card = card();
        let cap = hello();
        let view = {
            let mut session = scp::open(&mut card, &FakeIsd::sample_keys(), None).unwrap();
            install(&mut session, &plan(&cap)).unwrap()
        };
        let package = view.registry.load_files.iter().find(|f| f.aid == cap.package.aid).unwrap();
        assert_eq!(package.version, Some((1, 2)));
        let instance = view.registry.applications.iter().find(|a| a.aid == INSTANCE).unwrap();
        assert_eq!(instance.load_file.as_deref(), Some(&cap.package.aid[..]));
        assert_eq!(card.initialize_updates, 1);
        // Everything went through the channel, in order, once.
        let instructions: Vec<u8> = card.plain_commands.iter().map(|c| c[1]).filter(|&ins| ins != 0xf2 && ins != 0xca).collect();
        let blocks = load_blocks(cap.load_file(), 223).unwrap().len();
        assert_eq!(instructions, [vec![0xe6], vec![0xe8; blocks], vec![0xe6]].concat());
    }

    #[test]
    fn installs_through_scp02_too() {
        let mut card = FakeIsd::guarded().with_scp02(FakeIsd::sample_registry());
        let cap = hello();
        let mut session = scp::open(&mut card, &FakeIsd::sample_keys(), None).unwrap();
        let view = install(&mut session, &plan(&cap)).unwrap();
        assert!(view.registry.applications.iter().any(|a| a.aid == INSTANCE));
    }

    #[test]
    fn deletes_the_package_when_the_instance_fails() {
        let mut card = card();
        card.refuse_install = Some(0x6a80);
        let cap = hello();
        let failure = {
            let mut session = scp::open(&mut card, &FakeIsd::sample_keys(), None).unwrap();
            install(&mut session, &plan(&cap)).unwrap_err()
        };
        assert_eq!(failure, Failure { step: Step::Create, error: Error::StatusWord(0x6a80), cleanup: Cleanup::Done });
        assert!(!card.registry.iter().any(|e| e.aid == cap.package.aid));
        assert_eq!(card.plain_commands.last().unwrap()[..4], [0x80, 0xe4, 0x00, 0x80]);
    }

    #[test]
    fn stops_without_cleanup_when_a_block_is_refused() {
        let mut card = card();
        card.refuse_load_block = Some((0, 0x6a84));
        let cap = hello();
        let failure = {
            let mut session = scp::open(&mut card, &FakeIsd::sample_keys(), None).unwrap();
            install(&mut session, &plan(&cap)).unwrap_err()
        };
        assert_eq!(failure, Failure { step: Step::Load, error: Error::StatusWord(0x6a84), cleanup: Cleanup::NotNeeded });
        assert!(!card.registry.iter().any(|e| e.aid == cap.package.aid));
        assert!(!card.plain_commands.iter().any(|c| c[1] == 0xe4));
    }

    #[test]
    fn sends_nothing_for_an_unknown_applet() {
        let mut card = card();
        let cap = hello();
        let mut plan = plan(&cap);
        plan.applet = &INSTANCE;
        let failure = {
            let mut session = scp::open(&mut card, &FakeIsd::sample_keys(), None).unwrap();
            install(&mut session, &plan).unwrap_err()
        };
        assert_eq!(failure.step, Step::Announce);
        assert!(card.plain_commands.iter().all(|c| c[1] != 0xe6));
    }

    #[test]
    fn refuses_a_package_already_there() {
        let mut card = card();
        let cap = hello();
        {
            let mut session = scp::open(&mut card, &FakeIsd::sample_keys(), None).unwrap();
            install(&mut session, &plan(&cap)).unwrap();
        }
        let mut session = scp::open(&mut card, &FakeIsd::sample_keys(), None).unwrap();
        let failure = install(&mut session, &plan(&cap)).unwrap_err();
        assert_eq!(failure, Failure { step: Step::Announce, error: Error::StatusWord(0x6985), cleanup: Cleanup::NotNeeded });
    }

    #[test]
    fn removes_an_instance_or_a_package() {
        let mut card = card();
        let fido = [0xa0, 0x00, 0x00, 0x06, 0x47];
        let fido_applet = [0xa0, 0x00, 0x00, 0x06, 0x47, 0x2f, 0x00, 0x01];
        let mut session = scp::open(&mut card, &FakeIsd::sample_keys(), None).unwrap();
        // A package with an instance stays without `related`.
        assert_eq!(remove(&mut session, &fido, false).unwrap_err(), Error::StatusWord(0x6985));
        let view = remove(&mut session, &fido_applet, false).unwrap();
        assert!(!view.registry.applications.iter().any(|a| a.aid == fido_applet));
        assert!(view.registry.load_files.iter().any(|f| f.aid == fido));
        let view = remove(&mut session, &fido, false).unwrap();
        assert!(!view.registry.load_files.iter().any(|f| f.aid == fido));

        let pgp = [0xd2, 0x76, 0x00, 0x01, 0x24, 0x01];
        let view = remove(&mut session, &pgp, true).unwrap();
        assert!(!view.registry.load_files.iter().any(|f| f.aid == pgp));
        assert!(!view.registry.applications.iter().any(|a| a.load_file.as_deref() == Some(&pgp[..])));
        assert_eq!(remove(&mut session, &pgp, true).unwrap_err(), Error::StatusWord(0x6a88));
    }

    #[test]
    fn fills_a_serial_number() {
        let template = [0xd2, 0x76, 0, 1, 0x24, 1, 3, 4, 0xaf, 0xaf, 0, 0, 0, 0, 0, 0];
        let a = with_random_bytes(&template, 10..14).unwrap();
        let b = with_random_bytes(&template, 10..14).unwrap();
        assert_eq!(a[..10], template[..10]);
        assert_eq!(a[14..], template[14..]);
        assert_ne!(a, b);
        assert!(with_random_bytes(&template, 10..20).is_err());
    }
}
