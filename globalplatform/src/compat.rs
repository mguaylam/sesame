// SPDX-License-Identifier: GPL-3.0-or-later

//! Whether a CAP file can go on a card, from what the card showed once
//! unlocked.
//!
//! Each check gives a [`Finding`]: met, unknown or blocking. A card that
//! does not list a package of the platform, or does not say how much
//! memory is free, leaves the check unknown rather than met. Only the card
//! decides in the end: a check that passes here does not promise the
//! loading will.

use crate::cap::{CapFile, PackageRef};
use crate::info::Reported;
use crate::registry::{AdminView, CardLifeCycle};

/// How a finding weighs on the decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// The card meets this need.
    Met,
    /// The card does not say: loading may fail.
    Unknown,
    /// Loading would fail.
    Blocking,
}

/// One thing checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// An imported package is on the card in a version that suits.
    ImportMet {
        /// What the CAP file needs.
        needed: PackageRef,
        /// The version on the card.
        present: (u8, u8),
    },
    /// An imported package of the platform is not listed by the card, as
    /// many cards do for the Java Card API in ROM.
    ImportNotListed {
        /// What the CAP file needs.
        needed: PackageRef,
    },
    /// An imported package is on the card, in a version that does not
    /// suit: an older minor version, or another major version.
    ImportTooOld {
        /// What the CAP file needs.
        needed: PackageRef,
        /// The version on the card.
        present: (u8, u8),
    },
    /// An imported package that is not part of the platform is not on the
    /// card: another CAP file has to be loaded first.
    ImportMissing {
        /// What the CAP file needs.
        needed: PackageRef,
    },
    /// The package is already on the card: it has to be removed first.
    AlreadyLoaded {
        /// The version on the card, if listed.
        present: Option<(u8, u8)>,
    },
    /// Free memory, against the size of the load file and what Sésame
    /// expects the package to take once installed.
    Space {
        /// What the package is expected to take installed, or the size of
        /// its load file if nothing better is known.
        needed: u32,
        /// Free persistent memory.
        free: u32,
    },
    /// Free memory, against the size of the load file alone: what the
    /// package takes once installed is not known, and is more.
    SpaceAtLeast {
        /// The size of the load file.
        needed: u32,
        /// Free persistent memory.
        free: u32,
    },
    /// The card does not say how much memory is free.
    SpaceNotReported,
    /// The card is locked or terminated: nothing can be loaded.
    CardState(CardLifeCycle),
}

impl Finding {
    /// How much this finding weighs.
    pub fn level(&self) -> Level {
        match self {
            Self::ImportMet { .. } => Level::Met,
            Self::ImportNotListed { .. } | Self::SpaceNotReported => Level::Unknown,
            Self::ImportTooOld { .. } | Self::ImportMissing { .. } | Self::AlreadyLoaded { .. } | Self::CardState(_) => {
                Level::Blocking
            }
            Self::Space { needed, free } => {
                if free >= needed {
                    Level::Met
                } else {
                    Level::Blocking
                }
            }
            Self::SpaceAtLeast { needed, free } => {
                if free >= needed {
                    Level::Unknown
                } else {
                    Level::Blocking
                }
            }
        }
    }
}

/// Whether a package belongs to the platform: the Java Card API (AIDs of
/// Oracle, `A0 00 00 00 62`) or the GlobalPlatform API (`A0 00 00 01 51`,
/// and the older Open Platform one, `A0 00 00 00 03 00 00`).
pub fn is_platform_package(aid: &[u8]) -> bool {
    aid.starts_with(&[0xa0, 0x00, 0x00, 0x00, 0x62])
        || aid.starts_with(&[0xa0, 0x00, 0x00, 0x01, 0x51])
        || aid.starts_with(&[0xa0, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00])
}

/// Whether a package version on the card satisfies an import: the same
/// major version, and a minor version at least as recent.
pub fn satisfies(present: (u8, u8), needed: (u8, u8)) -> bool {
    present.0 == needed.0 && present.1 >= needed.1
}

/// Checks `cap` against the card. `installed_size` is what the package is
/// expected to take once installed with its applet, if known; otherwise
/// the size of the load file is used, which is a lower bound.
pub fn check(cap: &CapFile, view: &AdminView, installed_size: Option<u32>) -> Vec<Finding> {
    let registry = &view.registry;
    let mut findings = Vec::new();

    if let Some(state @ (CardLifeCycle::Locked | CardLifeCycle::Terminated)) = registry.card_life_cycle {
        findings.push(Finding::CardState(state));
    }
    if registry.load_files.iter().any(|f| f.aid == cap.package.aid) {
        findings.push(Finding::AlreadyLoaded { present: registry.package_version(&cap.package.aid) });
    }
    for import in &cap.imports {
        let listed = registry.load_files.iter().any(|f| f.aid == import.aid);
        findings.push(match registry.package_version(&import.aid) {
            Some(present) if satisfies(present, import.version) => {
                Finding::ImportMet { needed: import.clone(), present }
            }
            Some(present) => Finding::ImportTooOld { needed: import.clone(), present },
            // Listed without a version: whether it suits is unknown.
            None if listed || is_platform_package(&import.aid) => Finding::ImportNotListed { needed: import.clone() },
            None => Finding::ImportMissing { needed: import.clone() },
        });
    }
    let load_size = u32::try_from(cap.load_file().len()).unwrap_or(u32::MAX);
    findings.push(match &view.resources {
        Reported::Given(resources) => match (resources.free_persistent, installed_size) {
            (Some(free), Some(size)) => Finding::Space { needed: size.max(load_size), free },
            (Some(free), None) => Finding::SpaceAtLeast { needed: load_size, free },
            (None, _) => Finding::SpaceNotReported,
        },
        _ => Finding::SpaceNotReported,
    });
    findings
}

/// The overall level of `findings`: the worst of them.
pub fn overall(findings: &[Finding]) -> Level {
    findings.iter().map(Finding::level).max().unwrap_or(Level::Met)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cap::{CapFile, samples};
    use crate::info::Resources;
    use crate::registry::{LoadFile, Registry};
    use crate::scp::Protocol;

    const FRAMEWORK: [u8; 7] = [0xa0, 0, 0, 0, 0x62, 1, 1];
    const LANG: [u8; 7] = [0xa0, 0, 0, 0, 0x62, 0, 1];

    fn load_file(aid: &[u8], version: Option<(u8, u8)>) -> LoadFile {
        LoadFile { aid: aid.to_vec(), life_cycle: 1, version, modules: Vec::new() }
    }

    fn view(load_files: Vec<LoadFile>, free: Option<u32>) -> AdminView {
        AdminView {
            protocol: Protocol::Scp03 { i: 0x70 },
            key_version: 0x30,
            registry: Registry { card_life_cycle: Some(CardLifeCycle::Secured), applications: Vec::new(), load_files },
            resources: Reported::Given(Resources { applications: None, free_persistent: free, free_transient: None }),
            keys: Reported::NotGiven,
        }
    }

    fn hello() -> CapFile {
        CapFile::parse(&samples::hello()).unwrap()
    }

    #[test]
    fn meets_a_card_that_lists_its_api() {
        let view = view(vec![load_file(&LANG, Some((1, 0))), load_file(&FRAMEWORK, Some((1, 6)))], Some(100_000));
        let findings = check(&hello(), &view, Some(5_000));
        assert_eq!(overall(&findings), Level::Met, "{findings:?}");
        assert!(findings.contains(&Finding::Space { needed: 5_000, free: 100_000 }));
    }

    #[test]
    fn compares_versions_as_java_card_does() {
        assert!(satisfies((1, 6), (1, 5)));
        assert!(satisfies((1, 5), (1, 5)));
        assert!(!satisfies((1, 4), (1, 5)));
        assert!(!satisfies((2, 0), (1, 5)));

        let view = view(vec![load_file(&LANG, Some((1, 0))), load_file(&FRAMEWORK, Some((1, 4)))], Some(100_000));
        let findings = check(&hello(), &view, None);
        assert_eq!(overall(&findings), Level::Blocking);
        assert!(findings.iter().any(|f| matches!(f, Finding::ImportTooOld { present: (1, 4), .. })));
    }

    #[test]
    fn is_unsure_when_the_card_does_not_say() {
        let mut view = view(Vec::new(), None);
        let findings = check(&hello(), &view, None);
        assert_eq!(overall(&findings), Level::Unknown);
        assert!(findings.contains(&Finding::SpaceNotReported));
        assert_eq!(findings.iter().filter(|f| matches!(f, Finding::ImportNotListed { .. })).count(), 2);

        view.resources = Reported::Refused;
        assert!(check(&hello(), &view, None).contains(&Finding::SpaceNotReported));
    }

    #[test]
    fn blocks_on_a_missing_library() {
        let mut cap = hello();
        cap.imports.push(PackageRef { aid: vec![0xd2, 0x76, 0, 0, 0x85, 1], version: (1, 0) });
        let view = view(vec![load_file(&LANG, Some((1, 0))), load_file(&FRAMEWORK, Some((1, 5)))], Some(100_000));
        let findings = check(&cap, &view, None);
        assert_eq!(overall(&findings), Level::Blocking);
        assert!(findings.iter().any(|f| matches!(f, Finding::ImportMissing { .. })));
    }

    #[test]
    fn blocks_without_room() {
        let cap = hello();
        let load = cap.load_file().len() as u32;
        let tight = view(vec![load_file(&FRAMEWORK, Some((1, 5)))], Some(load + 100));
        // The installed size counts, not only the load file.
        assert_eq!(check(&cap, &tight, Some(load + 1_000)).last(), Some(&Finding::Space { needed: load + 1_000, free: load + 100 }));
        assert_eq!(overall(&check(&cap, &tight, Some(load + 1_000))), Level::Blocking);
        // An estimate below the load file is not believed.
        assert_eq!(check(&cap, &tight, Some(10)).last(), Some(&Finding::Space { needed: load, free: load + 100 }));
        // Without an estimate, only the load file is known to fit: whether
        // the rest does is unknown.
        assert_eq!(check(&cap, &tight, None).last(), Some(&Finding::SpaceAtLeast { needed: load, free: load + 100 }));
        assert_eq!(Finding::SpaceAtLeast { needed: load, free: load + 100 }.level(), Level::Unknown);
        assert_eq!(Finding::SpaceAtLeast { needed: load, free: load - 1 }.level(), Level::Blocking);
    }

    #[test]
    fn blocks_when_already_loaded_or_locked() {
        let cap = hello();
        let mut view = view(vec![load_file(&cap.package.aid, Some((1, 1)))], Some(100_000));
        assert!(check(&cap, &view, None).contains(&Finding::AlreadyLoaded { present: Some((1, 1)) }));
        view.registry.card_life_cycle = Some(CardLifeCycle::Locked);
        assert!(check(&cap, &view, None).contains(&Finding::CardState(CardLifeCycle::Locked)));
    }
}
