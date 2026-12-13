// SPDX-License-Identifier: GPL-3.0-or-later

//! CAP files: the packages that a Java Card loads (Java Card Virtual
//! Machine Specification, chapter 6).
//!
//! A CAP file is a ZIP archive whose `javacard/` folder holds one file per
//! component. What a card receives, the load file, is these components
//! one after the other in a fixed order, without the Descriptor and Debug
//! components. Two CAP files built from the same sources can differ as
//! archives (dates, compression, extra files) and still load the same
//! bytes, so a package is recognized by the SHA-256 of its load file, not
//! of the archive.
//!
//! Only the compact format is read, the one of a single package. The
//! extended format of Java Card 3.1, for several packages in one file, is
//! refused.

use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::zip::{Archive, ZipError};

/// The most a CAP file read here may weigh. The largest applets weigh a
/// few hundred kilobytes, mostly classes that are not loaded.
pub const MAX_FILE_SIZE: usize = 4 * 1024 * 1024;

/// A component of the compact format carries a two-byte size.
const MAX_COMPONENT_SIZE: usize = 3 + 0xffff;

const MAGIC: [u8; 4] = [0xde, 0xca, 0xff, 0xed];

/// The components, with their tags, in the order a card loads them.
const LOAD_ORDER: [(&str, u8); 10] = [
    ("Header", 1),
    ("Directory", 2),
    ("Import", 4),
    ("Applet", 3),
    ("Class", 6),
    ("Method", 7),
    ("StaticField", 8),
    ("Export", 10),
    ("ConstantPool", 5),
    ("RefLocation", 9),
];

/// Components a package may lack: a library has no applet, and a package
/// nobody imports needs no export.
const OPTIONAL: [&str; 2] = ["Applet", "Export"];

/// Why a file is not a CAP file this crate can read.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CapError {
    /// Larger than [`MAX_FILE_SIZE`].
    #[error("the file is too large")]
    TooLarge,
    /// Not a ZIP archive that this crate can read.
    #[error(transparent)]
    Zip(#[from] ZipError),
    /// No `javacard/Header.cap`.
    #[error("no Java Card package in this file")]
    NoPackage,
    /// More than one `javacard/Header.cap`.
    #[error("several packages in one file")]
    SeveralPackages,
    /// A component every package has is missing.
    #[error("the {0} component is missing")]
    MissingComponent(&'static str),
    /// The extended format of Java Card 3.1, or an unknown version.
    #[error("CAP format {0}.{1} is not supported")]
    UnsupportedFormat(u8, u8),
    /// A component contradicts itself.
    #[error("damaged {0} component")]
    Malformed(&'static str),
}

/// A package and its version, as a CAP file names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageRef {
    /// The package AID.
    pub aid: Vec<u8>,
    /// Major and minor version.
    pub version: (u8, u8),
}

/// A CAP file, read and checked.
#[derive(Debug, Clone)]
pub struct CapFile {
    /// The CAP format version, major and minor.
    pub format: (u8, u8),
    /// The package this file holds.
    pub package: PackageRef,
    /// The package name, as `fr/anssi/smartpgp`, from CAP format 2.2 on.
    pub name: Option<String>,
    /// The AIDs of the applet classes, which instances are made from.
    pub applets: Vec<Vec<u8>>,
    /// The packages the code uses, with the oldest version it accepts.
    pub imports: Vec<PackageRef>,
    load_file: Vec<u8>,
}

impl CapFile {
    /// Reads a CAP file from the bytes of the archive.
    pub fn parse(bytes: &[u8]) -> Result<Self, CapError> {
        if bytes.len() > MAX_FILE_SIZE {
            return Err(CapError::TooLarge);
        }
        let archive = Archive::new(bytes)?;
        let mut headers = archive.names().filter(|name| *name == "javacard/Header.cap" || name.ends_with("/javacard/Header.cap"));
        let header = headers.next().ok_or(CapError::NoPackage)?;
        if headers.next().is_some() {
            return Err(CapError::SeveralPackages);
        }
        let folder = header.strip_suffix("Header.cap").expect("matched above");

        let mut components = Vec::new();
        for (name, tag) in LOAD_ORDER {
            let path = format!("{folder}{name}.cap");
            if !archive.names().any(|n| n == path) {
                if OPTIONAL.contains(&name) {
                    continue;
                }
                return Err(CapError::MissingComponent(name));
            }
            let content = archive.read(&path, MAX_COMPONENT_SIZE)?;
            check_component(&content, tag, name)?;
            components.push((name, content));
        }
        let component = |wanted: &str| components.iter().find(|(name, _)| *name == wanted).map(|(_, c)| c.as_slice());

        let (format, package, name) = parse_header(component("Header").expect("required"))?;
        let imports = parse_imports(component("Import").expect("required"))?;
        let applets = component("Applet").map(parse_applets).transpose()?.unwrap_or_default();
        let load_file = components.into_iter().flat_map(|(_, content)| content).collect();
        Ok(Self { format, package, name, applets, imports, load_file })
    }

    /// The bytes a card loads: the components in load order.
    pub fn load_file(&self) -> &[u8] {
        &self.load_file
    }

    /// The SHA-256 of the load file, which recognizes a build of a
    /// package whatever the archive around it.
    pub fn load_hash(&self) -> [u8; 32] {
        Sha256::digest(&self.load_file).into()
    }

    /// The version of the package `aid` this file imports, if it does.
    pub fn imported_version(&self, aid: &[u8]) -> Option<(u8, u8)> {
        self.imports.iter().find(|i| i.aid == aid).map(|i| i.version)
    }
}

fn check_component(content: &[u8], tag: u8, name: &'static str) -> Result<(), CapError> {
    match content {
        [first, high, low, rest @ ..] if *first == tag && usize::from(u16::from_be_bytes([*high, *low])) == rest.len() => {
            Ok(())
        }
        _ => Err(CapError::Malformed(name)),
    }
}

/// A reader over the info of a component, after its tag and size.
struct Reader<'a> {
    bytes: &'a [u8],
    component: &'static str,
}

impl<'a> Reader<'a> {
    fn new(content: &'a [u8], component: &'static str) -> Self {
        Self { bytes: &content[3..], component }
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], CapError> {
        if count > self.bytes.len() {
            return Err(CapError::Malformed(self.component));
        }
        let (taken, rest) = self.bytes.split_at(count);
        self.bytes = rest;
        Ok(taken)
    }

    fn byte(&mut self) -> Result<u8, CapError> {
        Ok(self.take(1)?[0])
    }

    fn aid(&mut self) -> Result<Vec<u8>, CapError> {
        let length = usize::from(self.byte()?);
        if !(5..=16).contains(&length) {
            return Err(CapError::Malformed(self.component));
        }
        Ok(self.take(length)?.to_vec())
    }

    /// A package_info: minor, major, AID.
    fn package(&mut self) -> Result<PackageRef, CapError> {
        let minor = self.byte()?;
        let major = self.byte()?;
        Ok(PackageRef { aid: self.aid()?, version: (major, minor) })
    }
}

/// Flag of the header: the file uses the extended format.
const ACC_EXTENDED: u8 = 0x08;

/// What the Header component says: format, package and package name.
type Header = ((u8, u8), PackageRef, Option<String>);

fn parse_header(content: &[u8]) -> Result<Header, CapError> {
    let mut reader = Reader::new(content, "Header");
    if reader.take(4)? != MAGIC {
        return Err(CapError::Malformed("Header"));
    }
    let minor = reader.byte()?;
    let major = reader.byte()?;
    let flags = reader.byte()?;
    if major != 2 || !(1..=3).contains(&minor) || flags & ACC_EXTENDED != 0 {
        return Err(CapError::UnsupportedFormat(major, minor));
    }
    let package = reader.package()?;
    let name = match (minor >= 2, reader.bytes.is_empty()) {
        (true, false) => {
            let length = usize::from(reader.byte()?);
            let name = reader.take(length)?;
            Some(String::from_utf8_lossy(name).into_owned())
        }
        _ => None,
    };
    Ok(((major, minor), package, name.filter(|n| !n.is_empty())))
}

fn parse_imports(content: &[u8]) -> Result<Vec<PackageRef>, CapError> {
    let mut reader = Reader::new(content, "Import");
    let count = reader.byte()?;
    let imports = (0..count).map(|_| reader.package()).collect::<Result<_, _>>()?;
    if !reader.bytes.is_empty() {
        return Err(CapError::Malformed("Import"));
    }
    Ok(imports)
}

fn parse_applets(content: &[u8]) -> Result<Vec<Vec<u8>>, CapError> {
    let mut reader = Reader::new(content, "Applet");
    let count = reader.byte()?;
    let applets = (0..count)
        .map(|_| {
            let aid = reader.aid()?;
            reader.take(2)?; // install method offset
            Ok(aid)
        })
        .collect::<Result<_, CapError>>()?;
    if !reader.bytes.is_empty() {
        return Err(CapError::Malformed("Applet"));
    }
    Ok(applets)
}

/// CAP files for the tests and the demo mode.
#[cfg(any(test, feature = "demo"))]
pub mod samples {
    use crate::zip::writer;

    fn component(tag: u8, info: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend_from_slice(&(info.len() as u16).to_be_bytes());
        out.extend_from_slice(info);
        out
    }

    /// The components of a small made-up package, `org/example/hello`,
    /// in CAP format 2.2, with one applet. Their contents past the header,
    /// import and applet components are filler.
    pub fn components(package: &[u8], version: (u8, u8), applet: &[u8], framework_minor: u8) -> Vec<(&'static str, Vec<u8>)> {
        let name = b"org/example/hello";
        let mut header = vec![0xde, 0xca, 0xff, 0xed, 2, 2, 0x04, version.1, version.0, package.len() as u8];
        header.extend_from_slice(package);
        header.push(name.len() as u8);
        header.extend_from_slice(name);

        let mut import = vec![2];
        import.extend_from_slice(&[0, 1, 7, 0xa0, 0, 0, 0, 0x62, 0, 1]); // java.lang 1.0
        import.extend_from_slice(&[framework_minor, 1, 7, 0xa0, 0, 0, 0, 0x62, 1, 1]); // javacard.framework

        let mut applets = vec![1, applet.len() as u8];
        applets.extend_from_slice(applet);
        applets.extend_from_slice(&[0x00, 0x10]);

        vec![
            ("Header", component(1, &header)),
            ("Directory", component(2, &[0x11; 30])),
            ("Import", component(4, &import)),
            ("Applet", component(3, &applets)),
            ("Class", component(6, &[0x22; 40])),
            ("Method", component(7, &vec![0x33; 3000])),
            ("StaticField", component(8, &[0x44; 20])),
            ("ConstantPool", component(5, &[0x55; 200])),
            ("RefLocation", component(9, &[0x66; 100])),
            ("Descriptor", component(11, &[0x77; 300])),
        ]
    }

    /// A CAP archive of `components`, under `org/example/hello/javacard/`,
    /// with a manifest and a class file as real ones have.
    pub fn archive(components: &[(&str, Vec<u8>)], deflate: bool) -> Vec<u8> {
        let names: Vec<String> =
            components.iter().map(|(name, _)| format!("org/example/hello/javacard/{name}.cap")).collect();
        let mut files: Vec<(&str, &[u8])> =
            names.iter().zip(components).map(|(name, (_, content))| (name.as_str(), content.as_slice())).collect();
        files.insert(0, ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n"));
        files.push(("APPLET-INF/classes/org/example/hello/Hello.class", &[0xca, 0xfe, 0xba, 0xbe]));
        writer::archive(&files, deflate)
    }

    /// The made-up package `A0 00 00 00 01 01` version 1.2, whose applet
    /// is `A0 00 00 00 01 01 01`, for Java Card 3.0.4.
    pub fn hello() -> Vec<u8> {
        archive(&components(&[0xa0, 0, 0, 0, 1, 1], (1, 2), &[0xa0, 0, 0, 0, 1, 1, 1], 5), true)
    }
}

#[cfg(test)]
mod tests {
    use super::samples::{archive, components};
    use super::*;

    const PACKAGE: [u8; 6] = [0xa0, 0, 0, 0, 1, 1];
    const APPLET: [u8; 7] = [0xa0, 0, 0, 0, 1, 1, 1];

    fn sample() -> Vec<(&'static str, Vec<u8>)> {
        components(&PACKAGE, (1, 2), &APPLET, 5)
    }

    #[test]
    fn reads_a_package() {
        let cap = CapFile::parse(&samples::hello()).unwrap();
        assert_eq!(cap.format, (2, 2));
        assert_eq!(cap.package, PackageRef { aid: PACKAGE.to_vec(), version: (1, 2) });
        assert_eq!(cap.name.as_deref(), Some("org/example/hello"));
        assert_eq!(cap.applets, [APPLET.to_vec()]);
        assert_eq!(cap.imports.len(), 2);
        assert_eq!(cap.imported_version(&[0xa0, 0, 0, 0, 0x62, 1, 1]), Some((1, 5)));
    }

    #[test]
    fn loads_the_components_in_order_without_the_descriptor() {
        let components = sample();
        let cap = CapFile::parse(&archive(&components, false)).unwrap();
        let tags: Vec<u8> = {
            let mut tags = Vec::new();
            let mut rest = cap.load_file();
            while let [tag, high, low, ..] = rest {
                tags.push(*tag);
                rest = &rest[3 + usize::from(u16::from_be_bytes([*high, *low]))..];
            }
            tags
        };
        assert_eq!(tags, [1, 2, 4, 3, 6, 7, 8, 5, 9]);
        let expected: usize = components.iter().filter(|(name, _)| *name != "Descriptor").map(|(_, c)| c.len()).sum();
        assert_eq!(cap.load_file().len(), expected);
    }

    #[test]
    fn recognizes_a_package_whatever_the_archive() {
        let components = sample();
        let stored = CapFile::parse(&archive(&components, false)).unwrap();
        let deflated = CapFile::parse(&archive(&components, true)).unwrap();
        let mut reordered = components.clone();
        reordered.reverse();
        let reordered = CapFile::parse(&archive(&reordered, true)).unwrap();
        assert_eq!(stored.load_hash(), deflated.load_hash());
        assert_eq!(stored.load_hash(), reordered.load_hash());

        let mut changed = components;
        changed[5].1[10] ^= 1; // one byte of code
        assert_ne!(CapFile::parse(&archive(&changed, true)).unwrap().load_hash(), stored.load_hash());
    }

    #[test]
    fn reads_a_library_without_applet() {
        let components: Vec<_> = sample().into_iter().filter(|(name, _)| *name != "Applet").collect();
        let cap = CapFile::parse(&archive(&components, true)).unwrap();
        assert!(cap.applets.is_empty());
    }

    #[test]
    fn refuses_what_is_not_a_package() {
        assert_eq!(CapFile::parse(b"not a zip").err(), Some(CapError::Zip(ZipError::NotZip)));
        assert_eq!(CapFile::parse(&vec![0; MAX_FILE_SIZE + 1]).err(), Some(CapError::TooLarge));

        let only_text = crate::zip::writer::archive(&[("README", b"hello")], true);
        assert_eq!(CapFile::parse(&only_text).err(), Some(CapError::NoPackage));

        let without_method: Vec<_> = sample().into_iter().filter(|(name, _)| *name != "Method").collect();
        assert_eq!(CapFile::parse(&archive(&without_method, true)).err(), Some(CapError::MissingComponent("Method")));
    }

    #[test]
    fn refuses_damaged_components() {
        let mut wrong_size = sample();
        wrong_size[1].1.push(0);
        assert_eq!(CapFile::parse(&archive(&wrong_size, true)).err(), Some(CapError::Malformed("Directory")));

        let mut wrong_tag = sample();
        wrong_tag[4].1[0] = 7;
        assert_eq!(CapFile::parse(&archive(&wrong_tag, true)).err(), Some(CapError::Malformed("Class")));

        let mut wrong_magic = sample();
        wrong_magic[0].1[3] = 0;
        assert_eq!(CapFile::parse(&archive(&wrong_magic, true)).err(), Some(CapError::Malformed("Header")));

        // An import count larger than the imports.
        let mut short_import = sample();
        short_import[2].1[3] = 3;
        assert_eq!(CapFile::parse(&archive(&short_import, true)).err(), Some(CapError::Malformed("Import")));
    }

    #[test]
    fn refuses_the_extended_format() {
        let mut extended = sample();
        extended[0].1[3 + 6] |= ACC_EXTENDED;
        assert_eq!(CapFile::parse(&archive(&extended, true)).err(), Some(CapError::UnsupportedFormat(2, 2)));

        let mut future = sample();
        future[0].1[3 + 5] = 3; // major version 3
        assert_eq!(CapFile::parse(&archive(&future, true)).err(), Some(CapError::UnsupportedFormat(3, 2)));
    }

    #[test]
    fn refuses_two_packages() {
        let components = sample();
        let names: Vec<String> = ["a", "b"].iter().map(|p| format!("{p}/javacard/Header.cap")).collect();
        let files: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), components[0].1.as_slice())).collect();
        let bytes = crate::zip::writer::archive(&files, true);
        assert_eq!(CapFile::parse(&bytes).err(), Some(CapError::SeveralPackages));
    }
}
