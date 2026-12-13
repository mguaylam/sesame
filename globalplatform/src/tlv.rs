//! BER-TLV data objects (ISO 7816-4, section 5.2.2; GlobalPlatform 2.3.1,
//! annex F).

use crate::error::{Error, Result};

/// One data object: its tag, as the bytes read big-endian, and its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tlv<'a> {
    pub tag: u32,
    pub value: &'a [u8],
}

/// Reads the data objects that follow each other in `data`, skipping the
/// `00` bytes that cards may put between them. (ISO 7816-4 allows `FF`
/// too, but GlobalPlatform uses it as the first byte of tags such as
/// `FF21`.)
pub(crate) fn parse(mut data: &[u8]) -> Result<Vec<Tlv<'_>>> {
    let mut objects = Vec::new();
    loop {
        while let [0x00, rest @ ..] = data {
            data = rest;
        }
        if data.is_empty() {
            return Ok(objects);
        }
        let (tag, rest) = read_tag(data)?;
        let (length, rest) = read_length(rest)?;
        if rest.len() < length {
            return Err(Error::Malformed("data object longer than the data"));
        }
        let (value, rest) = rest.split_at(length);
        objects.push(Tlv { tag, value });
        data = rest;
    }
}

/// The value of the first object tagged `tag` among those in `data`.
pub(crate) fn find(data: &[u8], tag: u32) -> Result<Option<&[u8]>> {
    Ok(parse(data)?.into_iter().find(|object| object.tag == tag).map(|object| object.value))
}

/// The values of every object tagged `tag` among those in `data`.
pub(crate) fn find_all(data: &[u8], tag: u32) -> Result<Vec<&[u8]>> {
    Ok(parse(data)?.into_iter().filter(|object| object.tag == tag).map(|object| object.value).collect())
}

/// If `data` is a single object tagged `tag`, its value; otherwise `data`
/// as it is. Cards differ on whether GET DATA wraps the value in its tag.
pub(crate) fn unwrap(data: &[u8], tag: u32) -> &[u8] {
    match parse(data).as_deref() {
        Ok([object]) if object.tag == tag => object.value,
        _ => data,
    }
}

fn read_tag(data: &[u8]) -> Result<(u32, &[u8])> {
    let malformed = Error::Malformed("truncated tag");
    let (&first, mut rest) = data.split_first().ok_or(malformed.clone())?;
    let mut tag = u32::from(first);
    if first & 0x1f == 0x1f {
        // Subsequent bytes follow while bit 8 is set; three at most.
        for _ in 0..3 {
            let (&next, after) = rest.split_first().ok_or(malformed.clone())?;
            tag = tag << 8 | u32::from(next);
            rest = after;
            if next & 0x80 == 0 {
                return Ok((tag, rest));
            }
        }
        return Err(Error::Malformed("tag longer than four bytes"));
    }
    Ok((tag, rest))
}

fn read_length(data: &[u8]) -> Result<(usize, &[u8])> {
    let (&first, rest) = data.split_first().ok_or(Error::Malformed("truncated length"))?;
    if first < 0x80 {
        return Ok((usize::from(first), rest));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > 3 || rest.len() < count {
        return Err(Error::Malformed("unsupported length"));
    }
    let (bytes, rest) = rest.split_at(count);
    Ok((bytes.iter().fold(0, |length, &b| length << 8 | usize::from(b)), rest))
}

/// Encodes one data object.
#[cfg(any(test, feature = "demo"))]
pub(crate) fn encode(tag: u32, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    let tag_bytes = tag.to_be_bytes();
    let start = tag_bytes.iter().position(|&b| b != 0).unwrap_or(3);
    out.extend_from_slice(&tag_bytes[start..]);
    encode_length(&mut out, value.len());
    out.extend_from_slice(value);
    out
}

/// Appends a BER length.
#[cfg(any(test, feature = "demo"))]
pub(crate) fn encode_length(out: &mut Vec<u8>, length: usize) {
    match length {
        0..=0x7f => out.push(length as u8),
        0x80..=0xff => out.extend_from_slice(&[0x81, length as u8]),
        0x100..=0xffff => out.extend_from_slice(&[0x82, (length >> 8) as u8, length as u8]),
        _ => out.extend_from_slice(&[0x83, (length >> 16) as u8, (length >> 8) as u8, length as u8]),
    }
}

/// Reads an unsigned big-endian number of one to four bytes.
pub(crate) fn number(value: &[u8]) -> Option<u32> {
    (1..=4).contains(&value.len()).then(|| value.iter().fold(0, |n, &b| n << 8 | u32::from(b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_one_two_and_three_byte_tags() {
        let data = [0x4f, 0x01, 0xaa, 0x9f, 0x7f, 0x00, 0xdf, 0x81, 0x01, 0x01, 0xbb];
        let objects = parse(&data).unwrap();
        assert_eq!(objects, [
            Tlv { tag: 0x4f, value: &[0xaa] },
            Tlv { tag: 0x9f7f, value: &[] },
            Tlv { tag: 0xdf8101, value: &[0xbb] },
        ]);
    }

    #[test]
    fn reads_long_lengths() {
        let mut data = vec![0xc4, 0x82, 0x01, 0x00];
        data.extend_from_slice(&[0x55; 256]);
        let objects = parse(&data).unwrap();
        assert_eq!(objects[0].value.len(), 256);
        assert_eq!(encode(0xc4, &[0x55; 256]), data);
        assert_eq!(encode(0xc4, &[0x55; 0x81])[..3], [0xc4, 0x81, 0x81]);
    }

    #[test]
    fn skips_padding_between_objects() {
        let data = [0x00, 0x4f, 0x00, 0x00, 0x84, 0x01, 0x01, 0x00];
        assert_eq!(parse(&data).unwrap().len(), 2);
        let resources = [0xff, 0x21, 0x03, 0x81, 0x01, 0x02];
        assert_eq!(parse(&resources).unwrap(), [Tlv { tag: 0xff21, value: &[0x81, 0x01, 0x02] }]);
    }

    #[test]
    fn refuses_truncated_objects() {
        assert!(parse(&[0x4f, 0x05, 0x01]).is_err());
        assert!(parse(&[0x9f]).is_err());
        assert!(parse(&[0x4f, 0x84, 0, 0, 0, 1]).is_err());
    }

    #[test]
    fn unwraps_only_a_single_object_with_the_tag() {
        assert_eq!(unwrap(&[0x66, 0x01, 0x73], 0x66), [0x73]);
        assert_eq!(unwrap(&[0x73, 0x00], 0x66), [0x73, 0x00]);
    }

    #[test]
    fn reads_numbers() {
        assert_eq!(number(&[0x01, 0x00]), Some(256));
        assert_eq!(number(&[0x00, 0x01, 0xe2, 0x40]), Some(123_456));
        assert_eq!(number(&[]), None);
        assert_eq!(number(&[0; 5]), None);
    }
}
