//! Domain names on the wire: [`Label`] with its encoder, the shared
//! wire limits, and the normalization applied before a query.

use super::*;

/// A domain name, stored as the joined human-readable form
/// (`"example.com"`) with compression pointers decoded during parsing.
#[derive(Debug, PartialEq, Eq, Clone, Serialize)]
pub struct Label(pub(super) String);

impl Label {
    /// Build a label from its human-readable dotted form `s` (not
    /// validated until [`Label::to_bytes`]).
    pub fn new(s: String) -> Self {
        Label(s)
    }

    /// Parse a (possibly compression-pointer) name at `offset` in the
    /// message `data`. `depth` is the pointer-chain depth so far (callers
    /// pass 0).
    ///
    /// Returns the offset just past the name in the *original* message
    /// and the dotted name.
    ///
    /// # Errors
    ///
    /// A pointer chain deeper than 20, an out-of-range pointer, a
    /// truncated label, or a label that is not UTF-8. Every read is
    /// bounds-checked, so hostile pointers never panic.
    pub fn from_bytes(data: &[u8], mut offset: usize, depth: usize) -> Result<(usize, Self)> {
        if depth > 20 {
            return Err(anyhow!("Max recursion reached"));
        }

        let mut labels: Vec<String> = vec![];

        loop {
            match read_u8(data, offset)? {
                0x00 => {
                    let l = Label(labels.join("."));
                    return Ok((offset + 1, l));
                }
                first if first & 0xC0 == 0xC0 => {
                    let hi = read_u16(data, offset)?;
                    let ptr = (hi & 0x3FFF) as usize;
                    if ptr >= data.len() {
                        return Err(anyhow!("compression pointer out of range"));
                    }

                    let (_, label_cont) = Label::from_bytes(data, ptr, depth + 1)?;
                    labels.push(label_cont.0);

                    let l = Label(labels.join("."));
                    return Ok((offset + 2, l));
                }
                len => {
                    let start = offset + 1;
                    let end = start
                        .checked_add(len as usize)
                        .ok_or_else(|| anyhow!("DNS label offset overflow"))?;
                    let bytes = slice(data, start, end)?;
                    labels.push(String::from_utf8(bytes.to_vec())?);
                    offset = end;
                }
            }
        }
    }

    /// Serialize the name as uncompressed wire labels plus the root
    /// terminator.
    ///
    /// # Errors
    ///
    /// [`InvalidName`] for a name that has no valid wire form (see
    /// [`check_name`]). Footgun: never write such a name anyway.
    /// A label length is one octet, so a 64–255-octet label would set the
    /// top bits that mark a compression pointer, a longer one would wrap,
    /// and an empty label would end the name early.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        check_name(&self.0)?;
        let mut data: Vec<u8> = vec![];

        if !self.0.is_empty() {
            for part in self.0.split(".") {
                data.push(part.len() as u8);
                data.extend_from_slice(part.as_bytes());
            }
        }

        data.push(0x00);
        Ok(data)
    }
}

// The wire limits and the name check are shared with every crate that
// handles domain names (the `domain` crate); re-exported here, where the
// encoder enforces them.
pub use domain::{InvalidName, MAX_LABEL_OCTETS, MAX_NAME_OCTETS, check_name};

/// Normalize a name for querying: trim surrounding whitespace, drop one
/// trailing dot (`example.com.` is the same name as `example.com`), then
/// [`check_name`]. The root name is refused here: nothing in the mail
/// checks has a reason to query it.
///
/// Returns the normalized name (a sub-slice of `name`).
///
/// # Errors
///
/// [`InvalidName`] for an empty (or root) name or one that fails
/// [`check_name`].
pub fn normalize_name(name: &str) -> Result<&str, InvalidName> {
    let trimmed = name.trim();
    let trimmed = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if trimmed.is_empty() {
        return Err(InvalidName {
            name: name.to_string(),
            reason: "empty name",
        });
    }
    check_name(trimmed)?;
    Ok(trimmed)
}

impl From<&Label> for String {
    fn from(l: &Label) -> Self {
        let Label(s) = l;
        s.to_owned()
    }
}

impl TryFrom<&Label> for Ipv4Net {
    type Error = anyhow::Error;
    fn try_from(l: &Label) -> Result<Self> {
        let Label(s) = l;
        let ip4 = s.parse::<Ipv4Addr>()?;
        Ok(Ipv4Net::from(ip4))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Query names: the root name is encodable (`domain::check_name`
    /// accepts it) but never queried; one trailing dot and surrounding
    /// whitespace are normalized away, case is kept, and a name over the
    /// wire limits is refused (the limits themselves are tested in the
    /// `domain` crate).
    #[test]
    fn name_limits() {
        use crate::proto::normalize_name;
        assert!(normalize_name("").is_err());
        assert!(normalize_name(".").is_err());
        assert_eq!(normalize_name(" Example.COM. ").unwrap(), "Example.COM");
        assert!(normalize_name("example.com..").is_err());
        assert!(normalize_name(&format!("{}.com", "a".repeat(64))).is_err());
        assert_eq!(
            normalize_name("_dmarc.x y.example").unwrap(),
            "_dmarc.x y.example"
        );
    }

    /// The encoder refuses a label it can't represent instead of
    /// writing its length into the pointer/extended-label bits.
    #[test]
    fn encoder_refuses_oversized_labels() {
        let ok = Label::new(format!("{}.example.com", "a".repeat(63)));
        assert_eq!(ok.to_bytes().unwrap()[0], 63);
        for bad in [
            "a".repeat(64),
            "a".repeat(200),
            "a".repeat(300),
            "a..b".into(),
        ] {
            assert!(Label::new(bad.clone()).to_bytes().is_err(), "{bad:?}");
        }
        let question = DnsMessage::new(
            1,
            vec![DnsQuestion {
                name: Label::new("a".repeat(70)),
                record_type: 1,
                record_class: 1,
            }],
        );
        assert!(question.to_vec().is_err());
    }
}
