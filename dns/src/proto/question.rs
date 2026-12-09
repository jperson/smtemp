//! The question section (RFC 1035 §4.1.2): a name, a type and a class.

use super::*;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
/// One entry of the question section: a name plus type and class.
pub struct DnsQuestion {
    /// The queried domain name.
    pub name: Label,
    /// The queried record type (1 = A, 16 = TXT, ...).
    pub record_type: u16,
    /// The queried class (1 = IN).
    pub record_class: u16,
}

impl DnsQuestion {
    /// Parse the question entry at `offset` in the message `data`.
    ///
    /// Returns the offset past it and the question.
    ///
    /// # Errors
    ///
    /// A malformed name or a truncated entry; every read is
    /// bounds-checked.
    pub fn from_bytes(data: &[u8], mut offset: usize) -> Result<(usize, Self)> {
        let label: Label;
        (offset, label) = Label::from_bytes(data, offset, 0)?;

        let record_type = read_u16(data, offset)?;
        let record_class = read_u16(data, offset + 2)?;

        Ok((
            offset + 4,
            DnsQuestion {
                name: label,
                record_type,
                record_class,
            },
        ))
    }

    /// Serialize the question entry.
    ///
    /// # Errors
    ///
    /// The name has no valid wire form ([`InvalidName`]).
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut data: Vec<u8> = vec![];
        data.extend_from_slice(self.name.to_bytes()?.as_slice());
        data.extend_from_slice(&self.record_type.to_be_bytes());
        data.extend_from_slice(&self.record_class.to_be_bytes());
        Ok(data)
    }
}
