//! Resource records (RFC 1035 §4.1.3) and their typed data, [`QType`].

use super::*;

#[derive(Debug, PartialEq, Eq, Clone, Serialize)]
/// One resource record from any answer section.
pub struct DnsResourceRecord {
    /// The record's owner name (possibly compression-decoded).
    pub name: Label,
    /// The record type (1 = A, 15 = MX, 16 = TXT, ...).
    pub record_type: u16,
    /// The record class (1 = IN).
    pub record_class: u16,
    /// Time-to-live in seconds.
    pub ttl: u32,
    /// The rdata length as claimed on the wire; the parsed rdata is
    /// bounded by it (see [`QType::try_from`]).
    pub rdlength: u16,
    /// The parsed record data.
    pub rdata: QType,
}

impl DnsResourceRecord {
    /// Parse one resource record at `offset` in the message `data`.
    ///
    /// Returns the offset past its rdata and the record.
    ///
    /// # Errors
    ///
    /// A malformed name, a truncated record, or malformed rdata. Every
    /// read is bounds-checked, and the parsed rdata is bounded by the
    /// record's own `rdlength`.
    pub fn from_bytes(data: &[u8], mut offset: usize) -> Result<(usize, Self)> {
        let label: Label;
        (offset, label) = Label::from_bytes(data, offset, 0)?;
        let record_type = read_u16(data, offset)?;
        let record_class = read_u16(data, offset + 2)?;
        let ttl = read_u32(data, offset + 4)?;
        let rdlength = read_u16(data, offset + 8)?;
        let rdata_start = offset + 10;
        let rdata_end = rdata_start
            .checked_add(rdlength as usize)
            .ok_or_else(|| anyhow!("DNS rdata offset overflow"))?;

        let rr = DnsResourceRecord {
            name: label,
            record_type,
            record_class,
            ttl,
            rdlength,
            rdata: QType::try_from(record_type, data, rdata_start, rdata_end)?,
        };

        Ok((rdata_end, rr))
    }

    /// Serialize the record; `rdlength` is recomputed from the rdata so
    /// it can never disagree with the encoded bytes.
    ///
    /// # Errors
    ///
    /// A name (owner or in the rdata) has no valid wire form
    /// ([`InvalidName`]).
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut data: Vec<u8> = vec![];
        data.extend_from_slice(self.name.to_bytes()?.as_slice());
        data.extend_from_slice(&self.record_type.to_be_bytes());
        data.extend_from_slice(&self.record_class.to_be_bytes());
        data.extend_from_slice(&self.ttl.to_be_bytes());
        let rdata = self.rdata.to_bytes()?;
        let rdlength = u16::try_from(rdata.len())
            .map_err(|_| anyhow!("rdata too long ({} bytes)", rdata.len()))?;
        data.extend_from_slice(&rdlength.to_be_bytes());
        data.extend_from_slice(rdata.as_slice());

        Ok(data)
    }
}

/// Parsed record data, typed by record type. Types the lookups need
/// (A, AAAA, MX, PTR, TXT) carry parsed values; the rest carry enough to round-
/// trip. Parsing never panics on malformed rdata (see [`QType::try_from`]).
#[derive(PartialEq, Eq, Debug, Clone, Serialize)]
pub enum QType {
    /// IPv4 address record.
    A(Ipv4Addr),
    /// Name server.
    NS(Label),
    /// Obsolete mail destination.
    MD(Label),
    /// Obsolete mail forwarder.
    MF(Label),
    /// Canonical name alias.
    CNAME(Label),
    /// Start of authority: mname, rname, serial, refresh, retry, expire,
    /// minimum.
    SOA(Label, Label, u32, u32, u32, u32, u32),
    /// Mailbox (obsolete).
    MB(Label),
    /// Mail group (obsolete).
    MG(Label),
    /// Mail rename (obsolete).
    MR(Label),
    /// Raw bytes (any rdata).
    NULL(Vec<u8>),
    /// Well-known service.
    WKS(Ipv4Addr, u8, Vec<u8>),
    /// Reverse-lookup pointer.
    PTR(Label),
    /// Host information: the raw rdata as text (not split into its CPU
    /// and OS character-strings).
    HINFO(String),
    /// Mailbox info (obsolete).
    MINFO(Label, Label),
    /// Mail exchange: preference, exchange domain.
    MX(u16, Label),
    /// Text record: all character-strings concatenated (DKIM keys and
    /// SPF records span multiple strings).
    TXT(String),
    /// IPv6 address record (RFC 3596).
    AAAA(Ipv6Addr),
    /// Unrecognized record type (or OPT): rdata not parsed, and
    /// serialized as empty.
    EMPTY,
}

impl QType {
    /// Parse rdata of record type `rtype` from `data[offset..end]`, where
    /// `data` is the whole message (names may point anywhere in it).
    /// `end` is the attacker-controlled `rdlength` bound, so it is
    /// validated against the message before anything is sliced; every
    /// fixed-width field read is additionally checked against the
    /// record's own rdata bounds so a lying `rdlength` cannot cross into
    /// the next record.
    ///
    /// Returns the typed rdata ([`QType::EMPTY`] for unsupported types).
    ///
    /// # Errors
    ///
    /// The bounds are invalid, the rdata is truncated or malformed, or a
    /// name or HINFO text is not UTF-8. TXT bytes are decoded lossily.
    pub fn try_from(rtype: u16, data: &[u8], mut offset: usize, end: usize) -> Result<Self> {
        if end > data.len() {
            return Err(anyhow!("DNS rdata overruns message"));
        }
        if offset > end {
            return Err(anyhow!("DNS rdata length underflow"));
        }
        Ok(match rtype {
            1 => {
                if offset + 4 > end {
                    return Err(anyhow!("A rdata truncated"));
                }
                QType::A(Ipv4Addr::from_bits(read_u32(data, offset)?))
            }
            2 => {
                let (_, name) = Label::from_bytes(data, offset, 0)?;
                QType::NS(name)
            }
            3 => {
                let (_, name) = Label::from_bytes(data, offset, 0)?;
                QType::MD(name)
            }
            4 => {
                let (_, name) = Label::from_bytes(data, offset, 0)?;
                QType::MF(name)
            }
            5 => {
                let (_, name) = Label::from_bytes(data, offset, 0)?;
                QType::CNAME(name)
            }
            6 => {
                let mname: Label;
                (offset, mname) = Label::from_bytes(data, offset, 0)?;

                let rname: Label;
                (offset, rname) = Label::from_bytes(data, offset, 0)?;

                if offset + 20 > end {
                    return Err(anyhow!("SOA fixed fields truncated"));
                }
                let serial = read_u32(data, offset)?;
                let refresh = read_u32(data, offset + 4)?;
                let retry = read_u32(data, offset + 8)?;
                let expire = read_u32(data, offset + 12)?;
                let minimum = read_u32(data, offset + 16)?;

                QType::SOA(mname, rname, serial, refresh, retry, expire, minimum)
            }
            7 => {
                let (_, name) = Label::from_bytes(data, offset, 0)?;
                QType::MB(name)
            }
            8 => {
                let (_, name) = Label::from_bytes(data, offset, 0)?;
                QType::MG(name)
            }
            9 => {
                let (_, name) = Label::from_bytes(data, offset, 0)?;
                QType::MR(name)
            }
            10 => QType::NULL(slice(data, offset, end)?.to_vec()),
            11 => {
                if offset + 5 > end {
                    return Err(anyhow!("WKS rdata truncated"));
                }
                let ipv4 = Ipv4Addr::from_bits(read_u32(data, offset)?);
                let proto = read_u8(data, offset + 4)?;
                let bitmap = slice(data, offset + 5, end)?.to_vec();

                QType::WKS(ipv4, proto, bitmap)
            }
            12 => {
                let (_, name) = Label::from_bytes(data, offset, 0)?;
                QType::PTR(name)
            }
            13 => {
                let s: String = String::from_utf8(slice(data, offset, end)?.to_vec())?;
                QType::HINFO(s)
            }
            14 => {
                let rmailbx: Label;
                (offset, rmailbx) = Label::from_bytes(data, offset, 0)?;

                let emailbx: Label;
                (_, emailbx) = Label::from_bytes(data, offset, 0)?;

                QType::MINFO(rmailbx, emailbx)
            }
            15 => {
                if offset + 2 > end {
                    return Err(anyhow!("MX rdata truncated"));
                }
                let preference = read_u16(data, offset)?;
                let (_, name) = Label::from_bytes(data, offset + 2, 0)?;
                QType::MX(preference, name)
            }
            16 => {
                // TXT rdata is one or more character-strings, each a
                // one-byte length followed by that many bytes (RFC 1035
                // Section 3.3.14). Long values (DKIM keys, long SPF records)
                // are split across multiple strings and must be
                // concatenated.
                let mut value = String::new();
                let mut pos = offset;
                while pos < end {
                    let Some(&len_byte) = data.get(pos) else {
                        return Err(anyhow!("TXT rdata truncated"));
                    };
                    let len = len_byte as usize;
                    if pos + 1 + len > end {
                        return Err(anyhow!("TXT character-string overruns rdata"));
                    }
                    value.push_str(&String::from_utf8_lossy(&data[pos + 1..pos + 1 + len]));
                    pos += 1 + len;
                }
                QType::TXT(value)
            }
            28 => {
                if offset + 16 > end {
                    return Err(anyhow!("AAAA rdata truncated"));
                }
                let octets: [u8; 16] = slice(data, offset, offset + 16)?
                    .try_into()
                    .map_err(|_| anyhow!("AAAA rdata truncated"))?;
                QType::AAAA(Ipv6Addr::from(octets))
            }
            _ => QType::EMPTY,
        })
    }

    /// Serialize the rdata. TXT values are split into 255-octet
    /// character-strings.
    ///
    /// # Errors
    ///
    /// A contained name has no valid wire form ([`InvalidName`]).
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(match self {
            QType::A(ipv4) => ipv4.to_bits().to_be_bytes().to_vec(),
            QType::NS(label) => label.to_bytes()?,
            QType::MD(label) => label.to_bytes()?,
            QType::MF(label) => label.to_bytes()?,
            QType::CNAME(label) => label.to_bytes()?,
            QType::SOA(mname, rname, serial, refresh, retry, expire, minimum) => {
                let mut data: Vec<u8> = vec![];
                data.extend_from_slice(mname.to_bytes()?.as_slice());
                data.extend_from_slice(rname.to_bytes()?.as_slice());
                data.extend_from_slice(serial.to_be_bytes().as_slice());
                data.extend_from_slice(refresh.to_be_bytes().as_slice());
                data.extend_from_slice(retry.to_be_bytes().as_slice());
                data.extend_from_slice(expire.to_be_bytes().as_slice());
                data.extend_from_slice(minimum.to_be_bytes().as_slice());
                data
            }
            QType::MB(label) => label.to_bytes()?,
            QType::MG(label) => label.to_bytes()?,
            QType::MR(label) => label.to_bytes()?,
            QType::NULL(v) => v.to_vec(),
            QType::WKS(ipv4, proto, bitmap) => {
                let mut data: Vec<u8> = vec![];
                data.extend_from_slice(ipv4.to_bits().to_be_bytes().as_ref());
                data.push(*proto);
                data.extend_from_slice(bitmap);
                data
            }
            QType::PTR(label) => label.to_bytes()?,
            QType::HINFO(s) => s.as_bytes().to_vec(),
            QType::MINFO(rmailbx, emailbx) => {
                let mut data: Vec<u8> = vec![];
                data.extend_from_slice(rmailbx.to_bytes()?.as_slice());
                data.extend_from_slice(emailbx.to_bytes()?.as_slice());
                data
            }
            QType::MX(p, label) => {
                let mut data: Vec<u8> = vec![];
                data.extend_from_slice(p.to_be_bytes().as_slice());
                data.extend_from_slice(label.to_bytes()?.as_slice());
                data
            }
            QType::TXT(s) => {
                let mut data: Vec<u8> = vec![];
                for chunk in s.as_bytes().chunks(255) {
                    data.push(chunk.len() as u8);
                    data.extend_from_slice(chunk);
                }
                data
            }
            QType::AAAA(ipv6) => ipv6.octets().to_vec(),
            _ => vec![],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_txt() {
        let question = DnsQuestion {
            name: Label::new("google.com".to_string()),
            record_type: 0x10,
            record_class: 0x01,
        };

        // Header: id=0x1032, flags=0x0100 (rd=1), 1 question, 1 additional
        // (the EDNS0 OPT pseudo-RR), then the question, then the OPT RR:
        // root name, type 41, class 1232 (payload size), ttl 0, rdlength 0.
        let expected: Vec<u8> = vec![
            0x10, 0x32, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x06, 0x67,
            0x6f, 0x6f, 0x67, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x10, 0x00, 0x01,
            0x00, 0x00, 0x29, 0x04, 0xd0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];

        let data = DnsMessage::new(0x1032, vec![question]).to_vec().unwrap();
        assert_eq!(expected, data);
    }

    #[test]
    fn test_txt_multistring_roundtrip() {
        // A DKIM-sized TXT value (SPKI keys are regularly > 255 bytes) must
        // survive serialization as multiple character-strings and parse back
        // as the concatenated value.
        let long = format!("v=DKIM1; k=rsa; p={}", "ABCD".repeat(200)); // 823 bytes

        let rr = DnsResourceRecord {
            name: Label::new("sel1._domainkey.example.org".to_string()),
            record_type: 0x10,
            record_class: 0x01,
            ttl: 300,
            rdlength: 0, // recomputed by to_bytes
            rdata: QType::TXT(long.clone()),
        };

        let mut msg = DnsMessage::new(0x0102, vec![]);
        msg.header.answer_count = 1;
        msg.answers = vec![rr];

        let bytes = msg.to_vec().unwrap();
        let (_, parsed) = DnsMessage::from_bytes(&bytes).unwrap();

        assert_eq!(parsed.answers.len(), 1);
        match &parsed.answers[0].rdata {
            QType::TXT(txt) => assert_eq!(txt, &long),
            other => panic!("expected TXT rdata, got {:?}", other),
        }
    }
}
