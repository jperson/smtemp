//! The 12-octet message header (RFC 1035 §4.1.1): flags, rcode and the
//! section counts.

use super::*;

/// The DNS message header (RFC 1035 Section 4.1.1).
#[derive(Debug, PartialEq, Clone, Serialize)]
pub struct DnsHeader {
    /// The transaction ID echoed from the query.
    pub transaction_id: u16,
    /// Query (0) or response (1).
    pub qr: u8,
    /// Operation (0 = standard query).
    pub opcode: u8,
    /// Authoritative answer.
    pub aa: u8,
    /// Truncated.
    pub tc: u8,
    /// Recursion desired (query side).
    pub rd: u8,
    /// Recursion available (response side).
    pub ra: u8,
    /// Reserved; must be zero.
    pub z: u8,
    /// Authentic data (DNSSEC).
    pub ad: u8,
    /// Checking disabled (DNSSEC).
    pub cd: u8,
    /// Response code (0 = NOERROR, 3 = NXDOMAIN).
    pub rcode: u8,

    /// Number of question entries.
    pub question_count: u16,
    /// Number of answer records.
    pub answer_count: u16,
    /// Number of authority records.
    pub authority_resource_records: u16,
    /// Number of additional records (includes the OPT pseudo-RR).
    pub additional_resource_records_count: u16,
}

impl DnsHeader {
    /// The header's size on the wire, in bytes.
    pub const LEN: usize = 12;

    /// Decode the header from the first [`DnsHeader::LEN`] bytes of
    /// `data`.
    ///
    /// # Errors
    ///
    /// `data` is shorter than a header.
    pub fn from_wire(data: &[u8]) -> Result<Self> {
        let h: &[u8; Self::LEN] = data
            .get(..Self::LEN)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| anyhow!("truncated DNS header ({} bytes)", data.len()))?;
        let u16_at = |i: usize| u16::from_be_bytes([h[i], h[i + 1]]);
        let (flags_hi, flags_lo) = (h[2], h[3]);
        Ok(DnsHeader {
            transaction_id: u16_at(0),
            qr: flags_hi >> 7,
            opcode: (flags_hi >> 3) & 0x0f,
            aa: (flags_hi >> 2) & 1,
            tc: (flags_hi >> 1) & 1,
            rd: flags_hi & 1,
            ra: flags_lo >> 7,
            z: (flags_lo >> 6) & 1,
            ad: (flags_lo >> 5) & 1,
            cd: (flags_lo >> 4) & 1,
            rcode: flags_lo & 0x0f,
            question_count: u16_at(4),
            answer_count: u16_at(6),
            authority_resource_records: u16_at(8),
            additional_resource_records_count: u16_at(10),
        })
    }

    /// Encode the header in its [`DnsHeader::LEN`]-byte wire form.
    ///
    /// # Errors
    ///
    /// A flag or code doesn't fit its field (a 1-bit flag above 1, or
    /// `opcode`/`rcode` above 15).
    pub fn to_wire(&self) -> Result<[u8; Self::LEN]> {
        let field = |name: &str, value: u8, bits: u32| {
            if u32::from(value) < (1 << bits) {
                Ok(value)
            } else {
                Err(anyhow!(
                    "DNS header {name} {value} doesn't fit in {bits} bits"
                ))
            }
        };
        let flags_hi = field("qr", self.qr, 1)? << 7
            | field("opcode", self.opcode, 4)? << 3
            | field("aa", self.aa, 1)? << 2
            | field("tc", self.tc, 1)? << 1
            | field("rd", self.rd, 1)?;
        let flags_lo = field("ra", self.ra, 1)? << 7
            | field("z", self.z, 1)? << 6
            | field("ad", self.ad, 1)? << 5
            | field("cd", self.cd, 1)? << 4
            | field("rcode", self.rcode, 4)?;
        let mut out = [0u8; Self::LEN];
        out[0..2].copy_from_slice(&self.transaction_id.to_be_bytes());
        out[2] = flags_hi;
        out[3] = flags_lo;
        out[4..6].copy_from_slice(&self.question_count.to_be_bytes());
        out[6..8].copy_from_slice(&self.answer_count.to_be_bytes());
        out[8..10].copy_from_slice(&self.authority_resource_records.to_be_bytes());
        out[10..12].copy_from_slice(&self.additional_resource_records_count.to_be_bytes());
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The header codec against hand-assembled bytes: every flag in its
    /// RFC 1035 §4.1.1 bit position, counts big-endian, and a field
    /// that doesn't fit its bits refused.
    #[test]
    fn header_wire_layout() {
        // ID 0xabcd; QR=1 opcode=2 AA=0 TC=1 RD=1; RA=1 Z=0 AD=1 CD=0
        // rcode=3; counts 1, 2, 3, 4.
        let bytes = [
            0xab,
            0xcd,
            0b1001_0011, // QR opcode(4) AA TC RD
            0b1010_0011, // RA Z AD CD rcode(4)
            0,
            1,
            0,
            2,
            0,
            3,
            0,
            4,
        ];
        let h = DnsHeader::from_wire(&bytes).unwrap();
        assert_eq!(h.transaction_id, 0xabcd);
        assert_eq!((h.qr, h.opcode, h.aa, h.tc, h.rd), (1, 2, 0, 1, 1));
        assert_eq!((h.ra, h.z, h.ad, h.cd, h.rcode), (1, 0, 1, 0, 3));
        assert_eq!(h.question_count, 1);
        assert_eq!(h.answer_count, 2);
        assert_eq!(h.authority_resource_records, 3);
        assert_eq!(h.additional_resource_records_count, 4);
        assert_eq!(h.to_wire().unwrap(), bytes);

        assert!(DnsHeader::from_wire(&bytes[..11]).is_err(), "truncated");
        let mut bad = h.clone();
        bad.opcode = 16;
        assert!(bad.to_wire().is_err(), "opcode is 4 bits");
        let mut bad = h;
        bad.qr = 2;
        assert!(bad.to_wire().is_err(), "qr is 1 bit");
    }
}
