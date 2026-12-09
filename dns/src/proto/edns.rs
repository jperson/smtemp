//! EDNS0 (RFC 6891): the payload size advertised in queries and the
//! OPT pseudo-RR read from responses.

use super::*;

/// The EDNS0 payload size we advertise in queries (bytes): the DNS flag
/// day 2020 recommendation — large enough for realistic responses, small
/// enough that responses never need IP fragmentation.
pub const EDNS0_PAYLOAD_SIZE: u16 = 1232;

/// The EDNS0 OPT pseudo-RR parsed from a response (RFC 6891).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edns0 {
    /// The responder's advertised UDP payload size (the OPT class). On
    /// stream transports this is informational only.
    pub payload_size: u16,
    /// The upper 8 bits of the OPT TTL: extended RCODE (combined with
    /// the header RCODE for modern response codes).
    pub extended_rcode: u8,
    /// EDNS0 version implemented by the responder (must be 0 when we
    /// queried with version 0).
    pub version: u8,
    /// DNSSEC OK flag (TTL bit 15).
    pub dnssec_ok: bool,
}

impl Edns0 {
    /// Decode the OPT pseudo-RR fields from a record's owner `name`,
    /// `record_type`, `record_class` (the payload size) and `ttl`
    /// (extended RCODE, version, flags). Options in the rdata carry no
    /// semantics for this client and are ignored.
    ///
    /// # Errors
    ///
    /// `record_type` is not OPT (41), or `name` is not the root (RFC 6891
    /// §6.1.2).
    pub(super) fn from_fields(
        name: &str,
        record_type: u16,
        record_class: u16,
        ttl: u32,
    ) -> Result<Self> {
        if record_type != 0x29 {
            return Err(anyhow!("not an OPT record (type {record_type})"));
        }
        if !name.is_empty() {
            return Err(anyhow!("EDNS0 OPT record name is not the root"));
        }
        Ok(Edns0 {
            payload_size: record_class,
            extended_rcode: ((ttl >> 24) & 0xff) as u8,
            version: ((ttl >> 16) & 0xff) as u8,
            dnssec_ok: (ttl >> 15) & 0x1 == 0x1,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Queries advertise the flag-day-2020 payload size, and a parsed
    /// roundtrip preserves a conformant OPT record.
    #[test]
    fn edns0_query_advertises_1232_and_roundtrips() {
        let q = DnsMessage::new(
            0x1234,
            vec![DnsQuestion {
                name: Label::new("example.test".into()),
                record_type: 0x10,
                record_class: 0x01,
            }],
        );
        assert_eq!(q.additionals.len(), 1);
        assert_eq!(q.additionals[0].record_class, EDNS0_PAYLOAD_SIZE);
        assert_eq!(q.additionals[0].record_type, 0x29);

        // Roundtrip: the response's OPT decodes to version 0, no DO bit,
        // and the payload size it was built with.
        let resp = DnsMessage::new(0x1234, vec![]);
        let bytes = resp.to_vec().unwrap();
        let (_, parsed) = DnsMessage::from_bytes(&bytes).unwrap();
        let edns = parsed.edns0().unwrap().expect("OPT must be found");
        assert_eq!(edns.payload_size, EDNS0_PAYLOAD_SIZE);
        assert_eq!(edns.version, 0);
        assert_eq!(edns.extended_rcode, 0);
        assert!(!edns.dnssec_ok);
    }

    /// A response without an OPT record is allowed (the responder may
    /// not support EDNS0): edns0() returns Ok(None).
    #[test]
    fn edns0_absent_opt_is_ok() {
        let mut resp = DnsMessage::new(1, vec![]);
        resp.additionals.clear();
        assert!(resp.edns0().unwrap().is_none());
    }

    /// EDNS0 conformance violations are hard errors: two OPT records,
    /// a non-root owner name, and a version above the requested 0.
    #[test]
    fn edns0_violations_are_errors() {
        let base = || DnsMessage::new(1, vec![]);

        // Two OPTs.
        let mut resp = base();
        resp.additionals.push(resp.additionals[0].clone());
        assert!(resp.edns0().is_err());

        // Non-root owner name (RFC 6891 §6.1.2).
        let mut resp = base();
        resp.additionals[0].name = Label::new("evil.test".into());
        assert!(resp.edns0().is_err());

        // Version above 0.
        let mut resp = base();
        resp.additionals[0].ttl = 1 << 16; // version = 1
        assert!(resp.edns0().is_err());
    }

    /// The DO bit and extended RCODE decode from their TTL positions.
    #[test]
    fn edns0_decodes_ttl_fields() {
        let mut resp = DnsMessage::new(1, vec![]);
        // ext-rcode = 5, version = 0, DO = 1, class = 1232.
        resp.additionals[0].ttl = (5 << 24) | (1 << 15);
        resp.additionals[0].record_class = 1232;
        let edns = resp.edns0().unwrap().unwrap();
        assert_eq!(edns.extended_rcode, 5);
        assert_eq!(edns.version, 0);
        assert!(edns.dnssec_ok);
        assert_eq!(edns.payload_size, 1232);
    }
}
