//! Minimal DNS wire format: query building, response building (used by the
//! fake test server and the demo example) and response parsing with name
//! compression.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_OPT: u16 = 41;
pub const CLASS_IN: u16 = 1;

pub const FLAG_QR: u16 = 0x8000;
pub const FLAG_TC: u16 = 0x0200;
pub const FLAG_RD: u16 = 0x0100;
pub const FLAG_RA: u16 = 0x0080;
pub const FLAG_AD: u16 = 0x0020;

/// DNS response code (low 4 bits of the flags word).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rcode {
    NoError,
    FormErr,
    ServFail,
    NxDomain,
    NotImp,
    Refused,
    Other(u8),
}

impl Rcode {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Rcode::NoError,
            1 => Rcode::FormErr,
            2 => Rcode::ServFail,
            3 => Rcode::NxDomain,
            4 => Rcode::NotImp,
            5 => Rcode::Refused,
            n => Rcode::Other(n),
        }
    }
    pub fn to_u8(self) -> u8 {
        match self {
            Rcode::NoError => 0,
            Rcode::FormErr => 1,
            Rcode::ServFail => 2,
            Rcode::NxDomain => 3,
            Rcode::NotImp => 4,
            Rcode::Refused => 5,
            Rcode::Other(n) => n & 0x0f,
        }
    }
}

impl fmt::Display for Rcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Rcode::NoError => write!(f, "NOERROR"),
            Rcode::FormErr => write!(f, "FORMERR"),
            Rcode::ServFail => write!(f, "SERVFAIL"),
            Rcode::NxDomain => write!(f, "NXDOMAIN"),
            Rcode::NotImp => write!(f, "NOTIMP"),
            Rcode::Refused => write!(f, "REFUSED"),
            Rcode::Other(n) => write!(f, "RCODE{n}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketError {
    Truncated,
    BadLabel(String),
    NameTooLong,
    PointerLoop,
    BadPointer,
}

impl fmt::Display for PacketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PacketError::Truncated => write!(f, "packet is truncated"),
            PacketError::BadLabel(l) => write!(f, "invalid label {l:?}"),
            PacketError::NameTooLong => write!(f, "name longer than 255 bytes"),
            PacketError::PointerLoop => write!(f, "compression pointer loop"),
            PacketError::BadPointer => write!(f, "compression pointer out of range"),
        }
    }
}

impl std::error::Error for PacketError {}

#[derive(Debug, Clone, PartialEq)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Cname(String),
    Other(Vec<u8>),
}

impl RData {
    fn rtype(&self) -> u16 {
        match self {
            RData::A(_) => TYPE_A,
            RData::Aaaa(_) => TYPE_AAAA,
            RData::Cname(_) => TYPE_CNAME,
            RData::Other(_) => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub data: RData,
}

#[derive(Debug, Clone)]
pub struct Message {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

impl Message {
    pub fn rcode(&self) -> Rcode {
        Rcode::from_u8((self.flags & 0x000f) as u8)
    }
    pub fn is_response(&self) -> bool {
        self.flags & FLAG_QR != 0
    }
    pub fn authenticated(&self) -> bool {
        self.flags & FLAG_AD != 0
    }
    pub fn truncated(&self) -> bool {
        self.flags & FLAG_TC != 0
    }
    /// All A/AAAA addresses in the answer section.
    pub fn addresses(&self) -> Vec<IpAddr> {
        self.answers
            .iter()
            .filter_map(|r| match r.data {
                RData::A(a) => Some(IpAddr::V4(a)),
                RData::Aaaa(a) => Some(IpAddr::V6(a)),
                _ => None,
            })
            .collect()
    }
}

fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// Encode a domain name as uncompressed labels.
pub fn encode_name(out: &mut Vec<u8>, name: &str) -> Result<(), PacketError> {
    let name = name.trim_end_matches('.');
    if name.is_empty() {
        out.push(0);
        return Ok(());
    }
    let mut total = 1;
    for label in name.split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            return Err(PacketError::BadLabel(label.to_string()));
        }
        total += b.len() + 1;
        if total > 255 {
            return Err(PacketError::NameTooLong);
        }
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    out.push(0);
    Ok(())
}

/// Build a recursive query. The AD bit asks the resolver to report whether it
/// validated the answer with DNSSEC (RFC 6840 §5.7). An EDNS0 OPT record
/// advertises a 1232-byte UDP buffer.
pub fn build_query(id: u16, name: &str, qtype: u16, ad: bool) -> Result<Vec<u8>, PacketError> {
    let mut out = Vec::with_capacity(64);
    let mut flags = FLAG_RD;
    if ad {
        flags |= FLAG_AD;
    }
    for v in [id, flags, 1, 0, 0, 1] {
        push_u16(&mut out, v);
    }
    encode_name(&mut out, name)?;
    push_u16(&mut out, qtype);
    push_u16(&mut out, CLASS_IN);
    // EDNS0 OPT pseudo-record: root name, type, UDP size, ext-rcode/flags, rdlen.
    out.push(0);
    push_u16(&mut out, TYPE_OPT);
    push_u16(&mut out, 1232);
    out.extend_from_slice(&0u32.to_be_bytes());
    push_u16(&mut out, 0);
    Ok(out)
}

/// Build a response to `query`. Answer owner names are written as a
/// compression pointer to the question name (offset 12).
pub fn build_response(query: &Message, rcode: Rcode, answers: &[RData], ttl: u32, ad: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    let mut flags = FLAG_QR | FLAG_RA | (query.flags & FLAG_RD) | rcode.to_u8() as u16;
    if ad {
        flags |= FLAG_AD;
    }
    let qd = query.questions.len().min(1) as u16;
    for v in [query.id, flags, qd, answers.len() as u16, 0, 0] {
        push_u16(&mut out, v);
    }
    if let Some(q) = query.questions.first() {
        // Names in a parsed query are already valid.
        let _ = encode_name(&mut out, &q.name);
        push_u16(&mut out, q.qtype);
        push_u16(&mut out, q.qclass);
    }
    for a in answers {
        push_u16(&mut out, 0xC00C);
        push_u16(&mut out, a.rtype());
        push_u16(&mut out, CLASS_IN);
        out.extend_from_slice(&ttl.to_be_bytes());
        let mut rd = Vec::new();
        match a {
            RData::A(ip) => rd.extend_from_slice(&ip.octets()),
            RData::Aaaa(ip) => rd.extend_from_slice(&ip.octets()),
            RData::Cname(n) => {
                let _ = encode_name(&mut rd, n);
            }
            RData::Other(b) => rd.extend_from_slice(b),
        }
        push_u16(&mut out, rd.len() as u16);
        out.extend_from_slice(&rd);
    }
    out
}

fn get_u16(buf: &[u8], pos: usize) -> Result<u16, PacketError> {
    buf.get(pos..pos + 2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
        .ok_or(PacketError::Truncated)
}

fn get_u32(buf: &[u8], pos: usize) -> Result<u32, PacketError> {
    buf.get(pos..pos + 4)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or(PacketError::Truncated)
}

/// Read a possibly compressed name starting at `start`. Returns the name and
/// the offset just after the name in the original position.
pub fn read_name(buf: &[u8], start: usize) -> Result<(String, usize), PacketError> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut resume: Option<usize> = None;
    let mut jumps = 0;
    let mut total = 1;
    loop {
        let len = *buf.get(pos).ok_or(PacketError::Truncated)? as usize;
        match len & 0xC0 {
            0x00 => {
                if len == 0 {
                    pos += 1;
                    break;
                }
                let label = buf.get(pos + 1..pos + 1 + len).ok_or(PacketError::Truncated)?;
                total += len + 1;
                if total > 255 {
                    return Err(PacketError::NameTooLong);
                }
                labels.push(String::from_utf8_lossy(label).into_owned());
                pos += 1 + len;
            }
            0xC0 => {
                let lo = *buf.get(pos + 1).ok_or(PacketError::Truncated)? as usize;
                let target = ((len & 0x3F) << 8) | lo;
                if resume.is_none() {
                    resume = Some(pos + 2);
                }
                jumps += 1;
                if jumps > 32 {
                    return Err(PacketError::PointerLoop);
                }
                if target >= buf.len() {
                    return Err(PacketError::BadPointer);
                }
                pos = target;
            }
            _ => return Err(PacketError::BadLabel(format!("label type 0x{len:02x}"))),
        }
    }
    Ok((labels.join("."), resume.unwrap_or(pos)))
}

fn read_record(buf: &[u8], pos: usize) -> Result<(Record, usize), PacketError> {
    let (name, p) = read_name(buf, pos)?;
    let rtype = get_u16(buf, p)?;
    let class = get_u16(buf, p + 2)?;
    let ttl = get_u32(buf, p + 4)?;
    let rdlen = get_u16(buf, p + 8)? as usize;
    let start = p + 10;
    let rdata = buf.get(start..start + rdlen).ok_or(PacketError::Truncated)?;
    let data = match (rtype, rdlen) {
        (TYPE_A, 4) => RData::A(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3])),
        (TYPE_AAAA, 16) => {
            let mut o = [0u8; 16];
            o.copy_from_slice(rdata);
            RData::Aaaa(Ipv6Addr::from(o))
        }
        (TYPE_CNAME, _) => RData::Cname(read_name(buf, start)?.0),
        _ => RData::Other(rdata.to_vec()),
    };
    Ok((Record { name, rtype, class, ttl, data }, start + rdlen))
}

/// Parse a full DNS message.
pub fn parse(buf: &[u8]) -> Result<Message, PacketError> {
    if buf.len() < 12 {
        return Err(PacketError::Truncated);
    }
    let id = get_u16(buf, 0)?;
    let flags = get_u16(buf, 2)?;
    let counts = [get_u16(buf, 4)?, get_u16(buf, 6)?, get_u16(buf, 8)?, get_u16(buf, 10)?];
    let mut pos = 12;
    let mut questions = Vec::new();
    for _ in 0..counts[0] {
        let (name, p) = read_name(buf, pos)?;
        questions.push(Question { name, qtype: get_u16(buf, p)?, qclass: get_u16(buf, p + 2)? });
        pos = p + 4;
    }
    let mut sections: [Vec<Record>; 3] = Default::default();
    for (i, sec) in sections.iter_mut().enumerate() {
        for _ in 0..counts[i + 1] {
            let (r, p) = read_record(buf, pos)?;
            sec.push(r);
            pos = p;
        }
    }
    let [answers, authority, additional] = sections;
    Ok(Message { id, flags, questions, answers, authority, additional })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_roundtrip() {
        let q = build_query(0xBEEF, "www.Example.com.", TYPE_AAAA, true).unwrap();
        let m = parse(&q).unwrap();
        assert_eq!(m.id, 0xBEEF);
        assert!(!m.is_response());
        assert!(m.authenticated());
        assert_eq!(m.questions[0].name, "www.Example.com");
        assert_eq!(m.questions[0].qtype, TYPE_AAAA);
        assert_eq!(m.additional.len(), 1);
        assert_eq!(m.additional[0].rtype, TYPE_OPT);
    }

    #[test]
    fn rejects_bad_names() {
        let long = "a".repeat(64);
        assert!(matches!(build_query(1, &long, TYPE_A, false), Err(PacketError::BadLabel(_))));
        assert!(build_query(1, "a..b", TYPE_A, false).is_err());
        let huge = vec!["abcdefghij"; 30].join(".");
        assert_eq!(build_query(1, &huge, TYPE_A, false), Err(PacketError::NameTooLong));
    }

    #[test]
    fn response_with_compression() {
        let q = parse(&build_query(7, "example.org", TYPE_A, false).unwrap()).unwrap();
        let r = build_response(
            &q,
            Rcode::NoError,
            &[RData::Cname("cdn.example.net".into()), RData::A(Ipv4Addr::new(192, 0, 2, 9))],
            300,
            true,
        );
        let m = parse(&r).unwrap();
        assert!(m.is_response() && m.authenticated());
        assert_eq!(m.rcode(), Rcode::NoError);
        assert_eq!(m.answers[0].name, "example.org");
        assert_eq!(m.answers[0].data, RData::Cname("cdn.example.net".into()));
        assert_eq!(m.answers[1].ttl, 300);
        assert_eq!(m.addresses(), vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))]);
    }

    #[test]
    fn hand_made_pointer_into_middle_of_name() {
        // Header: 1 question, 1 answer.
        let mut p = vec![0, 1, 0x81, 0x83, 0, 1, 0, 1, 0, 0, 0, 0];
        encode_name(&mut p, "www.example.com").unwrap(); // starts at 12
        p.extend_from_slice(&[0, 1, 0, 1]);
        // Answer owner: "mail" + pointer to "example.com" (offset 12 + 4 = 16).
        p.extend_from_slice(&[4, b'm', b'a', b'i', b'l', 0xC0, 16]);
        p.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 1]);
        let m = parse(&p).unwrap();
        assert_eq!(m.rcode(), Rcode::NxDomain);
        assert_eq!(m.answers[0].name, "mail.example.com");
        assert_eq!(m.answers[0].data, RData::A(Ipv4Addr::new(10, 0, 0, 1)));
    }

    #[test]
    fn pointer_loop_and_truncation() {
        let mut p = vec![0, 1, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        p.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]); // points at itself
        assert_eq!(parse(&p).unwrap_err(), PacketError::PointerLoop);
        let q = build_query(9, "example.com", TYPE_A, false).unwrap();
        assert_eq!(parse(&q[..q.len() - 3]).unwrap_err(), PacketError::Truncated);
        assert_eq!(parse(&[0, 1, 2]).unwrap_err(), PacketError::Truncated);
    }

    #[test]
    fn rcode_mapping() {
        for v in 0..16u8 {
            assert_eq!(Rcode::from_u8(v).to_u8(), v);
        }
        assert_eq!(Rcode::from_u8(3).to_string(), "NXDOMAIN");
        assert_eq!(Rcode::from_u8(9).to_string(), "RCODE9");
    }
}
