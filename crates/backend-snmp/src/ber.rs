//! The small BER subset SNMPv2c needs. Only GetRequest and GetBulkRequest can
//! be encoded: there is deliberately no way to build a SetRequest.

pub type Oid = Vec<u32>;

const INTEGER: u8 = 0x02;
const OCTETS: u8 = 0x04;
const NULL: u8 = 0x05;
const OID: u8 = 0x06;
const SEQUENCE: u8 = 0x30;
const GET: u8 = 0xa0;
const RESPONSE: u8 = 0xa2;
const GET_BULK: u8 = 0xa5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Int(i64),
    /// Counter32, Gauge32, TimeTicks, Counter64.
    Uint(u64),
    Bytes(Vec<u8>),
    Oid(Oid),
    /// noSuchObject, noSuchInstance, endOfMibView, NULL.
    Absent,
    /// A type this backend has no use for (e.g. IpAddress).
    Other,
}

impl Value {
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Int(i) => u64::try_from(*i).ok(),
            Value::Uint(u) => Some(*u),
            _ => None,
        }
    }
    pub fn as_text(&self) -> Option<String> {
        match self {
            Value::Bytes(b) => Some(
                String::from_utf8_lossy(b)
                    .trim_matches(|c: char| c.is_whitespace() || c == '\0')
                    .to_string(),
            ),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Request {
    Get,
    Bulk { max_repetitions: u8 },
}

#[derive(Debug, PartialEq, Eq)]
pub struct Response {
    pub request_id: i32,
    pub error_status: i64,
    pub vars: Vec<(Oid, Value)>,
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = body.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let be = n.to_be_bytes();
        let skip = be.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (be.len() - skip) as u8);
        out.extend_from_slice(&be[skip..]);
    }
    out.extend_from_slice(body);
    out
}

fn int(v: i32) -> Vec<u8> {
    let be = v.to_be_bytes();
    // Drop redundant leading sign bytes.
    let mut i = 0;
    while i < 3 && ((be[i] == 0 && be[i + 1] < 0x80) || (be[i] == 0xff && be[i + 1] >= 0x80)) {
        i += 1;
    }
    tlv(INTEGER, &be[i..])
}

fn oid(o: &[u32]) -> Vec<u8> {
    let mut body = Vec::new();
    let mut arc = |v: u64| {
        let mut tmp = vec![(v & 0x7f) as u8];
        let mut v = v >> 7;
        while v > 0 {
            tmp.push((v & 0x7f) as u8 | 0x80);
            v >>= 7;
        }
        body.extend(tmp.iter().rev());
    };
    let (first, rest) = match o {
        [a, b, rest @ ..] => (u64::from(*a) * 40 + u64::from(*b), rest),
        _ => (0, &[][..]),
    };
    arc(first);
    for v in rest {
        arc(u64::from(*v));
    }
    tlv(OID, &body)
}

pub fn encode(community: &str, request_id: i32, req: Request, oids: &[Oid]) -> Vec<u8> {
    let vars: Vec<u8> = oids
        .iter()
        .flat_map(|o| tlv(SEQUENCE, &[oid(o), tlv(NULL, &[])].concat()))
        .collect();
    let (tag, a, b) = match req {
        Request::Get => (GET, 0, 0),
        Request::Bulk { max_repetitions } => (GET_BULK, 0, i32::from(max_repetitions)),
    };
    let pdu = tlv(
        tag,
        &[int(request_id), int(a), int(b), tlv(SEQUENCE, &vars)].concat(),
    );
    tlv(
        SEQUENCE,
        &[int(1), tlv(OCTETS, community.as_bytes()), pdu].concat(),
    )
}

/// Reader over untrusted bytes: every access is bounds-checked.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn next(&mut self) -> Option<(u8, &'a [u8])> {
        let (&tag, rest) = self.0.split_first()?;
        let (&l, mut rest) = rest.split_first()?;
        let mut len = usize::from(l);
        if l & 0x80 != 0 {
            let n = usize::from(l & 0x7f);
            if n == 0 || n > 4 || rest.len() < n {
                return None;
            }
            len = rest[..n]
                .iter()
                .fold(0, |acc, b| (acc << 8) | usize::from(*b));
            rest = &rest[n..];
        }
        if rest.len() < len {
            return None;
        }
        let (body, rest) = rest.split_at(len);
        self.0 = rest;
        Some((tag, body))
    }
    fn expect(&mut self, tag: u8) -> Option<&'a [u8]> {
        self.next().filter(|(t, _)| *t == tag).map(|(_, b)| b)
    }
}

fn dec_int(b: &[u8]) -> Option<i64> {
    if b.is_empty() || b.len() > 8 {
        return None;
    }
    let init = if b[0] & 0x80 != 0 { -1i64 } else { 0 };
    Some(b.iter().fold(init, |acc, x| (acc << 8) | i64::from(*x)))
}

fn dec_uint(b: &[u8]) -> Option<u64> {
    // Counter64 may carry a leading zero byte.
    let b = if b.len() == 9 && b[0] == 0 {
        &b[1..]
    } else {
        b
    };
    if b.is_empty() || b.len() > 8 {
        return None;
    }
    Some(b.iter().fold(0, |acc, x| (acc << 8) | u64::from(*x)))
}

fn dec_oid(b: &[u8]) -> Option<Oid> {
    let mut arcs = Vec::new();
    let mut v = 0u64;
    let mut open = false;
    for x in b {
        v = (v << 7) | u64::from(x & 0x7f);
        if v > u64::from(u32::MAX) {
            return None;
        }
        open = x & 0x80 != 0;
        if !open {
            arcs.push(v as u32);
            v = 0;
        }
    }
    if open || arcs.is_empty() {
        return None;
    }
    let first = arcs[0];
    let a = (first / 40).min(2);
    let mut out = vec![a, first - a * 40];
    out.extend_from_slice(&arcs[1..]);
    Some(out)
}

pub fn decode(packet: &[u8]) -> Option<Response> {
    let mut msg = Reader(Reader(packet).expect(SEQUENCE)?);
    if dec_int(msg.expect(INTEGER)?)? != 1 {
        return None;
    }
    msg.expect(OCTETS)?;
    let mut pdu = Reader(msg.expect(RESPONSE)?);
    let request_id = i32::try_from(dec_int(pdu.expect(INTEGER)?)?).ok()?;
    let error_status = dec_int(pdu.expect(INTEGER)?)?;
    pdu.expect(INTEGER)?;
    let mut list = Reader(pdu.expect(SEQUENCE)?);
    let mut vars = Vec::new();
    while !list.0.is_empty() {
        let mut vb = Reader(list.expect(SEQUENCE)?);
        let name = dec_oid(vb.expect(OID)?)?;
        let (tag, b) = vb.next()?;
        let value = match tag {
            INTEGER => Value::Int(dec_int(b)?),
            0x41..=0x43 | 0x46 => Value::Uint(dec_uint(b)?),
            OCTETS => Value::Bytes(b.to_vec()),
            OID => Value::Oid(dec_oid(b)?),
            NULL | 0x80..=0x82 => Value::Absent,
            _ => Value::Other,
        };
        vars.push((name, value));
    }
    Some(Response {
        request_id,
        error_status,
        vars,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(vars: &[(Oid, Vec<u8>)]) -> Vec<u8> {
        let list: Vec<u8> = vars
            .iter()
            .flat_map(|(o, v)| tlv(SEQUENCE, &[oid(o), v.clone()].concat()))
            .collect();
        let pdu = tlv(
            RESPONSE,
            &[int(-7), int(0), int(0), tlv(SEQUENCE, &list)].concat(),
        );
        tlv(SEQUENCE, &[int(1), tlv(OCTETS, b"c"), pdu].concat())
    }

    #[test]
    fn get_request_matches_a_known_packet() {
        // GetRequest sysDescr.0, community "public", request-id 1.
        let p = encode(
            "public",
            1,
            Request::Get,
            &[vec![1, 3, 6, 1, 2, 1, 1, 1, 0]],
        );
        let want: &[u8] = &[
            0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa0,
            0x19, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c,
            0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
        ];
        assert_eq!(p, want);
    }

    #[test]
    fn values_round_trip() {
        let big = vec![1, 3, 6, 1, 4, 1, 4294967295, 128, 0];
        let r = decode(&response(&[
            (big.clone(), int(-300)),
            (
                vec![1, 3, 1],
                tlv(0x46, &[0, 255, 255, 255, 255, 255, 255, 255, 255]),
            ),
            (vec![1, 3, 2], tlv(0x82, &[])),
            (vec![1, 3, 3], tlv(OCTETS, &[b'x'; 200])),
        ]))
        .unwrap();
        assert_eq!(r.request_id, -7);
        assert_eq!(r.vars[0], (big, Value::Int(-300)));
        assert_eq!(r.vars[1].1, Value::Uint(u64::MAX));
        assert_eq!(r.vars[2].1, Value::Absent);
        assert_eq!(r.vars[3].1.as_text().unwrap().len(), 200);
    }

    #[test]
    fn damaged_packets_are_refused_without_panicking() {
        let p = response(&[(vec![1, 3, 6, 1], tlv(OCTETS, b"hello"))]);
        for n in 0..p.len() {
            assert_eq!(decode(&p[..n]), None, "truncated at {n}");
        }
        for i in 0..p.len() {
            for b in [0x00, 0x7f, 0x80, 0x84, 0xff] {
                let mut q = p.clone();
                q[i] = b;
                let _ = decode(&q);
            }
        }
    }
}
