// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! SNMP messages: the PDU (RFC 3416), the community message of v1 / v2c (RFC 1157, 1901) and the v3 message with its
//! user-based security (RFC 3412, 3414; usm.rs does the keys, the digest and the privacy).
//!
//! Why a separate file: the layout of the messages is one job, between BER (ber.rs) and the session (client.rs) and
//! the agent (agent.rs). Both of those files use it.

use crate::ber::{self, Oid, Reader, Value, T_INT, T_OCTETS, T_OID, T_SEQ};

// The PDU tags (RFC 3416).
/// GetRequest: the value of each object named.
pub const GET: u8 = 0xa0;
/// GetNextRequest: the object after each one named.
pub const GETNEXT: u8 = 0xa1;
/// Response: the answer.
pub const RESPONSE: u8 = 0xa2;
/// SetRequest: write a value (this agent refuses it).
pub const SET: u8 = 0xa3;
/// GetBulkRequest: many objects after the one named (not in v1).
pub const GETBULK: u8 = 0xa5;
/// Report: a v3 engine tells what is wrong, or its id and time.
pub const REPORT: u8 = 0xa8;

// The error-status values (RFC 3416).
/// noError.
pub const NO_ERROR: i64 = 0;
/// tooBig: the answer does not fit in one message.
pub const TOO_BIG: i64 = 1;
/// noSuchName: the v1 answer for an object that is not there.
pub const NO_SUCH_NAME: i64 = 2;
/// genErr: any other fault.
pub const GEN_ERR: i64 = 5;
/// notWritable: the answer to each SET.
pub const NOT_WRITABLE: i64 = 17;

/// One PDU: its tag, its request id, two numbers and the varbinds.
///
/// Why: each SNMP request and response is one PDU.
#[derive(Clone, Debug, PartialEq)]
pub struct Pdu {
    pub tag: u8,
    pub id: i32,
    /// The error-status (GETBULK: non-repeaters).
    pub a: i64,
    /// The error-index (GETBULK: max-repetitions).
    pub b: i64,
    pub binds: Vec<(Oid, Value)>,
}

impl Pdu {
    /// Gives a PDU with both numbers 0. Why: most requests need no other numbers.
    pub fn new(tag: u8, id: i32, binds: Vec<(Oid, Value)>) -> Pdu {
        Pdu { tag, id, a: 0, b: 0, binds }
    }
    /// Writes the PDU as BER. Why: each message carries one PDU.
    pub fn encode(&self) -> Vec<u8> {
        let mut vb = Vec::new();
        for (o, v) in &self.binds {
            let mut one = Vec::new();
            ber::tlv(T_OID, &o.to_ber(), &mut one);
            v.encode(&mut one);
            ber::tlv(T_SEQ, &one, &mut vb);
        }
        let mut body = Vec::new();
        ber::tlv(T_INT, &ber::int_bytes(self.id as i64), &mut body);
        ber::tlv(T_INT, &ber::int_bytes(self.a), &mut body);
        ber::tlv(T_INT, &ber::int_bytes(self.b), &mut body);
        ber::tlv(T_SEQ, &vb, &mut body);
        let mut out = Vec::new();
        ber::tlv(self.tag, &body, &mut out);
        out
    }
    /// Reads a PDU from its tag and contents. Why: each message carries one PDU. Errors: a field that is not correct.
    pub fn decode(tag: u8, body: &[u8]) -> Result<Pdu, String> {
        let mut r = Reader::new(body);
        let id = r.int()? as i32;
        let a = r.int()?;
        let b = r.int()?;
        let mut vr = Reader::new(r.expect(T_SEQ)?);
        let mut binds = Vec::new();
        while !vr.done() {
            let mut one = Reader::new(vr.expect(T_SEQ)?);
            let o = Oid::from_ber(one.expect(T_OID)?)?;
            let (t, v, _) = one.tlv()?;
            binds.push((o, Value::decode(t, v)?));
        }
        Ok(Pdu { tag, id, a, b, binds })
    }
}

/// Writes a v1 (0) / v2c (1) message: version, community, PDU. Why: the receivers and the agent send it.
pub fn community_encode(version: i64, community: &[u8], pdu: &Pdu) -> Vec<u8> {
    let mut body = Vec::new();
    ber::tlv(T_INT, &ber::int_bytes(version), &mut body);
    ber::tlv(T_OCTETS, community, &mut body);
    body.extend(pdu.encode());
    let mut out = Vec::new();
    ber::tlv(T_SEQ, &body, &mut out);
    out
}

/// Gives the version of a message (0 v1, 1 v2c, 3 v3). Why: a reader can find the form of a message.
pub fn version_of(msg: &[u8]) -> Result<i64, String> {
    let mut r = Reader::new(Reader::new(msg).expect(T_SEQ)?);
    r.int()
}

/// Reads a v1 / v2c message: (version, community, PDU). Why: the agent reads requests and the receivers read replies.
pub fn community_decode(msg: &[u8]) -> Result<(i64, Vec<u8>, Pdu), String> {
    let mut r = Reader::new(Reader::new(msg).expect(T_SEQ)?);
    let v = r.int()?;
    let c = r.expect(T_OCTETS)?.to_vec();
    let (t, body, _) = r.tlv()?;
    Ok((v, c, Pdu::decode(t, body)?))
}

// ---- v3 ----

// The msgFlags bits (RFC 3412).
/// The message is signed.
pub const FLAG_AUTH: u8 = 1;
/// The scoped PDU is encrypted.
pub const FLAG_PRIV: u8 = 2;
/// The other side can answer with a Report.
pub const FLAG_REPORTABLE: u8 = 4;

/// The UsmSecurityParameters (RFC 3414 §2.4). Why: each v3 message carries them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Usm {
    pub engine_id: Vec<u8>,
    pub boots: i64,
    pub time: i64,
    pub user: Vec<u8>,
    pub auth: Vec<u8>,
    pub privp: Vec<u8>,
}

impl Usm {
    /// Gives its BER, and where the contents of the auth parameters start in it. Why: the digest goes there.
    fn encode(&self) -> (Vec<u8>, usize) {
        let mut body = Vec::new();
        ber::tlv(T_OCTETS, &self.engine_id, &mut body);
        ber::tlv(T_INT, &ber::int_bytes(self.boots), &mut body);
        ber::tlv(T_INT, &ber::int_bytes(self.time), &mut body);
        ber::tlv(T_OCTETS, &self.user, &mut body);
        let auth_tlv_at = body.len();
        ber::tlv(T_OCTETS, &self.auth, &mut body);
        let auth_in_body = auth_tlv_at + 2; // The tag and one length octet (12 or 0 bytes).
        ber::tlv(T_OCTETS, &self.privp, &mut body);
        let mut out = Vec::new();
        ber::tlv(T_SEQ, &body, &mut out);
        let head = out.len() - body.len();
        (out, head + auth_in_body)
    }
}

/// A v3 message laid out: its bytes and where the 12 auth octets are. Why: usm.rs signs it after the layout.
pub struct V3Out {
    pub bytes: Vec<u8>,
    pub auth_at: Option<usize>,
}

/// The msgData: a plaintext ScopedPDU, or the encrypted ScopedPDU (an OCTET STRING). Why: privacy changes the form.
pub enum Data<'a> {
    Plain(&'a [u8]),
    Encrypted(&'a [u8]),
}

/// Writes a ScopedPDU: the context engine, an empty context name and the PDU. Why: v3 sends each PDU in it.
pub fn scoped_pdu(context_engine: &[u8], pdu: &Pdu) -> Vec<u8> {
    let mut body = Vec::new();
    ber::tlv(T_OCTETS, context_engine, &mut body);
    ber::tlv(T_OCTETS, b"", &mut body);
    body.extend(pdu.encode());
    let mut out = Vec::new();
    ber::tlv(T_SEQ, &body, &mut out);
    out
}

/// Writes a v3 message with the USM parameters and the data. Why: each v3 request; the reply size is max. 65507.
pub fn v3_encode(msg_id: i32, flags: u8, usm: &Usm, data: Data) -> V3Out {
    let mut global = Vec::new();
    ber::tlv(T_INT, &ber::int_bytes(msg_id as i64), &mut global);
    ber::tlv(T_INT, &ber::int_bytes(65507), &mut global);
    ber::tlv(T_OCTETS, &[flags], &mut global);
    ber::tlv(T_INT, &ber::int_bytes(3), &mut global);
    let (sec, auth_in_sec) = usm.encode();
    let mut body = Vec::new();
    ber::tlv(T_INT, &ber::int_bytes(3), &mut body);
    ber::tlv(T_SEQ, &global, &mut body);
    let sec_head = body.len();
    ber::tlv(T_OCTETS, &sec, &mut body);
    let sec_contents_at = sec_head + (body.len() - sec_head - sec.len());
    match data {
        Data::Plain(b) => body.extend_from_slice(b),
        Data::Encrypted(b) => ber::tlv(T_OCTETS, b, &mut body),
    }
    let mut out = Vec::new();
    ber::tlv(T_SEQ, &body, &mut out);
    let head = out.len() - body.len();
    let auth_at = (usm.auth.len() == 12).then_some(head + sec_contents_at + auth_in_sec);
    V3Out { bytes: out, auth_at }
}

/// A v3 message read: its id, flags, USM parameters (and where its auth octets are), and msgData.
///
/// Why: client.rs checks the digest and decrypts the data from it.
pub struct V3In<'a> {
    pub msg_id: i32,
    pub flags: u8,
    pub usm: Usm,
    pub auth_at: Option<usize>,
    pub data: Data<'a>,
}

/// Reads a v3 message. Why: each v3 reply. Errors: not v3, not the USM, or a field that is not correct.
pub fn v3_decode(msg: &[u8]) -> Result<V3In<'_>, String> {
    let mut outer = Reader::new(msg);
    let (_, body, _) = outer.tlv()?;
    let body_at = msg.len() - body.len();
    let mut r = Reader::new(body);
    if r.int()? != 3 {
        return Err("not SNMPv3".into());
    }
    let mut g = Reader::new(r.expect(T_SEQ)?);
    let msg_id = g.int()? as i32;
    let _max = g.int()?;
    let flags = *g.expect(T_OCTETS)?.first().unwrap_or(&0);
    if g.int()? != 3 {
        return Err("not the user-based security model".into());
    }
    let (_, sec, sec_span) = r.tlv()?;
    let sec_at = body_at + sec_span.end - sec.len();
    let mut sr = Reader::new(sec);
    let (_, sp, _) = sr.tlv()?;
    let sp_at = sec_at + sr.at - sp.len();
    let mut s = Reader::new(sp);
    let engine_id = s.expect(T_OCTETS)?.to_vec();
    let boots = s.int()?;
    let time = s.int()?;
    let user = s.expect(T_OCTETS)?.to_vec();
    let (_, auth, auth_span) = s.tlv()?;
    let auth_at = (auth.len() == 12).then_some(sp_at + auth_span.end - 12);
    let privp = s.expect(T_OCTETS)?.to_vec();
    let (t, d, span) = r.tlv()?;
    let data = if t == T_OCTETS { Data::Encrypted(d) } else { Data::Plain(&body[span]) };
    Ok(V3In { msg_id, flags, usm: Usm { engine_id, boots, time, user, auth: auth.to_vec(), privp }, auth_at, data })
}

/// Reads a ScopedPDU (the plaintext, or the decrypted bytes): (context engine, PDU). Why: each v3 reply carries one.
pub fn scoped_decode(b: &[u8]) -> Result<(Vec<u8>, Pdu), String> {
    let mut r = Reader::new(Reader::new(b).expect(T_SEQ)?);
    let engine = r.expect(T_OCTETS)?.to_vec();
    let _ctx = r.expect(T_OCTETS)?;
    let (t, body, _) = r.tlv()?;
    Ok((engine, Pdu::decode(t, body)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks a v2c message round trip.
    #[test]
    fn community_round_trip() {
        let p = Pdu::new(GETNEXT, 77, vec![("1.3.6.1.2.1.1".parse().unwrap(), Value::Null)]);
        let m = community_encode(1, b"public", &p);
        assert_eq!(version_of(&m).unwrap(), 1);
        let (v, c, q) = community_decode(&m).unwrap();
        assert_eq!((v, c.as_slice(), q), (1, &b"public"[..], p));
    }

    /// Checks that the v3 layout finds the auth octets, and that the message reads back.
    #[test]
    fn v3_auth_octets_found() {
        let usm = Usm { engine_id: vec![0x80, 0, 0, 1], boots: 3, time: 1234, user: b"op".to_vec(), auth: vec![0; 12], privp: vec![] };
        let p = Pdu::new(GET, 5, vec![("1.3.6.1.2.1.1.5.0".parse().unwrap(), Value::Null)]);
        let sp = scoped_pdu(&usm.engine_id, &p);
        let mut out = v3_encode(9, FLAG_AUTH | FLAG_REPORTABLE, &usm, Data::Plain(&sp));
        let at = out.auth_at.unwrap();
        out.bytes[at..at + 12].copy_from_slice(&[0xAB; 12]);
        let back = v3_decode(&out.bytes).unwrap();
        assert_eq!(back.usm.auth, vec![0xAB; 12]);
        assert_eq!(back.auth_at, Some(at));
        assert_eq!((back.msg_id, back.usm.boots, back.usm.time, back.usm.user.as_slice()), (9, 3, 1234, &b"op"[..]));
        let Data::Plain(d) = back.data else { panic!("plain") };
        assert_eq!(scoped_decode(d).unwrap().1, p);
    }
}
