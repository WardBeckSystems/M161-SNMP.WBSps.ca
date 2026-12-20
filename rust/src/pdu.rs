// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! SNMP (Simple Network Management Protocol) messages: the PDU (Protocol Data Unit, RFC 3416), the community message
//! of v1 / v2c (RFC 1157, 1901) and the v3 message with its user-based security (RFC 3412, 3414; usm.rs does the keys,
//! the digest and the privacy).
//!
//! Why a separate file: the layout of the messages is one job, between BER (Basic Encoding Rules, ber.rs) and the session (client.rs) and
//! the agent (agent.rs). Both of those files use it.

use crate::ber::{self, Oid, Reader, Value, TAG_INTEGER, TAG_OCTET_STRING, TAG_OBJECT_IDENTIFIER, TAG_SEQUENCE};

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
/// `genErr`: any other fault.
pub const GENERAL_ERROR: i64 = 5;
/// notWritable: the answer to each SET.
pub const NOT_WRITABLE: i64 = 17;

/// One PDU: its tag, its request identifier, two numbers and the varbinds (variable bindings).
///
/// Why: each SNMP request and response is one PDU.
#[derive(Clone, Debug, PartialEq)]
pub struct Pdu {
    pub tag: u8,
    pub id: i32,
    /// The error-status (GETBULK (SNMP GetBulkRequest): non-repeaters).
    pub error_status: i64,
    /// The error-index (GETBULK: max-repetitions).
    pub error_index: i64,
    pub binds: Vec<(Oid, Value)>,
}

impl Pdu {
    /// Gives a PDU with both numbers 0. Why: most requests need no other numbers.
    pub fn new(tag: u8, id: i32, binds: Vec<(Oid, Value)>) -> Pdu {
        Pdu { tag, id, error_status: 0, error_index: 0, binds }
    }
    /// Writes the PDU as BER. Why: each message carries one PDU.
    pub fn encode(&self) -> Vec<u8> {
        let mut variable_bindings = Vec::new();
        for (object_identifier, value) in &self.binds {
            let mut one = Vec::new();
            ber::tlv(TAG_OBJECT_IDENTIFIER, &object_identifier.to_ber(), &mut one);
            value.encode(&mut one);
            ber::tlv(TAG_SEQUENCE, &one, &mut variable_bindings);
        }
        let mut body = Vec::new();
        ber::tlv(TAG_INTEGER, &ber::integer_bytes(self.id as i64), &mut body);
        ber::tlv(TAG_INTEGER, &ber::integer_bytes(self.error_status), &mut body);
        ber::tlv(TAG_INTEGER, &ber::integer_bytes(self.error_index), &mut body);
        ber::tlv(TAG_SEQUENCE, &variable_bindings, &mut body);
        let mut out = Vec::new();
        ber::tlv(self.tag, &body, &mut out);
        out
    }
    /// Reads a PDU from its tag and contents. Why: each message carries one PDU. Errors: a field that is not correct.
    pub fn decode(tag: u8, body: &[u8]) -> Result<Pdu, String> {
        let mut reader = Reader::new(body);
        let id = reader.integer()? as i32;
        let error_status = reader.integer()?;
        let error_index = reader.integer()?;
        let mut bindings_reader = Reader::new(reader.expect(TAG_SEQUENCE)?);
        let mut binds = Vec::new();
        while !bindings_reader.done() {
            let mut one = Reader::new(bindings_reader.expect(TAG_SEQUENCE)?);
            let object_identifier = Oid::from_ber(one.expect(TAG_OBJECT_IDENTIFIER)?)?;
            let (value_tag, value_contents, _) = one.tlv()?;
            binds.push((object_identifier, Value::decode(value_tag, value_contents)?));
        }
        Ok(Pdu { tag, id, error_status, error_index, binds })
    }
}

/// Writes a v1 (0) / v2c (1) message: version, community, PDU. Why: the receivers and the agent send it.
pub fn community_encode(version: i64, community: &[u8], pdu: &Pdu) -> Vec<u8> {
    let mut body = Vec::new();
    ber::tlv(TAG_INTEGER, &ber::integer_bytes(version), &mut body);
    ber::tlv(TAG_OCTET_STRING, community, &mut body);
    body.extend(pdu.encode());
    let mut out = Vec::new();
    ber::tlv(TAG_SEQUENCE, &body, &mut out);
    out
}

/// Gives the version of a message (0 v1, 1 v2c, 3 v3). Why: a reader can find the form of a message.
pub fn version_of(message: &[u8]) -> Result<i64, String> {
    let mut reader = Reader::new(Reader::new(message).expect(TAG_SEQUENCE)?);
    reader.integer()
}

/// Reads a v1 / v2c message: (version, community, PDU). Why: the agent reads requests and the receivers read replies.
pub fn community_decode(message: &[u8]) -> Result<(i64, Vec<u8>, Pdu), String> {
    let mut reader = Reader::new(Reader::new(message).expect(TAG_SEQUENCE)?);
    let version = reader.integer()?;
    let community = reader.expect(TAG_OCTET_STRING)?.to_vec();
    let (pdu_tag, body, _) = reader.tlv()?;
    Ok((version, community, Pdu::decode(pdu_tag, body)?))
}

// ---- v3 ----

// The msgFlags bits (RFC 3412).
/// The message is signed.
pub const FLAG_AUTHENTICATION: u8 = 1;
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
    pub authentication_parameters: Vec<u8>,
    pub privacy_parameters: Vec<u8>,
}

impl Usm {
    /// Gives its BER, and where the contents of the authentication parameters start in it. Why: the digest goes there.
    fn encode(&self) -> (Vec<u8>, usize) {
        let mut body = Vec::new();
        ber::tlv(TAG_OCTET_STRING, &self.engine_id, &mut body);
        ber::tlv(TAG_INTEGER, &ber::integer_bytes(self.boots), &mut body);
        ber::tlv(TAG_INTEGER, &ber::integer_bytes(self.time), &mut body);
        ber::tlv(TAG_OCTET_STRING, &self.user, &mut body);
        let authentication_tlv_at = body.len();
        ber::tlv(TAG_OCTET_STRING, &self.authentication_parameters, &mut body);
        let authentication_in_body = authentication_tlv_at + 2; // The tag and one length octet (12 or 0 bytes).
        ber::tlv(TAG_OCTET_STRING, &self.privacy_parameters, &mut body);
        let mut out = Vec::new();
        ber::tlv(TAG_SEQUENCE, &body, &mut out);
        let head = out.len() - body.len();
        (out, head + authentication_in_body)
    }
}

/// A v3 message laid out: its bytes and where the 12 authentication octets are. Why: usm.rs signs it after the layout.
pub struct V3Out {
    pub bytes: Vec<u8>,
    pub authentication_at: Option<usize>,
}

/// The msgData: a plaintext ScopedPDU, or the encrypted ScopedPDU (an OCTET STRING). Why: privacy changes the form.
pub enum Data<'a> {
    Plain(&'a [u8]),
    Encrypted(&'a [u8]),
}

/// Writes a ScopedPDU: the context engine, an empty context name and the PDU. Why: v3 sends each PDU in it.
pub fn scoped_pdu(context_engine: &[u8], pdu: &Pdu) -> Vec<u8> {
    let mut body = Vec::new();
    ber::tlv(TAG_OCTET_STRING, context_engine, &mut body);
    ber::tlv(TAG_OCTET_STRING, b"", &mut body);
    body.extend(pdu.encode());
    let mut out = Vec::new();
    ber::tlv(TAG_SEQUENCE, &body, &mut out);
    out
}

/// Writes a v3 message with the USM (User-based Security Model) parameters and the data. Why: each v3 request; the
/// reply size is at most 65507.
pub fn version_3_encode(message_id: i32, flags: u8, usm: &Usm, data: Data) -> V3Out {
    let mut global = Vec::new();
    ber::tlv(TAG_INTEGER, &ber::integer_bytes(message_id as i64), &mut global);
    ber::tlv(TAG_INTEGER, &ber::integer_bytes(65507), &mut global);
    ber::tlv(TAG_OCTET_STRING, &[flags], &mut global);
    ber::tlv(TAG_INTEGER, &ber::integer_bytes(3), &mut global);
    let (security, authentication_in_security) = usm.encode();
    let mut body = Vec::new();
    ber::tlv(TAG_INTEGER, &ber::integer_bytes(3), &mut body);
    ber::tlv(TAG_SEQUENCE, &global, &mut body);
    let security_head = body.len();
    ber::tlv(TAG_OCTET_STRING, &security, &mut body);
    let security_contents_at = security_head + (body.len() - security_head - security.len());
    match data {
        Data::Plain(scoped) => body.extend_from_slice(scoped),
        Data::Encrypted(encrypted) => ber::tlv(TAG_OCTET_STRING, encrypted, &mut body),
    }
    let mut out = Vec::new();
    ber::tlv(TAG_SEQUENCE, &body, &mut out);
    let head = out.len() - body.len();
    let authentication_at = (usm.authentication_parameters.len() == 12).then_some(head + security_contents_at + authentication_in_security);
    V3Out { bytes: out, authentication_at }
}

/// A v3 message read: its identifier, flags, USM parameters (and where its authentication octets are), and msgData.
///
/// Why: client.rs checks the digest and decrypts the data from it.
pub struct V3In<'a> {
    pub message_id: i32,
    pub flags: u8,
    pub usm: Usm,
    pub authentication_at: Option<usize>,
    pub data: Data<'a>,
}

/// Reads a v3 message. Why: each v3 reply. Errors: not v3, not the USM, or a field that is not correct.
pub fn version_3_decode(message: &[u8]) -> Result<V3In<'_>, String> {
    let mut outer = Reader::new(message);
    let (_, body, _) = outer.tlv()?;
    let body_at = message.len() - body.len();
    let mut reader = Reader::new(body);
    if reader.integer()? != 3 {
        return Err("not SNMPv3".into());
    }
    let mut global = Reader::new(reader.expect(TAG_SEQUENCE)?);
    let message_id = global.integer()? as i32;
    let _maximum_size = global.integer()?;
    let flags = *global.expect(TAG_OCTET_STRING)?.first().unwrap_or(&0);
    if global.integer()? != 3 {
        return Err("not the user-based security model".into());
    }
    let (_, security, security_span) = reader.tlv()?;
    let security_at = body_at + security_span.end - security.len();
    let mut security_reader = Reader::new(security);
    let (_, security_parameters, _) = security_reader.tlv()?;
    let security_parameters_at = security_at + security_reader.at - security_parameters.len();
    let mut parameters_reader = Reader::new(security_parameters);
    let engine_id = parameters_reader.expect(TAG_OCTET_STRING)?.to_vec();
    let boots = parameters_reader.integer()?;
    let time = parameters_reader.integer()?;
    let user = parameters_reader.expect(TAG_OCTET_STRING)?.to_vec();
    let (_, authentication, authentication_span) = parameters_reader.tlv()?;
    let authentication_at = (authentication.len() == 12).then_some(security_parameters_at + authentication_span.end - 12);
    let privacy_parameters = parameters_reader.expect(TAG_OCTET_STRING)?.to_vec();
    let (data_tag, data_contents, span) = reader.tlv()?;
    let data = if data_tag == TAG_OCTET_STRING { Data::Encrypted(data_contents) } else { Data::Plain(&body[span]) };
    let usm = Usm { engine_id, boots, time, user, authentication_parameters: authentication.to_vec(), privacy_parameters };
    Ok(V3In { message_id, flags, usm, authentication_at, data })
}

/// Reads a ScopedPDU (the plaintext, or the decrypted bytes): (context engine, PDU). Why: each v3 reply carries one.
pub fn scoped_decode(scoped: &[u8]) -> Result<(Vec<u8>, Pdu), String> {
    let mut reader = Reader::new(Reader::new(scoped).expect(TAG_SEQUENCE)?);
    let engine = reader.expect(TAG_OCTET_STRING)?.to_vec();
    let _context_name = reader.expect(TAG_OCTET_STRING)?;
    let (pdu_tag, body, _) = reader.tlv()?;
    Ok((engine, Pdu::decode(pdu_tag, body)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks a v2c message round trip.
    #[test]
    fn community_round_trip() {
        let request = Pdu::new(GETNEXT, 77, vec![("1.3.6.1.2.1.1".parse().unwrap(), Value::Null)]);
        let message = community_encode(1, b"public", &request);
        assert_eq!(version_of(&message).unwrap(), 1);
        let (version, community, decoded) = community_decode(&message).unwrap();
        assert_eq!((version, community.as_slice(), decoded), (1, &b"public"[..], request));
    }

    /// Checks that the v3 layout finds the authentication octets, and that the message reads back.
    #[test]
    fn version_3_authentication_octets_found() {
        let usm = Usm { engine_id: vec![0x80, 0, 0, 1], boots: 3, time: 1234, user: b"op".to_vec(), authentication_parameters: vec![0; 12], privacy_parameters: vec![] };
        let request = Pdu::new(GET, 5, vec![("1.3.6.1.2.1.1.5.0".parse().unwrap(), Value::Null)]);
        let scoped = scoped_pdu(&usm.engine_id, &request);
        let mut out = version_3_encode(9, FLAG_AUTHENTICATION | FLAG_REPORTABLE, &usm, Data::Plain(&scoped));
        let at = out.authentication_at.unwrap();
        out.bytes[at..at + 12].copy_from_slice(&[0xAB; 12]);
        let back = version_3_decode(&out.bytes).unwrap();
        assert_eq!(back.usm.authentication_parameters, vec![0xAB; 12]);
        assert_eq!(back.authentication_at, Some(at));
        assert_eq!((back.message_id, back.usm.boots, back.usm.time, back.usm.user.as_slice()), (9, 3, 1234, &b"op"[..]));
        let Data::Plain(scoped_back) = back.data else { panic!("plain") };
        assert_eq!(scoped_decode(scoped_back).unwrap().1, request);
    }
}
