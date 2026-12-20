// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! BER (Basic Encoding Rules, X.690) for SNMP (Simple Network Management Protocol): the OID (Object Identifier: arcs,
//! text, contents octets, SNMP arc order) and the values that a varbind (variable binding) carries.
//! The OID grammar follows LikeDotAudio/APK.plugin.protocol.SNMP (`oid.rs`), the starting point of this module.
//!
//! Why a separate file: the basic encoding is one job, below the messages (pdu.rs). Each other file of the crate uses
//! `Oid` and `Value`.

use std::cmp::Ordering;
use std::fmt;

/// An OBJECT IDENTIFIER: its arcs. The order is the SNMP order (arc by arc, .9 before .10, a prefix first).
///
/// Why: GETNEXT (SNMP GetNextRequest) and the tree (a BTreeMap) need the SNMP order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Oid(pub Vec<u32>);

impl Oid {
    /// True when `prefix` is a prefix of this OID. Why: a walk stops when an OID leaves the root.
    pub fn starts_with(&self, prefix: &Oid) -> bool {
        self.0.starts_with(&prefix.0)
    }
    /// Gives this OID with `arcs` added. Why: the tree builds each OID under the root.
    pub fn child(&self, arcs: &[u32]) -> Oid {
        let mut child_arcs = self.0.clone();
        child_arcs.extend_from_slice(arcs);
        Oid(child_arcs)
    }
    /// Gives the X.690 §8.19 contents octets (the first two arcs in one subidentifier). Why: each varbind sends its OID so.
    pub fn to_ber(&self) -> Vec<u8> {
        let arcs = &self.0;
        let mut out = Vec::new();
        let (first, rest) = match arcs.len() {
            0 => (0u64, &arcs[..]),
            1 => (arcs[0] as u64 * 40, &arcs[1..]),
            _ => (arcs[0] as u64 * 40 + arcs[1] as u64, &arcs[2..]),
        };
        base128(first, &mut out);
        for &arc in rest {
            base128(arc as u64, &mut out);
        }
        out
    }
    /// Reads the contents octets of an OID. Why: each reply carries OIDs. Errors: a subidentifier too large, or cut.
    pub fn from_ber(contents: &[u8]) -> Result<Oid, String> {
        let mut subidentifiers = Vec::new();
        let mut current: u64 = 0;
        for (octet_index, &octet) in contents.iter().enumerate() {
            current = (current << 7) | (octet & 0x7f) as u64;
            if current > u32::MAX as u64 * 40 + 39 {
                return Err("OID subidentifier too large".into());
            }
            if octet & 0x80 == 0 {
                subidentifiers.push(current);
                current = 0;
            } else if octet_index == contents.len() - 1 {
                return Err("OID ends inside a subidentifier".into());
            }
        }
        let mut arcs = Vec::with_capacity(subidentifiers.len() + 1);
        if let Some(&first) = subidentifiers.first() {
            let (first_arc, second_arc) = if first < 40 { (0, first) } else if first < 80 { (1, first - 40) } else { (2, first - 80) };
            arcs.push(first_arc as u32);
            arcs.push(u32::try_from(second_arc).map_err(|_| "OID arc too large")?);
            for &subidentifier in &subidentifiers[1..] {
                arcs.push(u32::try_from(subidentifier).map_err(|_| "OID arc too large")?);
            }
        }
        Ok(Oid(arcs))
    }
}

/// Writes `number` in base 128, the high bit set on each octet but the last. Why: X.690 subidentifiers use this form.
fn base128(mut number: u64, out: &mut Vec<u8>) {
    let mut digits = [0u8; 10];
    let mut digit_count = 0;
    loop {
        digits[digit_count] = (number & 0x7f) as u8;
        digit_count += 1;
        number >>= 7;
        if number == 0 {
            break;
        }
    }
    for digit_index in (0..digit_count).rev() {
        out.push(digits[digit_index] | if digit_index > 0 { 0x80 } else { 0 });
    }
}

/// Arc by arc. Why: this is the SNMP order.
impl Ord for Oid {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.cmp(&other.0)
    }
}
/// The same as `Ord`. Why: Rust needs both.
impl PartialOrd for Oid {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
/// The arcs with dots ("1.3.6.1"). Why: the API (Application Programming Interface) and the log show OIDs so.
impl fmt::Display for Oid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let arc_texts: Vec<String> = self.0.iter().map(|arc| arc.to_string()).collect();
        formatter.write_str(&arc_texts.join("."))
    }
}
/// Reads an OID from text. Why: the API (`from=`), WBS_SNMP_ROOT and the tests give OIDs as text.
impl std::str::FromStr for Oid {
    type Err = String;
    /// Reads "1.3.6.1" or ".1.3.6.1" (a dot at the start or at the end is permitted). "" or "." is the root.
    fn from_str(text: &str) -> Result<Oid, String> {
        let trimmed = text.trim().trim_matches('.');
        if trimmed.is_empty() {
            return Ok(Oid(Vec::new()));
        }
        trimmed.split('.').map(|arc| arc.parse::<u32>().map_err(|_| format!("OID {text:?}: arc {arc:?} is not a decimal number"))).collect::<Result<_, _>>().map(Oid)
    }
}

// ---- values ----

// The BER tags of the SNMP value types (RFC 2578, RFC 3416).
/// INTEGER.
pub const TAG_INTEGER: u8 = 0x02;
/// OCTET STRING.
pub const TAG_OCTET_STRING: u8 = 0x04;
/// NULL: no value (a request).
pub const TAG_NULL: u8 = 0x05;
/// OBJECT IDENTIFIER.
pub const TAG_OBJECT_IDENTIFIER: u8 = 0x06;
/// SEQUENCE.
pub const TAG_SEQUENCE: u8 = 0x30;
/// IpAddress.
pub const TAG_IP_ADDRESS: u8 = 0x40;
/// Counter32.
pub const TAG_COUNTER32: u8 = 0x41;
/// Gauge32 (also Unsigned32).
pub const TAG_GAUGE32: u8 = 0x42;
/// TimeTicks: hundredths of a second.
pub const TAG_TIME_TICKS: u8 = 0x43;
/// Opaque.
pub const TAG_OPAQUE: u8 = 0x44;
/// Counter64 (not in v1).
pub const TAG_COUNTER64: u8 = 0x46;
/// noSuchObject: the agent does not know the object.
pub const TAG_NO_SUCH_OBJECT: u8 = 0x80;
/// noSuchInstance: the object has no such instance.
pub const TAG_NO_SUCH_INSTANCE: u8 = 0x81;
/// endOfMibView: nothing comes after.
pub const TAG_END_OF_MIB_VIEW: u8 = 0x82;

/// The value of a varbind. Why: the receivers read these values and the agent sends them.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Int(i64),
    Str(Vec<u8>),
    Null,
    Oid(Oid),
    Ip([u8; 4]),
    Counter32(u32),
    Gauge32(u32),
    Ticks(u32),
    Opaque(Vec<u8>),
    Counter64(u64),
    NoSuchObject,
    NoSuchInstance,
    EndOfMib,
}

impl Value {
    /// Gives an OCTET STRING of the text. Why: most values of the tree are text.
    pub fn text(text: impl AsRef<str>) -> Value {
        Value::Str(text.as_ref().as_bytes().to_vec())
    }
    /// Gives the name of the type, as a MIB (Management Information Base) writes it. Why: the face shows the type of each row.
    pub fn kind(&self) -> &'static str {
        match self {
            Value::Int(_) => "INTEGER",
            Value::Str(_) => "OCTET STRING",
            Value::Null => "NULL",
            Value::Oid(_) => "OBJECT IDENTIFIER",
            Value::Ip(_) => "IpAddress",
            Value::Counter32(_) => "Counter32",
            Value::Gauge32(_) => "Gauge32",
            Value::Ticks(_) => "TimeTicks",
            Value::Opaque(_) => "Opaque",
            Value::Counter64(_) => "Counter64",
            Value::NoSuchObject => "noSuchObject",
            Value::NoSuchInstance => "noSuchInstance",
            Value::EndOfMib => "endOfMibView",
        }
    }
    /// Gives the value as a person reads it: text as text (hexadecimal when it is not printable), ticks as `d hh:mm:ss`.
    ///
    /// Why: the face shows each row so, and the walk reads sysName with it.
    pub fn show(&self) -> String {
        match self {
            Value::Int(integer) => integer.to_string(),
            Value::Str(octets) | Value::Opaque(octets) => {
                match std::str::from_utf8(octets) {
                    Ok(text) if text.chars().all(|character| !character.is_control() || character == '\n' || character == '\r' || character == '\t') => text.to_string(),
                    _ => octets.iter().map(|octet| format!("{octet:02X}")).collect::<Vec<_>>().join(" "),
                }
            }
            Value::Null => String::new(),
            Value::Oid(object_identifier) => object_identifier.to_string(),
            Value::Ip(address) => format!("{}.{}.{}.{}", address[0], address[1], address[2], address[3]),
            Value::Counter32(number) | Value::Gauge32(number) => number.to_string(),
            Value::Ticks(ticks) => {
                let seconds = ticks / 100;
                format!("{}d {:02}:{:02}:{:02}", seconds / 86400, seconds / 3600 % 24, seconds / 60 % 60, seconds % 60)
            }
            Value::Counter64(number) => number.to_string(),
            exception => exception.kind().to_string(),
        }
    }
    /// True for an exception (noSuchObject …), not a value. Why: the tree does not re-transmit exceptions.
    pub fn is_exception(&self) -> bool {
        matches!(self, Value::NoSuchObject | Value::NoSuchInstance | Value::EndOfMib)
    }
    /// Writes the value as a TLV (Type-Length-Value). Why: each varbind of a message carries one.
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Value::Int(integer) => tlv(TAG_INTEGER, &integer_bytes(*integer), out),
            Value::Str(octets) => tlv(TAG_OCTET_STRING, octets, out),
            Value::Null => tlv(TAG_NULL, &[], out),
            Value::Oid(object_identifier) => tlv(TAG_OBJECT_IDENTIFIER, &object_identifier.to_ber(), out),
            Value::Ip(address) => tlv(TAG_IP_ADDRESS, address, out),
            Value::Counter32(number) => tlv(TAG_COUNTER32, &unsigned_bytes(*number as u64), out),
            Value::Gauge32(number) => tlv(TAG_GAUGE32, &unsigned_bytes(*number as u64), out),
            Value::Ticks(ticks) => tlv(TAG_TIME_TICKS, &unsigned_bytes(*ticks as u64), out),
            Value::Opaque(octets) => tlv(TAG_OPAQUE, octets, out),
            Value::Counter64(number) => tlv(TAG_COUNTER64, &unsigned_bytes(*number), out),
            Value::NoSuchObject => tlv(TAG_NO_SUCH_OBJECT, &[], out),
            Value::NoSuchInstance => tlv(TAG_NO_SUCH_INSTANCE, &[], out),
            Value::EndOfMib => tlv(TAG_END_OF_MIB_VIEW, &[], out),
        }
    }
    /// Reads a value from its tag and contents. Why: each reply carries values. Errors: an unknown tag or a bad length.
    pub fn decode(tag: u8, contents: &[u8]) -> Result<Value, String> {
        Ok(match tag {
            TAG_INTEGER => Value::Int(integer_of(contents)?),
            TAG_OCTET_STRING => Value::Str(contents.to_vec()),
            TAG_NULL => Value::Null,
            TAG_OBJECT_IDENTIFIER => Value::Oid(Oid::from_ber(contents)?),
            TAG_IP_ADDRESS if contents.len() == 4 => Value::Ip([contents[0], contents[1], contents[2], contents[3]]),
            TAG_COUNTER32 => Value::Counter32(unsigned_of(contents)? as u32),
            TAG_GAUGE32 => Value::Gauge32(unsigned_of(contents)? as u32),
            TAG_TIME_TICKS => Value::Ticks(unsigned_of(contents)? as u32),
            TAG_OPAQUE => Value::Opaque(contents.to_vec()),
            TAG_COUNTER64 => Value::Counter64(unsigned_of(contents)?),
            TAG_NO_SUCH_OBJECT => Value::NoSuchObject,
            TAG_NO_SUCH_INSTANCE => Value::NoSuchInstance,
            TAG_END_OF_MIB_VIEW => Value::EndOfMib,
            unknown_tag => return Err(format!("value type 0x{unknown_tag:02x} not known")),
        })
    }
}

// ---- TLV (Type-Length-Value) ----

/// Writes a BER length (short form below 128, else long form). Why: each TLV needs its length.
pub fn length_bytes(length: usize, out: &mut Vec<u8>) {
    if length < 0x80 {
        out.push(length as u8);
    } else {
        let octets = (length as u64).to_be_bytes();
        let skip = octets.iter().take_while(|octet| **octet == 0).count();
        out.push(0x80 | (8 - skip) as u8);
        out.extend_from_slice(&octets[skip..]);
    }
}

/// Writes a tag, the length and the body. Why: each part of a message is a TLV.
pub fn tlv(tag: u8, body: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    length_bytes(body.len(), out);
    out.extend_from_slice(body);
}

/// Gives the shortest two's-complement octets of `integer`. Why: BER INTEGERs use the fewest octets.
pub fn integer_bytes(integer: i64) -> Vec<u8> {
    let octets = integer.to_be_bytes();
    let mut first = 0;
    while first < 7 && ((octets[first] == 0 && octets[first + 1] & 0x80 == 0) || (octets[first] == 0xff && octets[first + 1] & 0x80 != 0)) {
        first += 1;
    }
    octets[first..].to_vec()
}

/// Gives the shortest octets of an unsigned value, with a 0 first when the high bit is set. Why: counters are unsigned.
fn unsigned_bytes(number: u64) -> Vec<u8> {
    let octets = number.to_be_bytes();
    let skip = octets.iter().take_while(|octet| **octet == 0).count().min(7);
    let mut out = Vec::with_capacity(9);
    if octets[skip] & 0x80 != 0 {
        out.push(0);
    }
    out.extend_from_slice(&octets[skip..]);
    out
}

/// Reads a BER INTEGER (1 … 8 octets). Why: identifiers, versions and error values are INTEGERs.
pub fn integer_of(contents: &[u8]) -> Result<i64, String> {
    if contents.is_empty() || contents.len() > 8 {
        return Err("INTEGER of a bad length".into());
    }
    let mut integer: i64 = if contents[0] & 0x80 != 0 { -1 } else { 0 };
    for &octet in contents {
        integer = (integer << 8) | octet as i64;
    }
    Ok(integer)
}

/// Reads an unsigned value (at most 8 octets, after a 0 first). Why: Counter32, Gauge32, TimeTicks and Counter64.
fn unsigned_of(contents: &[u8]) -> Result<u64, String> {
    let contents = if contents.len() == 9 && contents[0] == 0 { &contents[1..] } else { contents };
    if contents.len() > 8 {
        return Err("unsigned of a bad length".into());
    }
    Ok(contents.iter().fold(0u64, |number, &octet| (number << 8) | octet as u64))
}

/// A reader over BER: one TLV at a time. Why: pdu.rs reads each message with it.
pub struct Reader<'bytes> {
    pub bytes: &'bytes [u8],
    pub at: usize,
}

impl<'bytes> Reader<'bytes> {
    /// Gives a reader at the start of `bytes`. Why: each nested SEQUENCE gets its own reader.
    pub fn new(bytes: &'bytes [u8]) -> Self {
        Reader { bytes, at: 0 }
    }
    /// True at the end of the buffer. Why: the varbind list ends there.
    pub fn done(&self) -> bool {
        self.at >= self.bytes.len()
    }
    /// Reads the next TLV: (tag, contents, the span of the whole TLV in the buffer).
    ///
    /// Why: v3 needs the span to find the authentication octets. Errors: the buffer ends too soon, or the length form is long.
    pub fn tlv(&mut self) -> Result<(u8, &'bytes [u8], std::ops::Range<usize>), String> {
        let start = self.at;
        let bytes = self.bytes;
        let tag = *bytes.get(self.at).ok_or("BER ends before a tag")?;
        self.at += 1;
        let first_length_octet = *bytes.get(self.at).ok_or("BER ends before a length")?;
        self.at += 1;
        let length = if first_length_octet & 0x80 == 0 {
            first_length_octet as usize
        } else {
            let length_octet_count = (first_length_octet & 0x7f) as usize;
            if length_octet_count == 0 || length_octet_count > 4 {
                return Err("BER length form not supported".into());
            }
            let length_octets = bytes.get(self.at..self.at + length_octet_count).ok_or("BER ends inside a length")?;
            self.at += length_octet_count;
            length_octets.iter().fold(0usize, |length, &octet| (length << 8) | octet as usize)
        };
        let body = bytes.get(self.at..self.at + length).ok_or("BER ends inside a value")?;
        self.at += length;
        Ok((tag, body, start..self.at))
    }
    /// Reads the next TLV and checks its tag. Why: most fields of a message have a fixed tag.
    pub fn expect(&mut self, tag: u8) -> Result<&'bytes [u8], String> {
        let (found_tag, body, _) = self.tlv()?;
        if found_tag != tag {
            return Err(format!("expected tag 0x{tag:02x}, got 0x{found_tag:02x}"));
        }
        Ok(body)
    }
    /// Reads the next INTEGER. Why: identifiers, versions and error values.
    pub fn integer(&mut self) -> Result<i64, String> {
        integer_of(self.expect(TAG_INTEGER)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks the OID text and BER round trip, also with large arcs.
    #[test]
    fn oid_round_trip() {
        let object_identifier: Oid = ".1.3.6.1.4.1.32473.1.2".parse().unwrap();
        assert_eq!(object_identifier.to_string(), "1.3.6.1.4.1.32473.1.2");
        assert_eq!(Oid::from_ber(&object_identifier.to_ber()).unwrap(), object_identifier);
        assert_eq!(object_identifier.to_ber()[..3], [0x2b, 6, 1]);
        let big = Oid(vec![2, 999, 4294967295]);
        assert_eq!(Oid::from_ber(&big.to_ber()).unwrap(), big);
    }

    /// Checks the SNMP order (.9 before .10, a prefix first).
    #[test]
    fn oid_order() {
        let mut object_identifiers: Vec<Oid> = ["1.3.6.1.10", "1.3.6.1.9", "1.3.6.1", "1.3.6.1.9.1"].iter().map(|text| text.parse().unwrap()).collect();
        object_identifiers.sort();
        assert_eq!(object_identifiers.iter().map(|object_identifier| object_identifier.to_string()).collect::<Vec<_>>(), ["1.3.6.1", "1.3.6.1.9", "1.3.6.1.9.1", "1.3.6.1.10"]);
    }

    /// Checks the BER round trip of each value type, and the TimeTicks text.
    #[test]
    fn values_round_trip() {
        for value in [Value::Int(0), Value::Int(-1), Value::Int(128), Value::Int(-129), Value::Int(i64::from(i32::MAX)), Value::text("hi"), Value::Null,
                  Value::Counter32(u32::MAX), Value::Gauge32(7), Value::Ticks(360000), Value::Counter64(u64::MAX), Value::Ip([10, 0, 0, 1]), Value::EndOfMib] {
            let mut encoded = Vec::new();
            value.encode(&mut encoded);
            let mut reader = Reader::new(&encoded);
            let (tag, body, _) = reader.tlv().unwrap();
            assert_eq!(Value::decode(tag, body).unwrap(), value);
        }
        assert_eq!(Value::Ticks(8_640_000 + 366_100).show(), "1d 01:01:01");
    }
}
