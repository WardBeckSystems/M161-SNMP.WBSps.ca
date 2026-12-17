// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! BER (X.690) for SNMP: the OID (arcs, text, contents octets, SNMP arc order) and the values that a varbind carries.
//! The OID grammar follows LikeDotAudio/APK.plugin.protocol.SNMP (`oid.rs`), the starting point of this module.
//!
//! Why a separate file: the basic encoding is one job, below the messages (pdu.rs). Each other file of the crate uses
//! `Oid` and `Value`.

use std::cmp::Ordering;
use std::fmt;

/// An OBJECT IDENTIFIER: its arcs. The order is the SNMP order (arc by arc, .9 before .10, a prefix first).
///
/// Why: GETNEXT and the tree (a BTreeMap) need the SNMP order.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Oid(pub Vec<u32>);

impl Oid {
    /// True when `p` is a prefix of this OID. Why: a walk stops when an OID leaves the root.
    pub fn starts_with(&self, p: &Oid) -> bool {
        self.0.starts_with(&p.0)
    }
    /// Gives this OID with `arcs` added. Why: the tree builds each OID under the root.
    pub fn child(&self, arcs: &[u32]) -> Oid {
        let mut v = self.0.clone();
        v.extend_from_slice(arcs);
        Oid(v)
    }
    /// Gives the X.690 §8.19 contents octets (the first two arcs in one subidentifier). Why: each varbind sends its OID so.
    pub fn to_ber(&self) -> Vec<u8> {
        let a = &self.0;
        let mut out = Vec::new();
        let (first, rest) = match a.len() {
            0 => (0u64, &a[..]),
            1 => (a[0] as u64 * 40, &a[1..]),
            _ => (a[0] as u64 * 40 + a[1] as u64, &a[2..]),
        };
        base128(first, &mut out);
        for &x in rest {
            base128(x as u64, &mut out);
        }
        out
    }
    /// Reads the contents octets of an OID. Why: each reply carries OIDs. Errors: a subidentifier too large, or cut.
    pub fn from_ber(b: &[u8]) -> Result<Oid, String> {
        let mut subs = Vec::new();
        let mut cur: u64 = 0;
        for (i, &x) in b.iter().enumerate() {
            cur = (cur << 7) | (x & 0x7f) as u64;
            if cur > u32::MAX as u64 * 40 + 39 {
                return Err("OID subidentifier too large".into());
            }
            if x & 0x80 == 0 {
                subs.push(cur);
                cur = 0;
            } else if i == b.len() - 1 {
                return Err("OID ends inside a subidentifier".into());
            }
        }
        let mut arcs = Vec::with_capacity(subs.len() + 1);
        if let Some(&f) = subs.first() {
            let (a, b) = if f < 40 { (0, f) } else if f < 80 { (1, f - 40) } else { (2, f - 80) };
            arcs.push(a as u32);
            arcs.push(u32::try_from(b).map_err(|_| "OID arc too large")?);
            for &s in &subs[1..] {
                arcs.push(u32::try_from(s).map_err(|_| "OID arc too large")?);
            }
        }
        Ok(Oid(arcs))
    }
}

/// Writes `v` in base 128, the high bit set on each octet but the last. Why: X.690 subidentifiers use this form.
fn base128(mut v: u64, out: &mut Vec<u8>) {
    let mut tmp = [0u8; 10];
    let mut n = 0;
    loop {
        tmp[n] = (v & 0x7f) as u8;
        n += 1;
        v >>= 7;
        if v == 0 {
            break;
        }
    }
    for i in (0..n).rev() {
        out.push(tmp[i] | if i > 0 { 0x80 } else { 0 });
    }
}

/// Arc by arc. Why: this is the SNMP order.
impl Ord for Oid {
    fn cmp(&self, o: &Self) -> Ordering {
        self.0.cmp(&o.0)
    }
}
/// The same as `Ord`. Why: Rust needs both.
impl PartialOrd for Oid {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}
/// The arcs with dots ("1.3.6.1"). Why: the API and the log show OIDs so.
impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s: Vec<String> = self.0.iter().map(|a| a.to_string()).collect();
        f.write_str(&s.join("."))
    }
}
/// Reads an OID from text. Why: the API (`from=`), WBS_SNMP_ROOT and the tests give OIDs as text.
impl std::str::FromStr for Oid {
    type Err = String;
    /// Reads "1.3.6.1" or ".1.3.6.1" (a dot at the start or at the end is permitted). "" or "." is the root.
    fn from_str(s: &str) -> Result<Oid, String> {
        let t = s.trim().trim_matches('.');
        if t.is_empty() {
            return Ok(Oid(Vec::new()));
        }
        t.split('.').map(|a| a.parse::<u32>().map_err(|_| format!("OID {s:?}: arc {a:?} is not a decimal number"))).collect::<Result<_, _>>().map(Oid)
    }
}

// ---- values ----

// The BER tags of the SNMP value types (RFC 2578, RFC 3416).
/// INTEGER.
pub const T_INT: u8 = 0x02;
/// OCTET STRING.
pub const T_OCTETS: u8 = 0x04;
/// NULL: no value (a request).
pub const T_NULL: u8 = 0x05;
/// OBJECT IDENTIFIER.
pub const T_OID: u8 = 0x06;
/// SEQUENCE.
pub const T_SEQ: u8 = 0x30;
/// IpAddress.
pub const T_IP: u8 = 0x40;
/// Counter32.
pub const T_COUNTER32: u8 = 0x41;
/// Gauge32 (also Unsigned32).
pub const T_GAUGE32: u8 = 0x42;
/// TimeTicks: hundredths of a second.
pub const T_TICKS: u8 = 0x43;
/// Opaque.
pub const T_OPAQUE: u8 = 0x44;
/// Counter64 (not in v1).
pub const T_COUNTER64: u8 = 0x46;
/// noSuchObject: the agent does not know the object.
pub const T_NOSUCHOBJECT: u8 = 0x80;
/// noSuchInstance: the object has no such instance.
pub const T_NOSUCHINSTANCE: u8 = 0x81;
/// endOfMibView: nothing comes after.
pub const T_ENDOFMIB: u8 = 0x82;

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
    pub fn text(s: impl AsRef<str>) -> Value {
        Value::Str(s.as_ref().as_bytes().to_vec())
    }
    /// Gives the name of the type, as a MIB writes it. Why: the face shows the type of each row.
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
    /// Gives the value as a person reads it: text as text (hex when it is not printable), ticks as d hh:mm:ss.
    ///
    /// Why: the face shows each row so, and the walk reads sysName with it.
    pub fn show(&self) -> String {
        match self {
            Value::Int(v) => v.to_string(),
            Value::Str(b) | Value::Opaque(b) => {
                match std::str::from_utf8(b) {
                    Ok(s) if s.chars().all(|c| !c.is_control() || c == '\n' || c == '\r' || c == '\t') => s.to_string(),
                    _ => b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(" "),
                }
            }
            Value::Null => String::new(),
            Value::Oid(o) => o.to_string(),
            Value::Ip(a) => format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]),
            Value::Counter32(v) | Value::Gauge32(v) => v.to_string(),
            Value::Ticks(t) => {
                let s = t / 100;
                format!("{}d {:02}:{:02}:{:02}", s / 86400, s / 3600 % 24, s / 60 % 60, s % 60)
            }
            Value::Counter64(v) => v.to_string(),
            v => v.kind().to_string(),
        }
    }
    /// True for an exception (noSuchObject …), not a value. Why: the tree does not re-transmit exceptions.
    pub fn is_exception(&self) -> bool {
        matches!(self, Value::NoSuchObject | Value::NoSuchInstance | Value::EndOfMib)
    }
    /// Writes the value as a TLV. Why: each varbind of a message carries one.
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Value::Int(v) => tlv(T_INT, &int_bytes(*v), out),
            Value::Str(b) => tlv(T_OCTETS, b, out),
            Value::Null => tlv(T_NULL, &[], out),
            Value::Oid(o) => tlv(T_OID, &o.to_ber(), out),
            Value::Ip(a) => tlv(T_IP, a, out),
            Value::Counter32(v) => tlv(T_COUNTER32, &uint_bytes(*v as u64), out),
            Value::Gauge32(v) => tlv(T_GAUGE32, &uint_bytes(*v as u64), out),
            Value::Ticks(v) => tlv(T_TICKS, &uint_bytes(*v as u64), out),
            Value::Opaque(b) => tlv(T_OPAQUE, b, out),
            Value::Counter64(v) => tlv(T_COUNTER64, &uint_bytes(*v), out),
            Value::NoSuchObject => tlv(T_NOSUCHOBJECT, &[], out),
            Value::NoSuchInstance => tlv(T_NOSUCHINSTANCE, &[], out),
            Value::EndOfMib => tlv(T_ENDOFMIB, &[], out),
        }
    }
    /// Reads a value from its tag and contents. Why: each reply carries values. Errors: an unknown tag or a bad length.
    pub fn decode(tag: u8, b: &[u8]) -> Result<Value, String> {
        Ok(match tag {
            T_INT => Value::Int(int_of(b)?),
            T_OCTETS => Value::Str(b.to_vec()),
            T_NULL => Value::Null,
            T_OID => Value::Oid(Oid::from_ber(b)?),
            T_IP if b.len() == 4 => Value::Ip([b[0], b[1], b[2], b[3]]),
            T_COUNTER32 => Value::Counter32(uint_of(b)? as u32),
            T_GAUGE32 => Value::Gauge32(uint_of(b)? as u32),
            T_TICKS => Value::Ticks(uint_of(b)? as u32),
            T_OPAQUE => Value::Opaque(b.to_vec()),
            T_COUNTER64 => Value::Counter64(uint_of(b)?),
            T_NOSUCHOBJECT => Value::NoSuchObject,
            T_NOSUCHINSTANCE => Value::NoSuchInstance,
            T_ENDOFMIB => Value::EndOfMib,
            t => return Err(format!("value type 0x{t:02x} not known")),
        })
    }
}

// ---- TLV ----

/// Writes a BER length (short form below 128, else long form). Why: each TLV needs its length.
pub fn len_bytes(n: usize, out: &mut Vec<u8>) {
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let b = (n as u64).to_be_bytes();
        let skip = b.iter().take_while(|x| **x == 0).count();
        out.push(0x80 | (8 - skip) as u8);
        out.extend_from_slice(&b[skip..]);
    }
}

/// Writes a tag, the length and the body. Why: each part of a message is a TLV.
pub fn tlv(tag: u8, body: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    len_bytes(body.len(), out);
    out.extend_from_slice(body);
}

/// Gives the shortest two's-complement octets of `v`. Why: BER INTEGERs use the fewest octets.
pub fn int_bytes(v: i64) -> Vec<u8> {
    let b = v.to_be_bytes();
    let mut i = 0;
    while i < 7 && ((b[i] == 0 && b[i + 1] & 0x80 == 0) || (b[i] == 0xff && b[i + 1] & 0x80 != 0)) {
        i += 1;
    }
    b[i..].to_vec()
}

/// Gives the shortest octets of an unsigned value, with a 0 first when the high bit is set. Why: counters are unsigned.
fn uint_bytes(v: u64) -> Vec<u8> {
    let b = v.to_be_bytes();
    let skip = b.iter().take_while(|x| **x == 0).count().min(7);
    let mut out = Vec::with_capacity(9);
    if b[skip] & 0x80 != 0 {
        out.push(0);
    }
    out.extend_from_slice(&b[skip..]);
    out
}

/// Reads a BER INTEGER (1 … 8 octets). Why: ids, versions and error values are INTEGERs.
pub fn int_of(b: &[u8]) -> Result<i64, String> {
    if b.is_empty() || b.len() > 8 {
        return Err("INTEGER of a bad length".into());
    }
    let mut v: i64 = if b[0] & 0x80 != 0 { -1 } else { 0 };
    for &x in b {
        v = (v << 8) | x as i64;
    }
    Ok(v)
}

/// Reads an unsigned value (max. 8 octets, after a 0 first). Why: Counter32, Gauge32, TimeTicks and Counter64.
fn uint_of(b: &[u8]) -> Result<u64, String> {
    let b = if b.len() == 9 && b[0] == 0 { &b[1..] } else { b };
    if b.len() > 8 {
        return Err("unsigned of a bad length".into());
    }
    Ok(b.iter().fold(0u64, |v, &x| (v << 8) | x as u64))
}

/// A reader over BER: one TLV at a time. Why: pdu.rs reads each message with it.
pub struct Reader<'a> {
    pub b: &'a [u8],
    pub at: usize,
}

impl<'a> Reader<'a> {
    /// Gives a reader at the start of `b`. Why: each nested SEQUENCE gets its own reader.
    pub fn new(b: &'a [u8]) -> Self {
        Reader { b, at: 0 }
    }
    /// True at the end of the buffer. Why: the varbind list ends there.
    pub fn done(&self) -> bool {
        self.at >= self.b.len()
    }
    /// Reads the next TLV: (tag, contents, the span of the whole TLV in the buffer).
    ///
    /// Why: v3 needs the span to find the auth octets. Errors: the buffer ends too soon, or the length form is long.
    pub fn tlv(&mut self) -> Result<(u8, &'a [u8], std::ops::Range<usize>), String> {
        let start = self.at;
        let b = self.b;
        let tag = *b.get(self.at).ok_or("BER ends before a tag")?;
        self.at += 1;
        let l0 = *b.get(self.at).ok_or("BER ends before a length")?;
        self.at += 1;
        let len = if l0 & 0x80 == 0 {
            l0 as usize
        } else {
            let n = (l0 & 0x7f) as usize;
            if n == 0 || n > 4 {
                return Err("BER length form not supported".into());
            }
            let s = b.get(self.at..self.at + n).ok_or("BER ends inside a length")?;
            self.at += n;
            s.iter().fold(0usize, |v, &x| (v << 8) | x as usize)
        };
        let body = b.get(self.at..self.at + len).ok_or("BER ends inside a value")?;
        self.at += len;
        Ok((tag, body, start..self.at))
    }
    /// Reads the next TLV and checks its tag. Why: most fields of a message have a fixed tag.
    pub fn expect(&mut self, tag: u8) -> Result<&'a [u8], String> {
        let (t, body, _) = self.tlv()?;
        if t != tag {
            return Err(format!("expected tag 0x{tag:02x}, got 0x{t:02x}"));
        }
        Ok(body)
    }
    /// Reads the next INTEGER. Why: ids, versions and error values.
    pub fn int(&mut self) -> Result<i64, String> {
        int_of(self.expect(T_INT)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks the OID text and BER round trip, also with large arcs.
    #[test]
    fn oid_round_trip() {
        let o: Oid = ".1.3.6.1.4.1.32473.1.2".parse().unwrap();
        assert_eq!(o.to_string(), "1.3.6.1.4.1.32473.1.2");
        assert_eq!(Oid::from_ber(&o.to_ber()).unwrap(), o);
        assert_eq!(o.to_ber()[..3], [0x2b, 6, 1]);
        let big = Oid(vec![2, 999, 4294967295]);
        assert_eq!(Oid::from_ber(&big.to_ber()).unwrap(), big);
    }

    /// Checks the SNMP order (.9 before .10, a prefix first).
    #[test]
    fn oid_order() {
        let mut v: Vec<Oid> = ["1.3.6.1.10", "1.3.6.1.9", "1.3.6.1", "1.3.6.1.9.1"].iter().map(|s| s.parse().unwrap()).collect();
        v.sort();
        assert_eq!(v.iter().map(|o| o.to_string()).collect::<Vec<_>>(), ["1.3.6.1", "1.3.6.1.9", "1.3.6.1.9.1", "1.3.6.1.10"]);
    }

    /// Checks the BER round trip of each value type, and the TimeTicks text.
    #[test]
    fn values_round_trip() {
        for v in [Value::Int(0), Value::Int(-1), Value::Int(128), Value::Int(-129), Value::Int(i64::from(i32::MAX)), Value::text("hi"), Value::Null,
                  Value::Counter32(u32::MAX), Value::Gauge32(7), Value::Ticks(360000), Value::Counter64(u64::MAX), Value::Ip([10, 0, 0, 1]), Value::EndOfMib] {
            let mut b = Vec::new();
            v.encode(&mut b);
            let mut r = Reader::new(&b);
            let (t, body, _) = r.tlv().unwrap();
            assert_eq!(Value::decode(t, body).unwrap(), v);
        }
        assert_eq!(Value::Ticks(8_640_000 + 366_100).show(), "1d 01:01:01");
    }
}
