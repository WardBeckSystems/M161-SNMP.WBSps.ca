// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! The SNMP receiver: a session to one agent (a link, a name and a password) and the walk of its whole tree.
//!
//! No password: SNMPv2c with the name as the community (`public` when there is none), GETBULK; an agent that does not
//! answer v2c is asked again in v1 (GETNEXT). A password: SNMPv3, the name the user; the engine is discovered (a
//! Report), then SHA then MD5 with AES-128 privacy, then without privacy, the first the agent takes kept.

use crate::ber::{Oid, Value};
use crate::pdu::{self, Data, Pdu, Usm, FLAG_AUTH, FLAG_PRIV, FLAG_REPORTABLE};
use crate::usm::{self, Auth};
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

/// The tree's top a walk starts from (everything an agent serves under iso.org.dod.internet).
pub const ROOT: [u32; 4] = [1, 3, 6, 1];
/// At most this many objects from one agent, and this long.
pub const MAX_OBJECTS: usize = 100_000;
pub const MAX_WALK: Duration = Duration::from_secs(180);

static IDS: AtomicU32 = AtomicU32::new(0);
fn next_id() -> i32 {
    if IDS.load(Ordering::Relaxed) == 0 {
        let seed = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos() as u32) & 0x3fff_ffff;
        let _ = IDS.compare_exchange(0, seed.max(1), Ordering::Relaxed, Ordering::Relaxed);
    }
    (IDS.fetch_add(1, Ordering::Relaxed) & 0x7fff_ffff) as i32
}

/// "snmp://host:port", "udp:host:port", "host:port" or "host": the agent's address (UDP 161 by default).
pub fn address(link: &str) -> Result<SocketAddr, String> {
    let t = link.trim();
    let t = t.strip_prefix("snmp://").or_else(|| t.strip_prefix("udp://")).or_else(|| t.strip_prefix("udp:")).unwrap_or(t);
    let t = t.split(['/', '?']).next().unwrap_or("").trim();
    if t.is_empty() {
        return Err("no host in the link".into());
    }
    let with_port = if t.starts_with('[') { if t.contains("]:") { t.to_string() } else { format!("{t}:161") } } else if t.matches(':').count() == 1 { t.to_string() } else if t.contains(':') { format!("[{t}]:161") } else { format!("{t}:161") };
    with_port.to_socket_addrs().map_err(|e| format!("{t}: {e}"))?.next().ok_or_else(|| format!("{t}: no address"))
}

#[derive(Clone, Debug)]
struct V3 {
    engine: Vec<u8>,
    boots: i64,
    time: i64,
    at: Instant,
    user: Vec<u8>,
    auth: Auth,
    key: Vec<u8>,
    privacy: Option<Vec<u8>>,
}

/// How a session speaks to its agent.
#[derive(Clone, Debug)]
enum Sec {
    Community(i64, Vec<u8>),
    V3(V3),
}

pub struct Session {
    sock: UdpSocket,
    sec: Sec,
    pub timeout: Duration,
    pub retries: u32,
    salt: u64,
}

/// What security the session settled on ("v2c", "v1", "v3 SHA+AES" …)
pub fn describe(s: &Session) -> String {
    match &s.sec {
        Sec::Community(0, _) => "v1".into(),
        Sec::Community(_, _) => "v2c".into(),
        Sec::V3(v) => format!("v3 {}{}", v.auth.name(), if v.privacy.is_some() { "+AES" } else { "" }),
    }
}

/// A report's counter OIDs (usmStats …, RFC 3414 §5), by what they mean
fn report_reason(p: &Pdu) -> String {
    let o = p.binds.first().map(|(o, _)| o.to_string()).unwrap_or_default();
    let why = match o.trim_end_matches(".0") {
        "1.3.6.1.6.3.15.1.1.1" => "the agent refuses this security level",
        "1.3.6.1.6.3.15.1.1.2" => "not in time window",
        "1.3.6.1.6.3.15.1.1.3" => "unknown user name",
        "1.3.6.1.6.3.15.1.1.4" => "unknown engine ID",
        "1.3.6.1.6.3.15.1.1.5" => "wrong password (digest)",
        "1.3.6.1.6.3.15.1.1.6" => "wrong password (decryption)",
        _ => "report",
    };
    format!("{why} ({o})")
}

impl Session {
    pub fn open(link: &str, name: &str, password: &str) -> Result<Session, String> {
        let to = address(link)?;
        let local: SocketAddr = if to.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
        let sock = UdpSocket::bind(local).map_err(|e| e.to_string())?;
        sock.connect(to).map_err(|e| format!("{to}: {e}"))?;
        let salt = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos() as u64;
        let mut s = Session { sock, sec: Sec::Community(1, Vec::new()), timeout: Duration::from_millis(1500), retries: 2, salt };
        if password.is_empty() {
            let community = if name.trim().is_empty() { "public" } else { name.trim() };
            s.sec = Sec::Community(1, community.as_bytes().to_vec());
            let probe = || Pdu::new(pdu::GETNEXT, next_id(), vec![(Oid(ROOT.to_vec()), Value::Null)]);
            if s.request(probe()).is_err() {
                s.sec = Sec::Community(0, community.as_bytes().to_vec());
                s.request(probe()).map_err(|e| format!("no answer in v2c or v1 ({e})"))?;
            }
            return Ok(s);
        }
        if password.len() < 8 {
            return Err("an SNMPv3 password is 8 characters or more".into());
        }
        s.v3_login(name.trim(), password)?;
        Ok(s)
    }

    fn v3_login(&mut self, user: &str, password: &str) -> Result<(), String> {
        // discovery: an empty, unauthenticated GET; the Report carries the engine, its boots and time
        let (engine, boots, time) = self.discover()?;
        let mut last = String::new();
        for (auth, privacy) in [(Auth::Sha1, true), (Auth::Md5, true), (Auth::Sha1, false), (Auth::Md5, false)] {
            let key = usm::localized_key(auth, password.as_bytes(), &engine);
            self.sec = Sec::V3(V3 { engine: engine.clone(), boots, time, at: Instant::now(), user: user.as_bytes().to_vec(), auth, privacy: privacy.then(|| key.clone()), key });
            match self.request(Pdu::new(pdu::GETNEXT, next_id(), vec![(Oid(ROOT.to_vec()), Value::Null)])) {
                Ok(_) => return Ok(()),
                Err(e) => last = e,
            }
            if last.contains("unknown user") {
                break;
            }
        }
        Err(format!("SNMPv3 user {user}: {last}"))
    }

    fn discover(&mut self) -> Result<(Vec<u8>, i64, i64), String> {
        let msg_id = next_id();
        let usm = Usm::default();
        let sp = pdu::scoped_pdu(&[], &Pdu::new(pdu::GET, next_id(), Vec::new()));
        let out = pdu::v3_encode(msg_id, FLAG_REPORTABLE, &usm, Data::Plain(&sp));
        let reply = self.exchange(&out.bytes, |b| pdu::v3_decode(b).map(|m| m.msg_id == msg_id).unwrap_or(false))?;
        let m = pdu::v3_decode(&reply)?;
        if m.usm.engine_id.is_empty() {
            return Err("SNMPv3 discovery: no engine ID in the report".into());
        }
        Ok((m.usm.engine_id, m.usm.boots, m.usm.time))
    }

    /// Send, wait for the datagram `mine` accepts, again after a timeout.
    fn exchange(&self, msg: &[u8], mine: impl Fn(&[u8]) -> bool) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; 65535];
        for _ in 0..=self.retries {
            self.sock.send(msg).map_err(|e| e.to_string())?;
            let until = Instant::now() + self.timeout;
            loop {
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                let _ = self.sock.set_read_timeout(Some(left));
                match self.sock.recv(&mut buf) {
                    Ok(n) if mine(&buf[..n]) => return Ok(buf[..n].to_vec()),
                    Ok(_) => continue,
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => break,
                    Err(e) => return Err(e.to_string()),
                }
            }
        }
        Err("no answer".into())
    }

    /// One request, its response PDU (an SNMP error is an Err).
    pub fn request(&mut self, mut req: Pdu) -> Result<Pdu, String> {
        let r = self.request_once(&req);
        // a v3 engine that rebooted or drifted answers "not in time window" with its clock: once more with it
        if let Err(e) = &r {
            if e.starts_with("not in time window") {
                req.id = next_id();
                return self.request_once(&req);
            }
        }
        r
    }

    fn request_once(&mut self, req: &Pdu) -> Result<Pdu, String> {
        let p = match self.sec.clone() {
            Sec::Community(v, c) => {
                let msg = pdu::community_encode(v, &c, req);
                let id = req.id;
                let reply = self.exchange(&msg, |b| pdu::community_decode(b).map(|(_, _, p)| p.id == id).unwrap_or(false))?;
                pdu::community_decode(&reply)?.2
            }
            Sec::V3(v3) => self.request_v3(&v3, req)?,
        };
        if p.tag == pdu::REPORT {
            return Err(report_reason(&p));
        }
        if p.a != pdu::NO_ERROR {
            return Err(format!("error-status {} at {}", p.a, p.b));
        }
        Ok(p)
    }

    fn request_v3(&mut self, v: &V3, req: &Pdu) -> Result<Pdu, String> {
        let msg_id = next_id();
        let time = v.time + v.at.elapsed().as_secs() as i64;
        let mut usm = Usm { engine_id: v.engine.clone(), boots: v.boots, time, user: v.user.clone(), auth: vec![0; 12], privp: Vec::new() };
        let sp = pdu::scoped_pdu(&v.engine, req);
        let mut flags = FLAG_AUTH | FLAG_REPORTABLE;
        let enc;
        let data = if let Some(pk) = &v.privacy {
            self.salt = self.salt.wrapping_add(1);
            let salt = self.salt.to_be_bytes();
            usm.privp = salt.to_vec();
            flags |= FLAG_PRIV;
            enc = usm::encrypt(pk, v.boots as u32, time as u32, &salt, &sp);
            Data::Encrypted(&enc)
        } else {
            Data::Plain(&sp)
        };
        let mut out = pdu::v3_encode(msg_id, flags, &usm, data);
        usm::sign(v.auth, &v.key, &mut out.bytes, out.auth_at.ok_or("no auth octets")?);
        let reply = self.exchange(&out.bytes, |b| pdu::v3_decode(b).map(|m| m.msg_id == msg_id).unwrap_or(false))?;
        let m = pdu::v3_decode(&reply)?;
        // the agent's clock as it is now (kept for the next request)
        if let Sec::V3(s) = &mut self.sec {
            if m.usm.boots > 0 || m.usm.time > 0 {
                s.boots = m.usm.boots;
                s.time = m.usm.time;
                s.at = Instant::now();
            }
        }
        if m.flags & FLAG_AUTH != 0 {
            let at = m.auth_at.ok_or("reply: no auth octets")?;
            if !usm::verify(v.auth, &v.key, &reply, at) {
                return Err("reply: wrong digest".into());
            }
        }
        let plain;
        let sp = match m.data {
            Data::Plain(b) => b,
            Data::Encrypted(b) => {
                let pk = v.privacy.as_ref().ok_or("reply encrypted, no privacy key")?;
                let salt: [u8; 8] = m.usm.privp.as_slice().try_into().map_err(|_| "reply: bad salt")?;
                plain = usm::decrypt(pk, m.usm.boots as u32, m.usm.time as u32, &salt, b);
                &plain
            }
        };
        Ok(pdu::scoped_decode(sp)?.1)
    }

    /// The whole tree under `root`: GETBULK (v2c, v3) or GETNEXT (v1), in order, to its end.
    pub fn walk(&mut self, root: &Oid, mut progress: impl FnMut(usize)) -> Result<Vec<(Oid, Value)>, String> {
        let started = Instant::now();
        let bulk = !matches!(self.sec, Sec::Community(0, _));
        let mut out: Vec<(Oid, Value)> = Vec::new();
        let mut at = root.clone();
        'walk: loop {
            if out.len() >= MAX_OBJECTS || started.elapsed() > MAX_WALK {
                break;
            }
            let mut req = Pdu::new(if bulk { pdu::GETBULK } else { pdu::GETNEXT }, next_id(), vec![(at.clone(), Value::Null)]);
            if bulk {
                req.a = 0;
                req.b = 25;
            }
            let p = match self.request(req) {
                Ok(p) => p,
                // v1's noSuchName at the end of the tree
                Err(e) if !bulk && e.starts_with("error-status 2") => break,
                Err(e) if out.is_empty() => return Err(e),
                Err(e) => {
                    crate::event(format!("walk stopped after {} objects: {e}", out.len()));
                    break;
                }
            };
            if p.binds.is_empty() {
                break;
            }
            for (o, v) in p.binds {
                if v == Value::EndOfMib || !o.starts_with(root) || o <= at {
                    break 'walk;
                }
                at = o.clone();
                out.push((o, v));
            }
            progress(out.len());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links() {
        assert_eq!(address("snmp://127.0.0.1").unwrap().to_string(), "127.0.0.1:161");
        assert_eq!(address("127.0.0.1:1161").unwrap().port(), 1161);
        assert_eq!(address("udp:127.0.0.1:162/x").unwrap().port(), 162);
        assert_eq!(address("::1").unwrap().to_string(), "[::1]:161");
        assert!(address("").is_err());
    }
}
