// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! The SNMP (Simple Network Management Protocol) receiver: a session to one agent (a link, a name and a password) and the walk of its whole tree.
//!
//! Why a separate file: the session is one job, apart from the walk threads (receive.rs) and the wire format
//! (pdu.rs, usm.rs). receive.rs and lib.rs use it.
//!
//! - No password: SNMPv2c with the name as the community (`public` when there is no name), with GETBULK (SNMP
//!   GetBulkRequest). When an agent does not answer v2c, the session asks again in v1 (GETNEXT (SNMP GetNextRequest)).
//! - A password: SNMPv3, the name is the user. The session discovers the engine (a Report). Then it tries SHA (Secure
//!   Hash Algorithm), then MD5, with AES (Advanced Encryption Standard) 128-bit privacy, then without privacy. It keeps
//!   the first that the agent accepts.

use crate::ber::{Oid, Value};
use crate::pdu::{self, Data, Pdu, Usm, FLAG_AUTHENTICATION, FLAG_PRIV, FLAG_REPORTABLE};
use crate::usm::{self, AuthenticationProtocol};
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

/// The top of the tree where a walk starts (all that an agent serves under iso.org.dod.internet).
///
/// Why: the user asked to "read all the items in the tree".
pub const ROOT: [u32; 4] = [1, 3, 6, 1];
/// The most objects from one agent. Why: a walk must not fill the memory.
pub const MOST_OBJECTS: usize = 100_000;
/// The longest time of one walk. Why: a slow agent must not keep a walk thread for ever.
pub const LONGEST_WALK: Duration = Duration::from_secs(180);
/// The most bytes of all the texts of a walk. Why: a text can have 64 kilobytes, and the page keeps each walk.
const MOST_BYTES: usize = 32 * 1024 * 1024;

/// The last request id. Why: each request needs a new id, so that a late reply is not taken for the next one.
static IDS: AtomicU32 = AtomicU32::new(0);
/// Gives a new request id. The first id comes from the clock. Why: two Tap starts must not use the same ids.
fn next_id() -> i32 {
    if IDS.load(Ordering::Relaxed) == 0 {
        let seed = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos() as u32) & 0x3fff_ffff;
        let _ = IDS.compare_exchange(0, seed.max(1), Ordering::Relaxed, Ordering::Relaxed);
    }
    (IDS.fetch_add(1, Ordering::Relaxed) & 0x7fff_ffff) as i32
}

/// Gives the agent's address from "snmp://host:port", "udp:host:port", "host:port" or "host" (UDP (User Datagram Protocol)
/// 161 by default).
///
/// Why: the user types a link in the form. lib.rs checks the link with it before it adds a MIB (Management Information
/// Base).
pub fn address(link: &str) -> Result<SocketAddr, String> {
    let host = link.trim();
    let host = host.strip_prefix("snmp://").or_else(|| host.strip_prefix("udp://")).or_else(|| host.strip_prefix("udp:")).unwrap_or(host);
    let host = host.split(['/', '?']).next().unwrap_or("").trim();
    if host.is_empty() {
        return Err("no host in the link".into());
    }
    let with_port = if host.starts_with('[') { if host.contains("]:") { host.to_string() } else { format!("{host}:161") } } else if host.matches(':').count() == 1 { host.to_string() } else if host.contains(':') { format!("[{host}]:161") } else { format!("{host}:161") };
    with_port.to_socket_addrs().map_err(|error| format!("{host}: {error}"))?.next().ok_or_else(|| format!("{host}: no address"))
}

/// The SNMPv3 state of a session: the engine, its clock, the user and the keys.
///
/// Why: each v3 request needs the engine's boots and time, and the localized keys.
#[derive(Clone, Debug)]
struct V3 {
    engine: Vec<u8>,
    boots: i64,
    time: i64,
    /// When `boots` and `time` came.
    at: Instant,
    user: Vec<u8>,
    protocol: AuthenticationProtocol,
    key: Vec<u8>,
    /// The privacy key (None: no privacy).
    privacy: Option<Vec<u8>>,
}

/// How a session speaks to its agent: a community (version 0 = v1, 1 = v2c) or SNMPv3.
///
/// Why: the session finds the version when it opens, and each request uses it.
#[derive(Clone, Debug)]
enum Security {
    Community(i64, Vec<u8>),
    V3(V3),
}

/// A session to one agent: a connected UDP socket and its security.
///
/// Why: a walk sends many requests to the same agent with the same security.
pub struct Session {
    socket: UdpSocket,
    security: Security,
    pub timeout: Duration,
    pub retries: u32,
    salt: u64,
}

/// Gives the security that the session uses ("v2c", "v1", "v3 SHA+AES" …).
///
/// Why: the face shows it on the module of the MIB.
pub fn describe(session: &Session) -> String {
    match &session.security {
        Security::Community(0, _) => "v1".into(),
        Security::Community(_, _) => "v2c".into(),
        Security::V3(version_3) => format!("v3 {}{}", version_3.protocol.name(), if version_3.privacy.is_some() { "+AES" } else { "" }),
    }
}

/// Gives the meaning of a Report's counter OID (Object Identifier; `usmStats` …, RFC 3414 §5).
///
/// Why: the user must see why a v3 login failed (for example "wrong password (digest)").
fn report_reason(report: &Pdu) -> String {
    let counter = report.binds.first().map(|(object_identifier, _)| object_identifier.to_string()).unwrap_or_default();
    let why = match counter.trim_end_matches(".0") {
        "1.3.6.1.6.3.15.1.1.1" => "the agent refuses this security level",
        "1.3.6.1.6.3.15.1.1.2" => "not in time window",
        "1.3.6.1.6.3.15.1.1.3" => "unknown user name",
        "1.3.6.1.6.3.15.1.1.4" => "unknown engine ID",
        "1.3.6.1.6.3.15.1.1.5" => "wrong password (digest)",
        "1.3.6.1.6.3.15.1.1.6" => "wrong password (decryption)",
        _ => "report",
    };
    format!("{why} ({counter})")
}

impl Session {
    /// Opens a session to the agent at `link`: v2c (or v1) with no password, else SNMPv3.
    ///
    /// Why: the walk needs a session that the agent answers. Errors: no address, no answer, or a v3 error.
    pub fn open(link: &str, name: &str, password: &str) -> Result<Session, String> {
        let to = address(link)?;
        let local: SocketAddr = if to.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
        let socket = UdpSocket::bind(local).map_err(|error| error.to_string())?;
        socket.connect(to).map_err(|error| format!("{to}: {error}"))?;
        let salt = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos() as u64;
        let mut session = Session { socket, security: Security::Community(1, Vec::new()), timeout: Duration::from_millis(1500), retries: 2, salt };
        if password.is_empty() {
            let community = if name.trim().is_empty() { "public" } else { name.trim() };
            session.security = Security::Community(1, community.as_bytes().to_vec());
            let probe = || Pdu::new(pdu::GETNEXT, next_id(), vec![(Oid(ROOT.to_vec()), Value::Null)]);
            if session.request(probe()).is_err() {
                session.security = Security::Community(0, community.as_bytes().to_vec());
                session.request(probe()).map_err(|error| format!("no answer in v2c or v1 ({error})"))?;
            }
            return Ok(session);
        }
        if password.len() < 8 {
            return Err("an SNMPv3 password is 8 characters or more".into());
        }
        session.version_3_login(name.trim(), password)?;
        Ok(session)
    }

    /// Discovers the engine, then tries SHA and MD5, with and without AES privacy, and keeps the first that the agent accepts.
    ///
    /// Why: the user gives only a name and one password, not the protocols. An unknown user stops the tries.
    fn version_3_login(&mut self, user: &str, password: &str) -> Result<(), String> {
        // Discovery: an empty GET with no authentication. The Report carries the engine, its boots and its time.
        let (engine, boots, time) = self.discover()?;
        let mut last = String::new();
        for (protocol, privacy) in [(AuthenticationProtocol::Sha1, true), (AuthenticationProtocol::Md5, true), (AuthenticationProtocol::Sha1, false), (AuthenticationProtocol::Md5, false)] {
            let key = usm::localized_key(protocol, password.as_bytes(), &engine);
            self.security = Security::V3(V3 { engine: engine.clone(), boots, time, at: Instant::now(), user: user.as_bytes().to_vec(), protocol, privacy: privacy.then(|| key.clone()), key });
            match self.request(Pdu::new(pdu::GETNEXT, next_id(), vec![(Oid(ROOT.to_vec()), Value::Null)])) {
                Ok(_) => return Ok(()),
                Err(error) => last = error,
            }
            if last.contains("unknown user") {
                break;
            }
        }
        Err(format!("SNMPv3 user {user}: {last}"))
    }

    /// Sends the discovery GET and gives the engine identifier, its boots and its time. Why: v3 keys and messages need them.
    fn discover(&mut self) -> Result<(Vec<u8>, i64, i64), String> {
        let message_id = next_id();
        let usm = Usm::default();
        let scoped = pdu::scoped_pdu(&[], &Pdu::new(pdu::GET, next_id(), Vec::new()));
        let out = pdu::version_3_encode(message_id, FLAG_REPORTABLE, &usm, Data::Plain(&scoped));
        let reply = self.exchange(&out.bytes, |datagram| pdu::version_3_decode(datagram).map(|message| message.message_id == message_id).unwrap_or(false))?;
        let report = pdu::version_3_decode(&reply)?;
        if report.usm.engine_id.is_empty() {
            return Err("SNMPv3 discovery: no engine ID in the report".into());
        }
        Ok((report.usm.engine_id, report.usm.boots, report.usm.time))
    }

    /// Sends `message` and waits for the datagram that `mine` accepts. It sends again after each timeout (`retries`).
    ///
    /// Why: UDP can lose a datagram, and an old reply must not be taken for this one.
    fn exchange(&self, message: &[u8], mine: impl Fn(&[u8]) -> bool) -> Result<Vec<u8>, String> {
        let mut buffer = vec![0u8; 65535];
        for _ in 0..=self.retries {
            self.socket.send(message).map_err(|error| error.to_string())?;
            let until = Instant::now() + self.timeout;
            loop {
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                let _ = self.socket.set_read_timeout(Some(left));
                match self.socket.recv(&mut buffer) {
                    Ok(length) if mine(&buffer[..length]) => return Ok(buffer[..length].to_vec()),
                    Ok(_) => continue,
                    Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => break,
                    Err(error) => return Err(error.to_string()),
                }
            }
        }
        Err("no answer".into())
    }

    /// Sends one request and gives its response PDU (Protocol Data Unit). An SNMP error is an Err.
    ///
    /// Why: the walk and the login use it. On "not in time window" it tries once more with the agent's new clock.
    pub fn request(&mut self, mut request: Pdu) -> Result<Pdu, String> {
        let result = self.request_once(&request);
        // A v3 engine that started again, or whose clock moved, answers "not in time window" with its clock. Try once more.
        if let Err(error) = &result {
            if error.starts_with("not in time window") {
                request.id = next_id();
                return self.request_once(&request);
            }
        }
        result
    }

    /// Sends one request in the session's security and gives the response. Why: `request` adds the second try.
    fn request_once(&mut self, request: &Pdu) -> Result<Pdu, String> {
        let response = match self.security.clone() {
            Security::Community(version, community) => {
                let message = pdu::community_encode(version, &community, request);
                let id = request.id;
                let reply = self.exchange(&message, |datagram| pdu::community_decode(datagram).map(|(_, _, answer)| answer.id == id).unwrap_or(false))?;
                pdu::community_decode(&reply)?.2
            }
            Security::V3(version_3) => self.request_version_3(&version_3, request)?,
        };
        if response.tag == pdu::REPORT {
            return Err(report_reason(&response));
        }
        if response.error_status != pdu::NO_ERROR {
            return Err(format!("error-status {} at {}", response.error_status, response.error_index));
        }
        Ok(response)
    }

    /// Sends one SNMPv3 request: it encrypts, signs, checks the digest of the reply and decrypts it.
    ///
    /// Why: v3 needs the USM (User-based Security Model) steps on each message. It keeps the agent's clock for the next request.
    fn request_version_3(&mut self, version_3: &V3, request: &Pdu) -> Result<Pdu, String> {
        let message_id = next_id();
        let time = version_3.time + version_3.at.elapsed().as_secs() as i64;
        let mut usm = Usm { engine_id: version_3.engine.clone(), boots: version_3.boots, time, user: version_3.user.clone(), authentication_parameters: vec![0; 12], privacy_parameters: Vec::new() };
        let scoped = pdu::scoped_pdu(&version_3.engine, request);
        let mut flags = FLAG_AUTHENTICATION | FLAG_REPORTABLE;
        let encrypted;
        let data = if let Some(privacy_key) = &version_3.privacy {
            self.salt = self.salt.wrapping_add(1);
            let salt = self.salt.to_be_bytes();
            usm.privacy_parameters = salt.to_vec();
            flags |= FLAG_PRIV;
            encrypted = usm::encrypt(privacy_key, version_3.boots as u32, time as u32, &salt, &scoped);
            Data::Encrypted(&encrypted)
        } else {
            Data::Plain(&scoped)
        };
        let mut out = pdu::version_3_encode(message_id, flags, &usm, data);
        usm::sign(version_3.protocol, &version_3.key, &mut out.bytes, out.authentication_at.ok_or("no auth octets")?);
        let reply = self.exchange(&out.bytes, |datagram| pdu::version_3_decode(datagram).map(|message| message.message_id == message_id).unwrap_or(false))?;
        let message = pdu::version_3_decode(&reply)?;
        // Keep the agent's clock as it is now, for the next request.
        if let Security::V3(state) = &mut self.security {
            if message.usm.boots > 0 || message.usm.time > 0 {
                state.boots = message.usm.boots;
                state.time = message.usm.time;
                state.at = Instant::now();
            }
        }
        let authenticated = message.flags & FLAG_AUTHENTICATION != 0;
        if authenticated {
            let at = message.authentication_at.ok_or("reply: no auth octets")?;
            if !usm::verify(version_3.protocol, &version_3.key, &reply, at) {
                return Err("reply: wrong digest".into());
            }
        }
        let plain;
        let scoped = match message.data {
            Data::Plain(scoped) => scoped,
            Data::Encrypted(encrypted) => {
                let privacy_key = version_3.privacy.as_ref().ok_or("reply encrypted, no privacy key")?;
                let salt: [u8; 8] = message.usm.privacy_parameters.as_slice().try_into().map_err(|_| "reply: bad salt")?;
                plain = usm::decrypt(privacy_key, message.usm.boots as u32, message.usm.time as u32, &salt, encrypted);
                &plain
            }
        };
        let answer = pdu::scoped_decode(scoped)?.1;
        // Only a report may come with no digest (RFC 3414: an agent that does not know the user has no key to sign with). A
        // response with none can come from any machine that writes this agent's address on its datagram.
        if !authenticated && answer.tag != pdu::REPORT {
            return Err("reply: not signed".into());
        }
        Ok(answer)
    }

    /// Gives the whole tree under `root`, in order, to its end: GETBULK (v2c, v3) or GETNEXT (v1).
    ///
    /// Why: the user asked to read all the items in the tree. It stops at 100 000 objects, 180 seconds or MOST_BYTES.
    /// `progress` gets the count after each reply.
    pub fn walk(&mut self, root: &Oid, progress: impl FnMut(usize)) -> Result<Vec<(Oid, Value)>, String> {
        self.walk_within(root, MOST_BYTES, progress)
    }

    /// `walk`, with the most bytes of all the texts. Why: a test uses a small limit.
    fn walk_within(&mut self, root: &Oid, most_bytes: usize, mut progress: impl FnMut(usize)) -> Result<Vec<(Oid, Value)>, String> {
        let started = Instant::now();
        let mut bytes = 0;
        let bulk = !matches!(self.security, Security::Community(0, _));
        let mut out: Vec<(Oid, Value)> = Vec::new();
        let mut at = root.clone();
        'walk: loop {
            if out.len() >= MOST_OBJECTS || bytes > most_bytes || started.elapsed() > LONGEST_WALK {
                break;
            }
            let mut request = Pdu::new(if bulk { pdu::GETBULK } else { pdu::GETNEXT }, next_id(), vec![(at.clone(), Value::Null)]);
            if bulk {
                // GETBULK carries non-repeaters and max-repetitions in these two fields.
                request.error_status = 0;
                request.error_index = 25;
            }
            let response = match self.request(request) {
                Ok(response) => response,
                // v1 gives noSuchName at the end of the tree.
                Err(error) if !bulk && error.starts_with("error-status 2") => break,
                Err(error) if out.is_empty() => return Err(error),
                Err(error) => {
                    crate::event(format!("walk stopped after {} objects: {error}", out.len()));
                    break;
                }
            };
            if response.binds.is_empty() {
                break;
            }
            for (object_identifier, value) in response.binds {
                if value == Value::EndOfMib || !object_identifier.starts_with(root) || object_identifier <= at {
                    break 'walk;
                }
                at = object_identifier.clone();
                if let Value::Str(text) | Value::Opaque(text) = &value {
                    bytes += text.len();
                }
                out.push((object_identifier, value));
            }
            progress(out.len());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An agent on the loopback that answers one signed request with a response; `signed` tells if it signs it.
    fn answer_of(signed: bool) -> Result<Pdu, String> {
        let (agent, socket) = (UdpSocket::bind("127.0.0.1:0").unwrap(), UdpSocket::bind("127.0.0.1:0").unwrap());
        socket.connect(agent.local_addr().unwrap()).unwrap();
        agent.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let (protocol, key) = (AuthenticationProtocol::Sha1, vec![7u8; 20]);
        let agent_key = key.clone();
        let agent = std::thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            let (length, from) = agent.recv_from(&mut buffer).unwrap();
            let message = pdu::version_3_decode(&buffer[..length]).unwrap();
            let Data::Plain(scoped) = message.data else { panic!("not encrypted") };
            let mut response = pdu::scoped_decode(scoped).unwrap().1;
            response.tag = pdu::RESPONSE;
            let scoped = pdu::scoped_pdu(b"engine", &response);
            let usm = Usm { engine_id: b"engine".to_vec(), boots: 1, time: 1, user: b"desk".to_vec(), authentication_parameters: if signed { vec![0; 12] } else { Vec::new() }, privacy_parameters: Vec::new() };
            let mut out = pdu::version_3_encode(message.message_id, if signed { FLAG_AUTHENTICATION } else { 0 }, &usm, Data::Plain(&scoped));
            if signed {
                usm::sign(protocol, &agent_key, &mut out.bytes, out.authentication_at.unwrap());
            }
            agent.send_to(&out.bytes, from).unwrap();
        });
        let security = Security::V3(V3 { engine: b"engine".to_vec(), boots: 1, time: 1, at: Instant::now(), user: b"desk".to_vec(), protocol, key, privacy: None });
        let mut session = Session { socket, security, timeout: Duration::from_secs(5), retries: 0, salt: 1 };
        let answer = session.request(Pdu::new(pdu::GET, next_id(), vec![(Oid(vec![1, 3, 6]), Value::Null)]));
        agent.join().unwrap();
        answer
    }

    /// A walk stops when the texts are larger than the limit, although the agent always has one more object.
    #[test]
    fn a_walk_stops_at_its_limit_of_bytes() {
        let (agent, socket) = (UdpSocket::bind("127.0.0.1:0").unwrap(), UdpSocket::bind("127.0.0.1:0").unwrap());
        socket.connect(agent.local_addr().unwrap()).unwrap();
        agent.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        std::thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            for number in 1..=50u32 {
                let Ok((length, from)) = agent.recv_from(&mut buffer) else { return };
                let (version, community, mut response) = pdu::community_decode(&buffer[..length]).unwrap();
                (response.tag, response.error_status, response.error_index) = (pdu::RESPONSE, 0, 0);
                response.binds = vec![(Oid(vec![1, 3, 6, number]), Value::Str(vec![b'a'; 1000]))];
                agent.send_to(&pdu::community_encode(version, &community, &response), from).unwrap();
            }
        });
        let mut session = Session { socket, security: Security::Community(1, b"public".to_vec()), timeout: Duration::from_secs(2), retries: 0, salt: 1 };
        assert_eq!(session.walk_within(&Oid(vec![1, 3, 6]), 4500, |_| {}).unwrap().len(), 5);
    }

    /// A response with no digest is not taken from a session that signs.
    #[test]
    fn a_response_that_is_not_signed_is_refused() {
        assert!(answer_of(true).is_ok());
        assert_eq!(answer_of(false).unwrap_err(), "reply: not signed");
    }

    /// Checks the links: the default port, a port, a path, IPv6 (Internet Protocol version 6) and an empty link.
    #[test]
    fn links() {
        assert_eq!(address("snmp://127.0.0.1").unwrap().to_string(), "127.0.0.1:161");
        assert_eq!(address("127.0.0.1:1161").unwrap().port(), 1161);
        assert_eq!(address("udp:127.0.0.1:162/x").unwrap().port(), 162);
        assert_eq!(address("::1").unwrap().to_string(), "[::1]:161");
        assert!(address("").is_err());
    }
}
