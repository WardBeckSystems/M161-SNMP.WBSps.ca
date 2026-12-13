// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! The SNMP transmitter: an agent on UDP 161 (WBS_SNMP_PORT; 1161 when 161 is refused). It is read only, v1 and v2c,
//! with its community (`public` by default). It answers GET, GETNEXT and GETBULK over the tree that mib.rs builds.
//! SET gets notWritable.
//!
//! Why a separate file: the agent is one job, apart from the tree (mib.rs, tap_tree.rs) and the receivers. lib.rs
//! starts `serve` and reads the counters. The agent builds the tree only when asked for, max. once in 2 s. When
//! nobody asks, it does no work.

use crate::ber::{Oid, Value};
use crate::mib::Tree;
use crate::pdu::{self, Pdu};
use std::net::UdpSocket;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// The UDP port of the agent (0: not started). Why: GET /api/snmp and the devices list show it.
pub static PORT: AtomicU16 = AtomicU16::new(0);
/// The number of requests answered. Why: the face shows it in the tooltip of the transmitter.
pub static REQUESTS: AtomicU64 = AtomicU64::new(0);
/// The number of requests refused (v3, a wrong version or community). Why: the face shows it, for a wrong setup.
pub static REFUSED: AtomicU64 = AtomicU64::new(0);

/// The max. size of a reply, in bytes. Why: a GETBULK stops before it, so that the reply fits in one UDP datagram.
const MAX_REPLY: usize = 60_000;

/// Gives the kept tree and the time it was built. Why: many requests in a walk must not each build the tree.
fn cache() -> &'static Mutex<Option<(Instant, Arc<Tree>)>> {
    static C: OnceLock<Mutex<Option<(Instant, Arc<Tree>)>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(None))
}

/// Gives the tree now. It builds the tree again when it is 2 s old.
///
/// Why: the agent and GET /api/snmp?tree=tap need the tree, with values max. 2 s old.
pub fn tree() -> Arc<Tree> {
    let mut c = cache().lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, t)) = c.as_ref() {
        if at.elapsed() < Duration::from_secs(2) {
            return t.clone();
        }
    }
    let t = Arc::new(crate::current_tree());
    *c = Some((Instant::now(), t.clone()));
    t
}

/// Forgets the kept tree, so that the next request builds it again.
///
/// Why: a MIB added, removed, walked or switched to RETRANSMIT changes the tree at once.
pub fn stale() {
    *cache().lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Gives the answer to one request PDU over `tree`. In v1, the errors are noSuchName, and Counter64 is skipped.
///
/// Why: the agent sends this answer. It is a separate function, so that the tests can check it without a socket.
pub fn answer(tree: &Tree, req: &Pdu, v1: bool) -> Pdu {
    let mut r = Pdu::new(pdu::RESPONSE, req.id, Vec::new());
    let next_of = |o: &Oid| -> Option<(Oid, Value)> {
        use std::ops::Bound::{Excluded, Unbounded};
        tree.range((Excluded(o.clone()), Unbounded)).find(|(_, v)| !(v1 && matches!(v, Value::Counter64(_)))).map(|(k, v)| (k.clone(), v.clone()))
    };
    match req.tag {
        pdu::GET => {
            for (i, (o, _)) in req.binds.iter().enumerate() {
                match tree.get(o) {
                    Some(v) => r.binds.push((o.clone(), v.clone())),
                    None if v1 => return Pdu { a: pdu::NO_SUCH_NAME, b: i as i64 + 1, binds: req.binds.clone(), ..r },
                    None => {
                        // The object type is there (a prefix of an instance): noSuchInstance. Else: noSuchObject.
                        let near = next_of(o).is_some_and(|(k, _)| k.0.len() > o.0.len() && k.starts_with(&Oid(o.0[..o.0.len().saturating_sub(1)].to_vec())));
                        r.binds.push((o.clone(), if near { Value::NoSuchInstance } else { Value::NoSuchObject }));
                    }
                }
            }
        }
        pdu::GETNEXT => {
            for (i, (o, _)) in req.binds.iter().enumerate() {
                match next_of(o) {
                    Some(kv) => r.binds.push(kv),
                    None if v1 => return Pdu { a: pdu::NO_SUCH_NAME, b: i as i64 + 1, binds: req.binds.clone(), ..r },
                    None => r.binds.push((o.clone(), Value::EndOfMib)),
                }
            }
        }
        pdu::GETBULK if !v1 => {
            let non = (req.a.max(0) as usize).min(req.binds.len());
            let reps = req.b.clamp(0, 200) as usize;
            let mut size = 0usize;
            let mut add = |r: &mut Pdu, kv: (Oid, Value)| -> bool {
                size += kv.0.0.len() * 2 + 16 + match &kv.1 { Value::Str(b) | Value::Opaque(b) => b.len(), _ => 9 };
                r.binds.push(kv);
                size < MAX_REPLY
            };
            for (o, _) in &req.binds[..non] {
                let kv = next_of(o).unwrap_or((o.clone(), Value::EndOfMib));
                add(&mut r, kv);
            }
            let mut cur: Vec<Oid> = req.binds[non..].iter().map(|(o, _)| o.clone()).collect();
            'reps: for _ in 0..reps {
                let mut all_end = true;
                for c in cur.iter_mut() {
                    let kv = next_of(c).unwrap_or((c.clone(), Value::EndOfMib));
                    if kv.1 != Value::EndOfMib {
                        all_end = false;
                    }
                    *c = kv.0.clone();
                    if !add(&mut r, kv) {
                        break 'reps;
                    }
                }
                if all_end {
                    break;
                }
            }
        }
        pdu::SET => {
            return Pdu { a: if v1 { pdu::NO_SUCH_NAME } else { pdu::NOT_WRITABLE }, b: 1, binds: req.binds.clone(), ..r };
        }
        _ => return Pdu { a: pdu::GEN_ERR, b: 0, binds: req.binds.clone(), ..r },
    }
    r
}

/// Answers the requests on `sock` until the Tap stops.
///
/// Why: the agent thread runs this. It answers only while `serving()` is true and the community is correct.
pub fn serve(sock: UdpSocket) {
    let mut buf = vec![0u8; 65535];
    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
    loop {
        if wbs_common::is_shutting_down() {
            return;
        }
        let (n, from) = match sock.recv_from(&mut buf) {
            Ok(x) => x,
            Err(_) => continue,
        };
        if !crate::serving() {
            continue;
        }
        let msg = &buf[..n];
        let Ok((ver, community, req)) = pdu::community_decode(msg) else {
            // v3 and each other message: no answer (this transmitter is v1 / v2c).
            REFUSED.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        if ver > 1 || community != crate::community().as_bytes() {
            REFUSED.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        REQUESTS.fetch_add(1, Ordering::Relaxed);
        let t = tree();
        let rep = answer(&t, &req, ver == 0);
        let mut out = pdu::community_encode(ver, &community, &rep);
        if out.len() > MAX_REPLY + 4000 {
            out = pdu::community_encode(ver, &community, &Pdu { a: pdu::TOO_BIG, b: 0, binds: Vec::new(), ..rep });
        }
        let _ = sock.send_to(&out, from);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Gives a small tree of three objects. Why: the test needs a known tree.
    fn tree() -> Tree {
        let mut t = Tree::new();
        for (o, v) in [("1.3.6.1.2.1.1.1.0", "a"), ("1.3.6.1.2.1.1.5.0", "b"), ("1.3.6.1.4.1.32473.1.1.1.0", "c")] {
            t.insert(o.parse().unwrap(), Value::text(v));
        }
        t
    }

    /// Checks GET, GETNEXT, GETBULK, the end of the MIB in v1, and SET.
    #[test]
    fn get_next_bulk() {
        let t = tree();
        let o = |s: &str| s.parse::<Oid>().unwrap();
        let r = answer(&t, &Pdu::new(pdu::GET, 1, vec![(o("1.3.6.1.2.1.1.5.0"), Value::Null), (o("1.3.6.1.2.1.1.9.0"), Value::Null)]), false);
        assert_eq!(r.binds[0].1, Value::text("b"));
        assert!(r.binds[1].1.is_exception());
        let r = answer(&t, &Pdu::new(pdu::GETNEXT, 2, vec![(o("1.3.6.1"), Value::Null)]), false);
        assert_eq!(r.binds[0].0, o("1.3.6.1.2.1.1.1.0"));
        let mut b = Pdu::new(pdu::GETBULK, 3, vec![(o("1.3.6.1"), Value::Null)]);
        b.b = 10;
        let r = answer(&t, &b, false);
        assert_eq!(r.binds.len(), 4);
        assert_eq!(r.binds[3].1, Value::EndOfMib);
        let r = answer(&t, &Pdu::new(pdu::GETNEXT, 4, vec![(o("1.3.6.1.4.1.32473.1.1.1.0"), Value::Null)]), true);
        assert_eq!(r.a, pdu::NO_SUCH_NAME);
        let r = answer(&t, &Pdu::new(pdu::SET, 5, vec![(o("1.3.6.1.2.1.1.5.0"), Value::text("x"))]), false);
        assert_eq!(r.a, pdu::NOT_WRITABLE);
    }
}
