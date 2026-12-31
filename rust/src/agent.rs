// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! The SNMP (Simple Network Management Protocol) transmitter: an agent on UDP (User Datagram Protocol) 161
//! (WBS_SNMP_PORT; 1161 when 161 is refused). It is read only, v1 and v2c, with its community (`public` by default).
//! It answers GET, GETNEXT (SNMP GetNextRequest) and GETBULK (SNMP GetBulkRequest) over the tree that mib.rs builds.
//! SET gets notWritable.
//!
//! Why a separate file: the agent is one job, apart from the tree (mib.rs, tap_tree.rs) and the receivers. lib.rs
//! starts `serve` and reads the counters. The agent builds the tree only when asked for, at most once in 2 seconds.
//! When nobody asks, it does no work.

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

/// The largest size of a reply, in bytes. Why: a GETBULK stops before it, so that the reply fits in one UDP datagram.
const LARGEST_REPLY: usize = 60_000;

/// Gives the kept tree and the time it was built. Why: many requests in a walk must not each build the tree.
fn cache() -> &'static Mutex<Option<(Instant, Arc<Tree>)>> {
    static CACHE: OnceLock<Mutex<Option<(Instant, Arc<Tree>)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

/// Gives the tree now. It builds the tree again when it is 2 seconds old.
///
/// Why: the agent and GET /api/snmp?tree=tap need the tree, with values at most 2 seconds old.
pub fn tree() -> Arc<Tree> {
    let mut cached = cache().lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some((at, kept_tree)) = cached.as_ref() {
        if at.elapsed() < Duration::from_secs(2) {
            return kept_tree.clone();
        }
    }
    let built_tree = Arc::new(crate::current_tree());
    *cached = Some((Instant::now(), built_tree.clone()));
    built_tree
}

/// Forgets the kept tree, so that the next request builds it again.
///
/// Why: a MIB (Management Information Base) added, removed, walked or switched to RETRANSMIT changes the tree at once.
pub fn stale() {
    *cache().lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
}

/// Gives the answer to one request PDU (Protocol Data Unit) over `tree`. In v1, the errors are noSuchName, and Counter64 is skipped.
///
/// Why: the agent sends this answer. It is a separate function, so that the tests can check it without a socket.
pub fn answer(tree: &Tree, request: &Pdu, version_1: bool) -> Pdu {
    let mut response = Pdu::new(pdu::RESPONSE, request.id, Vec::new());
    let next_of = |object_identifier: &Oid| -> Option<(Oid, Value)> {
        use std::ops::Bound::{Excluded, Unbounded};
        tree.range((Excluded(object_identifier.clone()), Unbounded))
            .find(|(_, value)| !(version_1 && matches!(value, Value::Counter64(_))))
            .map(|(key, value)| (key.clone(), value.clone()))
    };
    match request.tag {
        pdu::GET => {
            for (bind_index, (object_identifier, _)) in request.binds.iter().enumerate() {
                match tree.get(object_identifier) {
                    Some(value) => response.binds.push((object_identifier.clone(), value.clone())),
                    None if version_1 => return Pdu { error_status: pdu::NO_SUCH_NAME, error_index: bind_index as i64 + 1, binds: request.binds.clone(), ..response },
                    None => {
                        // The object type is there (a prefix of an instance): noSuchInstance. Else: noSuchObject.
                        let object_type = Oid(object_identifier.0[..object_identifier.0.len().saturating_sub(1)].to_vec());
                        let near = next_of(object_identifier).is_some_and(|(key, _)| key.0.len() > object_identifier.0.len() && key.starts_with(&object_type));
                        response.binds.push((object_identifier.clone(), if near { Value::NoSuchInstance } else { Value::NoSuchObject }));
                    }
                }
            }
        }
        pdu::GETNEXT => {
            for (bind_index, (object_identifier, _)) in request.binds.iter().enumerate() {
                match next_of(object_identifier) {
                    Some(next) => response.binds.push(next),
                    None if version_1 => return Pdu { error_status: pdu::NO_SUCH_NAME, error_index: bind_index as i64 + 1, binds: request.binds.clone(), ..response },
                    None => response.binds.push((object_identifier.clone(), Value::EndOfMib)),
                }
            }
        }
        pdu::GETBULK if !version_1 => {
            // In a GETBULK the two numbers are non-repeaters and max-repetitions.
            let non_repeaters = (request.error_status.max(0) as usize).min(request.binds.len());
            let repetitions = request.error_index.clamp(0, 200) as usize;
            let mut size = 0usize;
            let mut add = |response: &mut Pdu, binding: (Oid, Value)| -> bool {
                size += binding.0.0.len() * 2 + 16 + match &binding.1 { Value::Str(octets) | Value::Opaque(octets) => octets.len(), _ => 9 };
                response.binds.push(binding);
                size < LARGEST_REPLY
            };
            for (object_identifier, _) in &request.binds[..non_repeaters] {
                let binding = next_of(object_identifier).unwrap_or((object_identifier.clone(), Value::EndOfMib));
                add(&mut response, binding);
            }
            let mut current: Vec<Oid> = request.binds[non_repeaters..].iter().map(|(object_identifier, _)| object_identifier.clone()).collect();
            'repetitions: for _ in 0..repetitions {
                let mut all_end = true;
                for current_identifier in current.iter_mut() {
                    let binding = next_of(current_identifier).unwrap_or((current_identifier.clone(), Value::EndOfMib));
                    if binding.1 != Value::EndOfMib {
                        all_end = false;
                    }
                    *current_identifier = binding.0.clone();
                    if !add(&mut response, binding) {
                        break 'repetitions;
                    }
                }
                if all_end {
                    break;
                }
            }
        }
        pdu::SET => {
            return Pdu { error_status: if version_1 { pdu::NO_SUCH_NAME } else { pdu::NOT_WRITABLE }, error_index: 1, binds: request.binds.clone(), ..response };
        }
        _ => return Pdu { error_status: pdu::GENERAL_ERROR, error_index: 0, binds: request.binds.clone(), ..response },
    }
    response
}

/// Answers the requests on `socket` until the Tap stops.
///
/// Why: the agent thread runs this. It answers only while `serving()` is true and the community is correct.
pub fn serve(socket: UdpSocket) {
    let mut buffer = vec![0u8; 65535];
    let _ = socket.set_read_timeout(Some(Duration::from_millis(500)));
    loop {
        if wbs_common::is_shutting_down() {
            return;
        }
        let (length, from) = match socket.recv_from(&mut buffer) {
            Ok(received) => received,
            Err(_) => continue,
        };
        if !crate::serving() {
            continue;
        }
        let message = &buffer[..length];
        let Ok((version, community, request)) = pdu::community_decode(message) else {
            // v3 and each other message: no answer (this transmitter is v1 / v2c).
            REFUSED.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        if version > 1 || community != crate::community().as_bytes() {
            REFUSED.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        REQUESTS.fetch_add(1, Ordering::Relaxed);
        // Why: the tree asks every plugin; one that fails must not end the agent
        let Some(current_tree) = wbs_common::guard(tree) else { continue };
        let response = answer(&current_tree, &request, version == 0);
        let mut out = pdu::community_encode(version, &community, &response);
        if out.len() > LARGEST_REPLY + 4000 {
            out = pdu::community_encode(version, &community, &Pdu { error_status: pdu::TOO_BIG, error_index: 0, binds: Vec::new(), ..response });
        }
        let _ = socket.send_to(&out, from);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Gives a small tree of three objects. Why: the test needs a known tree.
    fn tree() -> Tree {
        let mut small_tree = Tree::new();
        for (object_identifier, text) in [("1.3.6.1.2.1.1.1.0", "a"), ("1.3.6.1.2.1.1.5.0", "b"), ("1.3.6.1.4.1.32473.1.1.1.0", "c")] {
            small_tree.insert(object_identifier.parse().unwrap(), Value::text(text));
        }
        small_tree
    }

    /// Checks GET, GETNEXT, GETBULK, the end of the MIB in v1, and SET.
    #[test]
    fn get_next_bulk() {
        let small_tree = tree();
        let identifier = |text: &str| text.parse::<Oid>().unwrap();
        let response = answer(&small_tree, &Pdu::new(pdu::GET, 1, vec![(identifier("1.3.6.1.2.1.1.5.0"), Value::Null), (identifier("1.3.6.1.2.1.1.9.0"), Value::Null)]), false);
        assert_eq!(response.binds[0].1, Value::text("b"));
        assert!(response.binds[1].1.is_exception());
        let response = answer(&small_tree, &Pdu::new(pdu::GETNEXT, 2, vec![(identifier("1.3.6.1"), Value::Null)]), false);
        assert_eq!(response.binds[0].0, identifier("1.3.6.1.2.1.1.1.0"));
        let mut bulk = Pdu::new(pdu::GETBULK, 3, vec![(identifier("1.3.6.1"), Value::Null)]);
        bulk.error_index = 10;
        let response = answer(&small_tree, &bulk, false);
        assert_eq!(response.binds.len(), 4);
        assert_eq!(response.binds[3].1, Value::EndOfMib);
        let response = answer(&small_tree, &Pdu::new(pdu::GETNEXT, 4, vec![(identifier("1.3.6.1.4.1.32473.1.1.1.0"), Value::Null)]), true);
        assert_eq!(response.error_status, pdu::NO_SUCH_NAME);
        let response = answer(&small_tree, &Pdu::new(pdu::SET, 5, vec![(identifier("1.3.6.1.2.1.1.5.0"), Value::text("x"))]), false);
        assert_eq!(response.error_status, pdu::NOT_WRITABLE);
    }
}
