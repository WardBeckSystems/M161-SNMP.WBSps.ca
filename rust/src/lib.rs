// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! SNMP (Simple Network Management Protocol): a Tap plugin and an install option. The XTM (Ward-Beck XTM console) shows it as a tab of the Discovery bay.
//!
//! Why: the user asked for it (user, 2026-12-12: "I would like a SNMP module … a receiver that runs as
//! a plugin to the tap. it can take a link, and name and password and read all the items in the tree. there should be
//! a click button that enables the re-transmission of the MIB (Management Information Base) … everytime a mib is added a new module shows up", "a mib
//! transmitter that is sending the data tree of the whole IS-12 control protocol and tally status", "this SNMP module
//! should be an installation option"). It started from LikeDotAudio/APK.plugin.protocol.SNMP (its OID (Object Identifier) grammar).
//!
//! Receivers (receive.rs, client.rs): the module walks the whole tree of each MIB that the user adds (a link, a name,
//! a password). With no password, it uses v2c with the name as the community. With a password, it uses SNMPv3 (the
//! name is the user; SHA (Secure Hash Algorithm) / MD5, AES (Advanced Encryption Standard) 128-bit). Each MIB is a module of its own in the XTM. Its RETRANSMIT key puts its tree
//! into the transmitter, under its own arc.
//!
//! Transmitter (agent.rs, mib.rs, tap_tree.rs): an agent on UDP (User Datagram Protocol) 161, read only, v1 / v2c. It serves MIB-II system and
//! WBS-TAP-MIB: each Tap module as its NMOS (Networked Media Open Specifications) IS-12 device with each object (the IS-12 oids), each IS-07 tally and its
//! state, the MIBs received and the re-transmitted MIBs.
//!
//! The Tap runs it only when the user chose it: `"snmp": true` in tap.json (the installers' --snmp / -Snmp, asked on a
//! new install). WBS_SNMP=1 / 0 overrides it. When it is not installed, nothing starts, and /api/snmp says so.
//!
//! This file holds the install switch, the API (Application Programming Interface), the devices list and the start. Other files:
//! - store.rs: the shared state, snmp.json and the events.
//! - receive.rs: the walk threads.
//! - client.rs: the SNMP session to one agent.
//! - tap_tree.rs: the IS-12 devices, the IS-07 tallies and the MIBs, collected for the transmitted tree.
//! - mib.rs: the layout of the transmitted tree (WBS-TAP-MIB).
//! - agent.rs: the agent on UDP.
//! - ber.rs, pdu.rs, usm.rs: the SNMP wire format and the v3 security.
//! - plugin.rs: the plugin that connects the crate to the Tap host.
//!
//! API:
//! - GET  /api/snmp: {installed, transmit, sources, events}
//! - GET  /api/snmp?tree=<id|tap>[&from=<oid>][&limit=n]: the rows of a walked tree (tap: the transmitted tree)
//! - GET  /api/snmp/mib: WBS-TAP-MIB, the MIB module of the transmitter (text)
//! - POST /api/snmp: {"add": {link, name, password}} | {"remove": id} | {"walk": id} | {"retransmit": {id, on}}
//!   | {"transmit": true or false} | {"community": text}
//!
//! The Tap keeps the settings in snmp.json beside the log. The file holds the passwords, so only the user can read it.
//!
//! # Build with it
//!
//! ```
//! // Ask for one object and answer from a tree of your own. No network, no Tap.
//! use wbs_snmp::ber::{Oid, Value};
//! use wbs_snmp::{agent, mib::Tree, pdu::{self, Pdu}};
//!
//! let name: Oid = "1.3.6.1.2.1.1.5.0".parse().unwrap(); // sysName.0
//! let tree = Tree::from([(name.clone(), Value::text("BENCH"))]);
//!
//! let ask = Pdu::new(pdu::GET, 1, [(name, Value::Null)].into());
//! let wire = pdu::community_encode(1, b"public", &ask); // v2c: send these bytes over the network
//!
//! let (version, _community, request) = pdu::community_decode(&wire).unwrap();
//! let reply = agent::answer(&tree, &request, version == 0);
//! assert_eq!(reply.binds[0].1, Value::text("BENCH"));
//! ```

pub mod agent;
pub mod ber;
pub mod client;
pub mod mib;
pub mod pdu;
pub mod plugin;
mod receive;
mod store;
mod tap_tree;
pub mod usm;
pub use plugin::plug;
pub use receive::walk;
pub(crate) use store::{event, save, state};
pub use store::{SourceConfiguration, Walk};
pub use tap_tree::current_tree;

use ber::{Oid, Value};
use serde_json::{json, Map, Value as Json};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

/// True when SNMP is installed: WBS_SNMP=1 / 0, else tap.json "snmp" (false when it is not there).
///
/// Why: the user asked for SNMP as an install option. Without it, nothing starts and nothing listens.
pub fn installed() -> bool {
    match std::env::var("WBS_SNMP").ok().as_deref().map(str::trim) {
        Some("1") | Some("true") => true,
        Some("0") | Some("false") => false,
        _ => wbs_common::profile::configuration().rest.get("snmp").and_then(|setting| setting.as_bool()).unwrap_or(false),
    }
}

/// True when the transmitter answers: SNMP is installed, TRANSMIT is on, and the install profile serves the network.
///
/// Why: the agent, the API and the devices list must agree on when the agent answers.
pub fn serving() -> bool {
    installed() && state().transmit && wbs_common::profile::gates().announce
}

/// Gives the community of the transmitter. Why: the agent refuses each request with another community.
pub fn community() -> String {
    state().community.clone()
}

/// Gives the time of the first call (from `start`). Why: sysUpTime and wbsTapUpTime count from it.
pub(crate) fn started() -> Instant {
    static STARTED: OnceLock<Instant> = OnceLock::new();
    *STARTED.get_or_init(Instant::now)
}

// ---- the API ----

/// Gives one page of a tree: at most `limit` rows after `from`, and the OID to ask from for the next page (None at the end).
///
/// Why: a tree can have 100 000 objects. The face reads it 400 rows at a time while the user scrolls.
fn rows(tree: &[(Oid, Value)], from: Option<&Oid>, limit: usize) -> (Vec<Json>, Option<String>) {
    let root = mib::root();
    let start = from.map(|from_identifier| tree.partition_point(|(object_identifier, _)| object_identifier <= from_identifier)).unwrap_or(0);
    let list: Vec<Json> = tree[start..]
        .iter()
        .take(limit)
        .map(|(object_identifier, value)| json!({"oid": object_identifier.to_string(), "name": mib::name_of(object_identifier, &root), "type": value.kind(), "value": value.show()}))
        .collect();
    let next = (start + limit < tree.len()).then(|| tree[start + limit - 1].0.to_string());
    (list, next)
}

/// Gives the reply of GET /api/snmp: the transmitter, the MIBs and the events, or one page of a tree with `tree=`.
///
/// Why: the face polls it while it shows. A MIB not walked since the Tap started is walked now, because someone looks.
pub fn status(query: &str) -> Json {
    if !installed() {
        return json!({"installed": false, "hint": "SNMP is an install option: install the Tap again with --snmp (Windows: -Snmp), or WBS_SNMP=1"});
    }
    if let Some(tree_key) = wbs_plugin::reply::query_value(query, "tree") {
        let from = wbs_plugin::reply::query_value(query, "from").and_then(|from_text| from_text.parse::<Oid>().ok());
        let limit = wbs_plugin::reply::query_integer(query, "limit", 400).unwrap_or(400).clamp(1, 5000) as usize;
        let (tree, name): (Arc<Vec<(Oid, Value)>>, String) = if tree_key == "tap" {
            (Arc::new(agent::tree().iter().map(|(key, value)| (key.clone(), value.clone())).collect()), "TAP".into())
        } else {
            let id: u32 = tree_key.parse().unwrap_or(0);
            let need_walk = {
                let st = state();
                st.sources.iter().any(|source| source.id == id) && !st.walks.contains_key(&id)
            };
            if need_walk {
                walk(id);
            }
            let st = state();
            let walked_tree = st.walks.get(&id).map(|walked| walked.tree.clone()).unwrap_or_default();
            (walked_tree, st.sources.iter().find(|source| source.id == id).map(|source| source.name.clone()).unwrap_or_default())
        };
        let (list, next) = rows(&tree, from.as_ref(), limit);
        return json!({"installed": true, "tree": tree_key, "name": name, "total": tree.len(), "rows": list, "next": next});
    }
    // Walk now each MIB not walked since the Tap started: someone looks (the face polls only while it shows).
    let unwalked: Vec<u32> = {
        let st = state();
        st.sources.iter().filter(|source| !st.walks.contains_key(&source.id)).map(|source| source.id).collect()
    };
    unwalked.into_iter().for_each(walk);
    let st = state();
    let sources: Vec<Json> = st.sources.iter().map(|source| {
        let walked = st.walks.get(&source.id).cloned().unwrap_or_default();
        json!({"id": source.id, "name": source.name, "link": source.link, "user": source.user, "has_password": !source.password.is_empty(), "retransmit": source.retransmit,
               "state": if walked.state.is_empty() { "waiting" } else { walked.state }, "error": walked.error, "security": walked.security, "objects": walked.tree.len(),
               "progress": walked.progress, "at": walked.at, "arc": mib::root().child(&[6, source.id]).to_string()})
    }).collect();
    let events: Vec<Json> = st.events.iter().map(|(time, message)| json!({"t": time, "msg": message})).collect();
    let (transmit, community) = (st.transmit, st.community.clone());
    drop(st);
    let port = agent::PORT.load(std::sync::atomic::Ordering::Relaxed);
    json!({
        "installed": true,
        "transmit": {"on": transmit, "serving": serving() && port > 0, "port": port, "community": community, "root": mib::root().to_string(),
                     "versions": ["v1", "v2c"], "requests": agent::REQUESTS.load(std::sync::atomic::Ordering::Relaxed),
                     "refused": agent::REFUSED.load(std::sync::atomic::Ordering::Relaxed), "announce": wbs_common::profile::gates().announce},
        "sources": sources,
        "events": events,
    })
}

/// Applies POST /api/snmp: add, remove, walk, retransmit, transmit or community. The reply is the GET reply.
///
/// Why: the face's keys and the add form send their changes here. Errors: SNMP is not installed, or a field is not
/// correct.
pub fn control(body: &Map<String, Json>) -> Result<Json, String> {
    if !installed() {
        return Err("SNMP is not installed: install the Tap again with --snmp (Windows: -Snmp)".into());
    }
    let text_of = |object: &Json, key: &str| object.get(key).and_then(|field| field.as_str()).unwrap_or("").trim().to_string();
    if let Some(added) = body.get("add") {
        let link = text_of(added, "link");
        client::address(&link)?;
        let (user, password) = (text_of(added, "name"), added.get("password").and_then(|field| field.as_str()).unwrap_or("").to_string());
        if !password.is_empty() && password.len() < 8 {
            return Err("an SNMPv3 password is 8 characters or more".into());
        }
        let id = {
            let mut st = state();
            let id = st.sources.iter().map(|source| source.id).max().unwrap_or(0) + 1;
            st.sources.push(SourceConfiguration { id, name: receive::default_name(&link), link: link.clone(), user, password, retransmit: false });
            save(&st);
            id
        };
        event(format!("added {link}"));
        walk(id);
        agent::stale();
    } else if let Some(id) = body.get("remove").and_then(|field| field.as_u64()) {
        let mut st = state();
        st.sources.retain(|source| source.id != id as u32);
        st.walks.remove(&(id as u32));
        save(&st);
        drop(st);
        agent::stale();
    } else if let Some(id) = body.get("walk").and_then(|field| field.as_u64()) {
        walk(id as u32);
    } else if body.contains_key("retransmit") {
        // Another agent's MIB is not the Tap's data: no protocol sends it on (user, 2026-12-17: "control protocols only
        // pass on real data not data from others"); only LOGIC's Scratch blocks may pass a value on.
        return Err("retransmit: removed; another device's data goes on only through LOGIC".into());
    } else if let Some(on) = body.get("transmit").and_then(|field| field.as_bool()) {
        let mut st = state();
        st.transmit = on;
        save(&st);
        drop(st);
        event(format!("transmitter {}", if on { "on" } else { "off" }));
    } else if let Some(community) = body.get("community").and_then(|field| field.as_str()) {
        let community = community.trim();
        if community.is_empty() {
            return Err("a community of one character or more".into());
        }
        let mut st = state();
        st.community = community.to_string();
        save(&st);
    } else {
        return Err("expected add, remove, walk, retransmit, transmit or community".into());
    }
    Ok(status(""))
}

/// Gives the devices of SNMP (GET /api/plugins): the agent, and one receiver for each MIB. None when not installed.
///
/// Why: the devices list and NMOS show the agent and each receiver.
pub fn devices() -> Vec<wbs_plugin::Device> {
    if !installed() {
        return Vec::new();
    }
    let port = agent::PORT.load(std::sync::atomic::Ordering::Relaxed);
    let mut devices = vec![wbs_plugin::Device {
        id: "agent".into(), label: "SNMP AGENT".into(), kind: "snmp-agent".into(), on: serving() && port > 0,
        endpoints: vec!["/api/snmp#transmit".into(), "/api/snmp/mib".into()], extra: json!({"port": port, "root": mib::root().to_string()}), ..Default::default()
    }];
    let st = state();
    for source in &st.sources {
        let walked = st.walks.get(&source.id);
        devices.push(wbs_plugin::Device {
            id: format!("mib{}", source.id), label: source.name.clone(), kind: "snmp-receiver".into(), on: walked.is_some_and(|walked| walked.state == "ok"),
            endpoints: vec![format!("/api/snmp#retransmit:{}", source.id)],
            extra: json!({"link": source.link, "objects": walked.map(|walked| walked.tree.len()).unwrap_or(0), "retransmit": source.retransmit}),
            ..Default::default()
        });
    }
    devices
}

/// Starts the agent on UDP 161 (WBS_SNMP_PORT; 1161 when 161 is refused) and the re-walk thread.
///
/// Why: the host calls it once. When SNMP is not installed, it only writes that to the log.
pub fn start() {
    started();
    if !installed() {
        wbs_log::information("SNMP", "not installed (tap.json \"snmp\": false): nothing started");
        return;
    }
    let want: u16 = std::env::var("WBS_SNMP_PORT").ok().and_then(|setting| setting.trim().parse().ok()).unwrap_or(161);
    // every interface only where the profile's firewall opens UDP 161 (full, lab: linux/tap-ports.tsv, Tap #83)
    let ip = wbs_common::profile::bind_ip("snmp", None);
    let bound = std::net::UdpSocket::bind((ip, want)).or_else(|error| {
        if want == 161 {
            wbs_log::warn("SNMP", &format!("UDP 161: {error}; on 1161 instead (the installer's setcap gives 161)"));
            std::net::UdpSocket::bind((ip, 1161))
        } else {
            Err(error)
        }
    });
    match bound {
        Ok(socket) => {
            let port = socket.local_addr().map(|address| address.port()).unwrap_or(want);
            agent::PORT.store(port, std::sync::atomic::Ordering::Relaxed);
            event(format!("transmitter on UDP {ip}:{port}, root {}", mib::root()));
            std::thread::Builder::new().name("snmp-agent".into()).spawn(move || agent::serve(socket)).ok();
        }
        Err(error) => event(format!("transmitter not started: UDP {want}: {error}")),
    }
    std::thread::Builder::new().name("snmp-rewalk".into()).spawn(receive::rewalker).ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checks the pages of `rows`: the size of a page and the OID of the next page.
    #[test]
    fn rows_page() {
        let tree: Vec<(Oid, Value)> = (1..=5).map(|last_arc| (Oid(vec![1, 3, 6, 1, last_arc]), Value::Int(last_arc as i64))).collect();
        let (page, next) = rows(&tree, None, 2);
        assert_eq!(page.len(), 2);
        assert_eq!(next.as_deref(), Some("1.3.6.1.2"));
        let (page, next) = rows(&tree, Some(&"1.3.6.1.4".parse().unwrap()), 10);
        assert_eq!((page.len(), next), (1, None));
    }
}
