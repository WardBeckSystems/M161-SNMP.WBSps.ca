// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! The shared state of the SNMP module, its settings in snmp.json and its event list.
//!
//! Why a separate file: the state and its file are one job, apart from the API (lib.rs), the walks (receive.rs) and
//! the transmitted tree (tap_tree.rs). All of those files use it. lib.rs re-exports `SourceCfg` and `Walk`.

use crate::ber::{Oid, Value};
use serde_json::{json, Value as Json};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use wbs_common::now_f64;

/// The max. number of events that the state keeps. Why: GET /api/snmp sends the list; it must not grow without end.
const EVENTS: usize = 100;

/// One MIB that the user added: its link, its name (community or v3 user) and its password.
///
/// Why: each MIB is one receiver and one module in the XTM. snmp.json keeps the list.
#[derive(Clone, Debug, PartialEq)]
pub struct SourceCfg {
    pub id: u32,
    /// The name of the module (the host, then the agent's sysName after the first walk).
    pub name: String,
    pub link: String,
    /// The community (v2c) or the SNMPv3 user.
    pub user: String,
    /// The SNMPv3 password (empty: v2c).
    pub password: String,
    pub retransmit: bool,
}

/// The result of the last walk of one MIB.
///
/// Why: the face shows the state and the tree of each MIB, and the transmitter re-transmits the tree.
#[derive(Clone, Debug, Default)]
pub struct Walk {
    /// "walking", "ok", "error", or empty (not walked yet).
    pub state: &'static str,
    pub error: String,
    /// The security that the session used ("v2c", "v1", "v3 SHA+AES" …).
    pub security: String,
    /// The time of the end of the walk (seconds since 1970).
    pub at: f64,
    /// The number of objects read so far.
    pub progress: usize,
    pub tree: Arc<Vec<(Oid, Value)>>,
}

/// The state of the module: the transmitter settings, the MIBs, their walks and the events.
///
/// Why: the API, the walk threads and the agent all read and change it under one lock.
pub(crate) struct State {
    pub transmit: bool,
    pub community: String,
    pub sources: Vec<SourceCfg>,
    pub walks: HashMap<u32, Walk>,
    /// (time, text), the newest last.
    pub events: VecDeque<(f64, String)>,
}

/// Gives the path of snmp.json: WBS_SNMP_FILE, else beside the Tap log. Why: the tests and the user can move it.
fn save_path() -> std::path::PathBuf {
    std::env::var("WBS_SNMP_FILE").map(Into::into).unwrap_or_else(|_| wbs_log::log_path().with_file_name("snmp.json"))
}

/// Locks the state. The first call reads snmp.json. A poisoned lock still gives the state.
///
/// Why: each part of the module uses the same state. The defaults are TRANSMIT on and the community `public`.
pub(crate) fn state() -> MutexGuard<'static, State> {
    static S: OnceLock<Mutex<State>> = OnceLock::new();
    S.get_or_init(|| {
        let v: Json = std::fs::read_to_string(save_path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(Json::Null);
        let s = |o: &Json, k: &str| o[k].as_str().unwrap_or("").to_string();
        let sources = v["sources"].as_array().map(|a| a.iter().filter_map(|o| Some(SourceCfg {
            id: o["id"].as_u64()? as u32, name: s(o, "name"), link: s(o, "link"), user: s(o, "user"), password: s(o, "password"),
            retransmit: false, // removed (lib.rs control): a saved true is not kept
        })).collect()).unwrap_or_default();
        Mutex::new(State {
            transmit: v["transmit"].as_bool().unwrap_or(true),
            community: v["community"].as_str().filter(|c| !c.is_empty()).unwrap_or("public").to_string(),
            sources,
            walks: HashMap::new(),
            events: VecDeque::new(),
        })
    })
    .lock()
    .unwrap_or_else(|e| e.into_inner())
}

/// Writes the settings and the MIBs (passwords too) to snmp.json, with mode 0600 on Unix.
///
/// Why: the MIBs must stay after a restart. The file holds the v3 passwords, so only the user can read it.
pub(crate) fn save(st: &State) {
    let src: Vec<Json> = st.sources.iter().map(|s| json!({"id": s.id, "name": s.name, "link": s.link, "user": s.user, "password": s.password, "retransmit": s.retransmit})).collect();
    let v = json!({"transmit": st.transmit, "community": st.community, "sources": src});
    let p = save_path();
    if let Err(e) = std::fs::write(&p, serde_json::to_string_pretty(&v).unwrap_or_default()) {
        wbs_log::warn("SNMP", &format!("save {}: {e}", p.display()));
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
    }
}

/// Writes an event to the Tap log and to the event list (max. 100).
///
/// Why: the face shows the last events (walks, errors, the transmitter). Do not call it while the state is locked.
pub(crate) fn event(msg: String) {
    wbs_log::info("SNMP", &msg);
    let mut st = state();
    st.events.push_back((now_f64(), msg));
    while st.events.len() > EVENTS {
        st.events.pop_front();
    }
}
