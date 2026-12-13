// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! The inputs of the transmitted tree: each Tap module's NMOS IS-12 device, the IS-07 tallies and the MIBs received.
//!
//! Why a separate file: the collection of the Tap's data is one job, apart from the layout of the tree (mib.rs) and
//! the agent (agent.rs). It is the only file that reads the IS-12 device model (the library wbs-nmos-model) and the
//! IS-07 tallies (the library wbs-tally): libraries, not the plugins (Ward-Beck-Audio-Tap #19). agent.rs calls
//! `current_tree`; lib.rs re-exports it.

use crate::mib;
use crate::store::state;
use serde_json::Value as Json;

/// Gives the name of an IS-12 object kind from its Debug form ("Monitor(\"…\")" → "monitor"), else "object".
///
/// Why: IS-12 can have kinds that this crate does not list (BCP-008 monitors, kinds to come). The crate must build
/// against IS-12 before and after such a kind is added.
fn kind_name(k: &wbs_nmos_model::model::Kind) -> &'static str {
    let d = format!("{k:?}");
    match d.split(['(', ' ', '{']).next().unwrap_or("") {
        "Monitor" => "monitor",
        _ => "object",
    }
}

/// Gives each Tap plugin as its NMOS IS-12 device, with each object, its value and its user label.
///
/// Why: the user asked for "a mib transmitter that is sending the data tree of the whole IS-12 control protocol". The
/// devices are built as IS-12 builds them, so that the oids are the same.
fn is12_devices() -> Vec<mib::Is12Dev> {
    use wbs_nmos_model::model::{Device, Kind};
    let host = wbs_sdp::host_name();
    let ver = env!("CARGO_PKG_VERSION");
    // The user labels that IS-12 controllers set (is12.json beside the log).
    let labels: Json = std::fs::read_to_string(std::env::var("WBS_IS12_FILE").map(Into::into).unwrap_or_else(|_| wbs_log::log_path().with_file_name("is12.json")))
        .ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(Json::Null);
    wbs_plugin::params::want();
    let all = wbs_plugin::params::all();
    let mut out = Vec::new();
    for p in wbs_plugin::plugins() {
        let name = p.name();
        if name.contains(['/', '.', ' ']) || name == "params" {
            continue;
        }
        let eps = p.endpoints();
        let paths: Vec<(&str, bool, bool)> = eps.iter().map(|e| (e.path.as_str(), e.get, e.post)).collect();
        let uuid = wbs_nmos_model::device_id(&host, name);
        let mut dev = Device::new(name, &uuid, &format!("{host}-{name}"), ver, &paths);
        let params: Vec<wbs_plugin::params::Param> = all.iter().filter(|e| e.param.module == name).map(|e| e.param.clone()).collect();
        dev.add_params(&params);
        let objs = dev.objs.values().map(|o| {
            let (kind, value, path) = match &o.kind {
                Kind::Block(m) => ("block", m.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" "), String::new()),
                Kind::DeviceManager => ("deviceManager", String::new(), String::new()),
                Kind::ClassManager => ("classManager", String::new(), String::new()),
                Kind::Endpoint { path, get, post } => ("endpoint", [(*get, "GET"), (*post, "POST")].iter().filter(|x| x.0).map(|x| x.1).collect::<Vec<_>>().join(" "), path.clone()),
                Kind::Param(p) => {
                    let v = all.iter().find(|e| e.param.path == p.path).map(|e| e.value.clone()).unwrap_or(Json::Null);
                    ("parameter", match v { Json::Null => String::new(), Json::String(s) => s, v => v.to_string() }, p.path.clone())
                }
                // Each other kind (the BCP-008 monitors of IS-12, kinds to come): its name only.
                #[allow(unreachable_patterns)]
                other => (kind_name(other), String::new(), String::new()),
            };
            mib::Is12Obj {
                oid: o.oid, role: o.role.clone(), class_id: o.class_id.iter().map(|x| x.to_string()).collect::<Vec<_>>().join("."), kind,
                description: o.description.clone(), owner: o.owner.unwrap_or(0), value, path,
                label: labels["labels"][name][o.oid.to_string()].as_str().unwrap_or("").to_string(),
            }
        }).collect();
        out.push(mib::Is12Dev { module: name.to_string(), href: wbs_nmos_model::href(name), objs });
    }
    out
}

/// Builds the whole transmitted tree now (agent.rs keeps it for 2 s).
///
/// Why: the agent and GET /api/snmp?tree=tap need the tree. It is built only when asked for, so that no request
/// gives no work.
pub fn current_tree() -> mib::Tree {
    let devices = is12_devices();
    let tallies: Vec<mib::Tally> = wbs_tally::all().into_iter().map(|t| mib::Tally { path: t.path, label: t.label, group: t.group, value: t.value, from: t.from.to_string(), at: t.at }).collect();
    let sources: Vec<mib::Source> = {
        let st = state();
        st.sources.iter().map(|s| {
            let w = st.walks.get(&s.id).cloned().unwrap_or_default();
            mib::Source { id: s.id, name: s.name.clone(), link: s.link.clone(), objects: w.tree.len(), state: if w.state.is_empty() { "waiting".into() } else { w.state.into() },
                          retransmit: s.retransmit, tree: if s.retransmit { (*w.tree).clone() } else { Vec::new() } }
        }).collect()
    };
    mib::build(&mib::root(), &mib::Inputs {
        host: wbs_sdp::host_name(), version: env!("CARGO_PKG_VERSION").into(), uptime_ticks: (crate::started().elapsed().as_millis() / 10) as u32,
        devices: &devices, tallies: &tallies, sources: &sources,
    })
}
