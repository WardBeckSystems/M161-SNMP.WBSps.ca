// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! The inputs of the transmitted tree: each Tap module's NMOS (Networked Media Open Specifications) IS-12
//! device, the IS-07 tallies and the MIBs (Management Information Bases) received.
//!
//! Why a separate file: the collection of the Tap's data is one job, apart from the layout of the tree (mib.rs) and
//! the agent (agent.rs). It is the only file that reads the IS-12 device model (the library wbs-nmos-model) and the
//! IS-07 tallies (the library wbs-tally): libraries, not the plugins (Ward-Beck-Audio-Tap #19). agent.rs calls
//! `current_tree`; lib.rs re-exports it.

use crate::mib;
use serde_json::Value as Json;

/// Gives the name of an IS-12 object kind from its Debug form ("Monitor(\"…\")" → "monitor"), else "object".
///
/// Why: IS-12 can have kinds that this crate does not list (`BCP-008` monitors, kinds to come). The crate must build
/// against IS-12 before and after such a kind is added.
fn kind_name(kind: &wbs_nmos_model::model::Kind) -> &'static str {
    let debug_form = format!("{kind:?}");
    match debug_form.split(['(', ' ', '{']).next().unwrap_or("") {
        "Monitor" => "monitor",
        _ => "object",
    }
}

/// Gives each Tap plugin as its NMOS IS-12 device, with each object, its value and its user label.
///
/// Why: the user asked for "a mib transmitter that is sending the data tree of the whole IS-12 control protocol". The
/// devices are built as IS-12 builds them, so that the oids are the same.
fn is12_devices() -> Vec<mib::Is12Device> {
    use wbs_nmos_model::model::{Device, Kind};
    let host = wbs_sdp::host_name();
    let version = env!("CARGO_PKG_VERSION");
    // The user labels that IS-12 controllers set (is12.json beside the log).
    let labels: Json = std::fs::read_to_string(std::env::var("WBS_IS12_FILE").map(Into::into).unwrap_or_else(|_| wbs_log::log_path().with_file_name("is12.json")))
        .ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or(Json::Null);
    wbs_plugin::params::want();
    let all = wbs_plugin::params::all();
    let mut out = Vec::new();
    for plugin in wbs_plugin::plugins() {
        let name = plugin.name();
        // Just the modules: never a protocol, never what other devices said (wbs_plugin::PROTOCOLS).
        if !wbs_plugin::device_served(name) {
            continue;
        }
        let endpoints = if wbs_plugin::endpoints_served(name) { plugin.endpoints() } else { Vec::new() };
        let paths: Vec<(&str, bool, bool)> = endpoints.iter().map(|endpoint| (endpoint.path.as_str(), endpoint.get, endpoint.post)).collect();
        let uuid = wbs_nmos_model::device_id(&host, name);
        let mut device = Device::new(name, &uuid, &format!("{host}-{name}"), version, &paths);
        let parameters: Vec<wbs_plugin::params::Parameter> = all.iter().filter(|entry| entry.param.module == name).map(|entry| entry.param.clone()).collect();
        device.add_parameters(&parameters);
        let objects = device.objects.values().map(|object| {
            let (kind, value, path) = match &object.kind {
                Kind::Block(members) => ("block", members.iter().map(|member| member.to_string()).collect::<Vec<_>>().join(" "), String::new()),
                Kind::DeviceManager => ("deviceManager", String::new(), String::new()),
                Kind::ClassManager => ("classManager", String::new(), String::new()),
                Kind::Endpoint { path, get, post } => ("endpoint", [(*get, "GET"), (*post, "POST")].iter().filter(|method| method.0).map(|method| method.1).collect::<Vec<_>>().join(" "), path.clone()),
                Kind::Param(parameter) => {
                    let current = all.iter().find(|entry| entry.param.path == parameter.path).map(|entry| entry.value.clone()).unwrap_or(Json::Null);
                    ("parameter", match current { Json::Null => String::new(), Json::String(text) => text, other => other.to_string() }, parameter.path.clone())
                }
                // Each other kind (the `BCP-008` monitors of IS-12, kinds to come): its name only.
                #[allow(unreachable_patterns)]
                other => (kind_name(other), String::new(), String::new()),
            };
            mib::Is12Object {
                oid: object.oid, role: object.role.clone(), class_id: object.class_id.iter().map(|number| number.to_string()).collect::<Vec<_>>().join("."), kind,
                description: object.description.clone(), owner: object.owner.unwrap_or(0), value, path,
                label: labels["labels"][name][object.oid.to_string()].as_str().unwrap_or("").to_string(),
            }
        }).collect();
        out.push(mib::Is12Device { module: name.to_string(), href: wbs_nmos_model::href(name), objects });
    }
    out
}

/// Builds the whole transmitted tree now (agent.rs keeps it for 2 seconds).
///
/// Why: the agent and GET /api/snmp?tree=tap need the tree. It is built only when asked for, so that no request
/// gives no work.
pub fn current_tree() -> mib::Tree {
    let devices = is12_devices();
    let tallies: Vec<mib::Tally> = wbs_tally::all()
        .into_iter()
        .map(|tally| mib::Tally { path: tally.path, label: tally.label, group: tally.group, value: tally.value, from: tally.from.to_string(), at: tally.at })
        .collect();
    // No source: the MIBs read from other agents (and their names and links) are not the Tap's data, so the
    // transmitted tree never holds them (user, 2026-12-17: "control protocols only pass on real data not data from
    // others"). They show on the receiver's face only.
    let sources: Vec<mib::Source> = Vec::new();
    mib::build(&mib::root(), &mib::Inputs {
        host: wbs_sdp::host_name(), version: env!("CARGO_PKG_VERSION").into(), uptime_ticks: (crate::started().elapsed().as_millis() / 10) as u32,
        devices: &devices, tallies: &tallies, sources: &sources,
    })
}
