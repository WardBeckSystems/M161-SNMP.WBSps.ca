// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! SNMP, a Tap plugin and an install option (user, 2026-12-12: "I would like a SNMP module … a receiver that runs as
//! a plugin to the tap. it can take a link, and name and password and read all the items in the tree. there should be
//! a click button that enables the re-transmission of the MIB … everytime a mib is added a new module shows up", "a mib
//! transmitter that is sending the data tree of the whole IS-12 control protocol and tally status", "this SNMP module
//! should be an installation option"). Started from LikeDotAudio/APK.plugin.protocol.SNMP (its OID grammar).
//!
//! Receivers (client.rs): each MIB added (a link, a name, a password) is walked whole: v2c with the name as the
//! community when there is no password, else SNMPv3 (the name the user; SHA / MD5, AES-128). Each is a module of its
//! own in the XTM; its RETRANSMIT key puts its tree into the transmitter under its own arc.
//!
//! Transmitter (agent.rs, mib.rs): an agent on UDP 161, read only, v1 / v2c: MIB-II system, and WBS-TAP-MIB: every
//! Tap module as its NMOS IS-12 device with every object (the IS-12 oids), every IS-07 tally and its state, the MIBs
//! received and the re-transmitted ones.
//!
//! Installed only when chosen: `"snmp": true` in tap.json (the installers' --snmp / -Snmp, asked on a new install),
//! WBS_SNMP=1 / 0 over it. Not installed: nothing starts, /api/snmp says so.
//!
//! GET  /api/snmp                     {installed, transmit, sources, events}
//! GET  /api/snmp?tree=<id|tap>[&from=<oid>][&limit=n]   the rows of a walked tree (tap: the transmitted one)
//! GET  /api/snmp/mib                 WBS-TAP-MIB, the transmitter's MIB module (text)
//! POST /api/snmp  {"add": {link, name, password}} | {"remove": id} | {"walk": id} | {"retransmit": {id, on}}
//!                 | {"transmit": bool} | {"community": text}
//! Saved in snmp.json beside the log (passwords too: the file is the user's alone).

pub mod agent;
pub mod ber;
pub mod client;
pub mod mib;
pub mod pdu;
pub mod plugin;
pub mod usm;
pub use plugin::plug;

use ber::{Oid, Value};
use serde_json::{json, Map, Value as Json};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};
use wbs_common::now_f64;

const EVENTS: usize = 100;
/// a re-transmitted MIB is walked again this often
const REWALK: Duration = Duration::from_secs(300);

/// Chosen at install (tap.json "snmp"), WBS_SNMP=1 / 0 over it.
pub fn installed() -> bool {
    match std::env::var("WBS_SNMP").ok().as_deref().map(str::trim) {
        Some("1") | Some("true") => true,
        Some("0") | Some("false") => false,
        _ => wbs_common::profile::config().rest.get("snmp").and_then(|v| v.as_bool()).unwrap_or(false),
    }
}

/// The transmitter answers: installed, TRANSMIT on, and the install profile serves the network.
pub fn serving() -> bool {
    installed() && state().transmit && wbs_common::profile::gates().announce
}

pub fn community() -> String {
    state().community.clone()
}

#[derive(Clone, Debug, PartialEq)]
pub struct SourceCfg {
    pub id: u32,
    pub name: String,
    pub link: String,
    pub user: String,
    pub password: String,
    pub retransmit: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Walk {
    pub state: &'static str,
    pub error: String,
    pub security: String,
    pub at: f64,
    pub progress: usize,
    pub tree: Arc<Vec<(Oid, Value)>>,
}

pub(crate) struct State {
    pub transmit: bool,
    pub community: String,
    pub sources: Vec<SourceCfg>,
    pub walks: HashMap<u32, Walk>,
    pub events: VecDeque<(f64, String)>,
}

fn save_path() -> std::path::PathBuf {
    std::env::var("WBS_SNMP_FILE").map(Into::into).unwrap_or_else(|_| wbs_log::log_path().with_file_name("snmp.json"))
}

pub(crate) fn state() -> MutexGuard<'static, State> {
    static S: OnceLock<Mutex<State>> = OnceLock::new();
    S.get_or_init(|| {
        let v: Json = std::fs::read_to_string(save_path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(Json::Null);
        let s = |o: &Json, k: &str| o[k].as_str().unwrap_or("").to_string();
        let sources = v["sources"].as_array().map(|a| a.iter().filter_map(|o| Some(SourceCfg {
            id: o["id"].as_u64()? as u32, name: s(o, "name"), link: s(o, "link"), user: s(o, "user"), password: s(o, "password"),
            retransmit: o["retransmit"].as_bool().unwrap_or(false),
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

pub(crate) fn event(msg: String) {
    wbs_log::info("SNMP", &msg);
    let mut st = state();
    st.events.push_back((now_f64(), msg));
    while st.events.len() > EVENTS {
        st.events.pop_front();
    }
}

fn started() -> Instant {
    static T: OnceLock<Instant> = OnceLock::new();
    *T.get_or_init(Instant::now)
}

// ---- receivers ----

/// A MIB's name until its walk names it (sysName): its host.
fn default_name(link: &str) -> String {
    link.trim().trim_start_matches("snmp://").trim_start_matches("udp://").split(['/', '?']).next().unwrap_or("").to_uppercase()
}

/// Walk source `id` in the background (once at a time).
pub fn walk(id: u32) {
    let cfg = {
        let mut st = state();
        let Some(c) = st.sources.iter().find(|s| s.id == id).cloned() else { return };
        let w = st.walks.entry(id).or_default();
        if w.state == "walking" {
            return;
        }
        w.state = "walking";
        w.error.clear();
        w.progress = 0;
        c
    };
    std::thread::Builder::new().name(format!("snmp-walk-{id}")).spawn(move || {
        let t0 = Instant::now();
        let r = client::Session::open(&cfg.link, &cfg.user, &cfg.password).and_then(|mut s| {
            let sec = client::describe(&s);
            s.walk(&Oid(client::ROOT.to_vec()), |n| {
                if let Some(w) = state().walks.get_mut(&id) {
                    w.progress = n;
                }
            })
            .map(|t| (sec, t))
        });
        let mut st = state();
        st.walks.entry(id).or_default().at = now_f64();
        match r {
            Ok((sec, tree)) => {
                let n = tree.len();
                // named after the agent's own sysName while it has the name it was added with (its host)
                let sys_name: Oid = "1.3.6.1.2.1.1.5.0".parse().unwrap_or_default();
                let named = tree.iter().find(|(o, _)| *o == sys_name).map(|(_, v)| v.show().trim().to_uppercase()).filter(|n| !n.is_empty());
                if let (Some(nm), Some(src)) = (named, st.sources.iter_mut().find(|s| s.id == id)) {
                    if src.name == default_name(&src.link) && src.name != nm {
                        src.name = nm;
                        save(&st);
                    }
                }
                let w = st.walks.entry(id).or_default();
                w.state = "ok";
                w.security = sec.clone();
                w.progress = n;
                w.tree = Arc::new(tree);
                drop(st);
                event(format!("{}: {n} objects ({sec}, {:.1} s)", cfg.name, t0.elapsed().as_secs_f64()));
            }
            Err(e) => {
                let w = st.walks.entry(id).or_default();
                w.state = "error";
                w.error = e.clone();
                drop(st);
                event(format!("{}: {e}", cfg.name));
            }
        }
        agent::stale();
    }).ok();
}

/// The re-transmitted MIBs walked again every 5 minutes, so the transmitter carries them fresh.
fn rewalker() {
    loop {
        std::thread::sleep(Duration::from_secs(30));
        if wbs_common::is_shutting_down() {
            return;
        }
        let due: Vec<u32> = {
            let st = state();
            st.sources.iter().filter(|s| s.retransmit).filter(|s| st.walks.get(&s.id).map(|w| w.state != "walking" && now_f64() - w.at > REWALK.as_secs_f64()).unwrap_or(true)).map(|s| s.id).collect()
        };
        due.into_iter().for_each(walk);
    }
}

// ---- the transmitted tree ----

/// An IS-12 object kind's name from its Debug form ("Monitor(\"…\")" → "monitor"), for kinds this crate does not list.
fn kind_name(k: &wbs_is12::model::Kind) -> &'static str {
    let d = format!("{k:?}");
    match d.split(['(', ' ', '{']).next().unwrap_or("") {
        "Monitor" => "monitor",
        _ => "object",
    }
}

fn is12_devices() -> Vec<mib::Is12Dev> {
    use wbs_is12::model::{Device, Kind};
    let host = wbs_is12::sdp::host_name();
    let ver = env!("CARGO_PKG_VERSION");
    // the user labels IS-12 controllers set (is12.json beside the log)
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
        let uuid = wbs_is12::server::uuid(&format!("wbs-is12-device:{host}:{name}"));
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
                // any other kind (IS-12's BCP-008 monitors, kinds to come): its name, nothing more
                #[allow(unreachable_patterns)]
                other => (kind_name(other), String::new(), String::new()),
            };
            mib::Is12Obj {
                oid: o.oid, role: o.role.clone(), class_id: o.class_id.iter().map(|x| x.to_string()).collect::<Vec<_>>().join("."), kind,
                description: o.description.clone(), owner: o.owner.unwrap_or(0), value, path,
                label: labels["labels"][name][o.oid.to_string()].as_str().unwrap_or("").to_string(),
            }
        }).collect();
        out.push(mib::Is12Dev { module: name.to_string(), href: wbs_is12::server::href(name), objs });
    }
    out
}

/// Build the whole transmitted tree now (agent.rs caches it 2 s).
pub fn current_tree() -> mib::Tree {
    let devices = is12_devices();
    let tallies: Vec<mib::Tally> = wbs_is07::all().into_iter().map(|t| mib::Tally { path: t.path, label: t.label, group: t.group, value: t.value, from: t.from.to_string(), at: t.at }).collect();
    let sources: Vec<mib::Source> = {
        let st = state();
        st.sources.iter().map(|s| {
            let w = st.walks.get(&s.id).cloned().unwrap_or_default();
            mib::Source { id: s.id, name: s.name.clone(), link: s.link.clone(), objects: w.tree.len(), state: if w.state.is_empty() { "waiting".into() } else { w.state.into() },
                          retransmit: s.retransmit, tree: if s.retransmit { (*w.tree).clone() } else { Vec::new() } }
        }).collect()
    };
    mib::build(&mib::root(), &mib::Inputs {
        host: wbs_is12::sdp::host_name(), version: env!("CARGO_PKG_VERSION").into(), uptime_ticks: (started().elapsed().as_millis() / 10) as u32,
        devices: &devices, tallies: &tallies, sources: &sources,
    })
}

// ---- the API ----

fn rows(tree: &[(Oid, Value)], from: Option<&Oid>, limit: usize) -> (Vec<Json>, Option<String>) {
    let root = mib::root();
    let start = from.map(|f| tree.partition_point(|(o, _)| o <= f)).unwrap_or(0);
    let list: Vec<Json> = tree[start..].iter().take(limit).map(|(o, v)| json!({"oid": o.to_string(), "name": mib::name_of(o, &root), "type": v.kind(), "value": v.show()})).collect();
    let next = (start + limit < tree.len()).then(|| tree[start + limit - 1].0.to_string());
    (list, next)
}

/// GET /api/snmp
pub fn status(query: &str) -> Json {
    if !installed() {
        return json!({"installed": false, "hint": "SNMP is an install option: install the Tap again with --snmp (Windows: -Snmp), or WBS_SNMP=1"});
    }
    if let Some(t) = wbs_plugin::reply::qs_first(query, "tree") {
        let from = wbs_plugin::reply::qs_first(query, "from").and_then(|f| f.parse::<Oid>().ok());
        let limit = wbs_plugin::reply::qs_int(query, "limit", 400).unwrap_or(400).clamp(1, 5000) as usize;
        let (tree, name): (Arc<Vec<(Oid, Value)>>, String) = if t == "tap" {
            (Arc::new(agent::tree().iter().map(|(k, v)| (k.clone(), v.clone())).collect()), "TAP".into())
        } else {
            let id: u32 = t.parse().unwrap_or(0);
            let need_walk = {
                let st = state();
                st.sources.iter().any(|s| s.id == id) && !st.walks.contains_key(&id)
            };
            if need_walk {
                walk(id);
            }
            let st = state();
            (st.walks.get(&id).map(|w| w.tree.clone()).unwrap_or_default(), st.sources.iter().find(|s| s.id == id).map(|s| s.name.clone()).unwrap_or_default())
        };
        let (list, next) = rows(&tree, from.as_ref(), limit);
        return json!({"installed": true, "tree": t, "name": name, "total": tree.len(), "rows": list, "next": next});
    }
    // a MIB not walked since the Tap started is walked now: someone looks (the face polls only while it shows)
    let unwalked: Vec<u32> = {
        let st = state();
        st.sources.iter().filter(|s| !st.walks.contains_key(&s.id)).map(|s| s.id).collect()
    };
    unwalked.into_iter().for_each(walk);
    let st = state();
    let sources: Vec<Json> = st.sources.iter().map(|s| {
        let w = st.walks.get(&s.id).cloned().unwrap_or_default();
        json!({"id": s.id, "name": s.name, "link": s.link, "user": s.user, "has_password": !s.password.is_empty(), "retransmit": s.retransmit,
               "state": if w.state.is_empty() { "waiting" } else { w.state }, "error": w.error, "security": w.security, "objects": w.tree.len(),
               "progress": w.progress, "at": w.at, "arc": mib::root().child(&[6, s.id]).to_string()})
    }).collect();
    let events: Vec<Json> = st.events.iter().map(|(t, m)| json!({"t": t, "msg": m})).collect();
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

/// POST /api/snmp
pub fn control(body: &Map<String, Json>) -> Result<Json, String> {
    if !installed() {
        return Err("SNMP is not installed: install the Tap again with --snmp (Windows: -Snmp)".into());
    }
    let s = |o: &Json, k: &str| o.get(k).and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if let Some(a) = body.get("add") {
        let link = s(a, "link");
        client::address(&link)?;
        let (user, password) = (s(a, "name"), a.get("password").and_then(|v| v.as_str()).unwrap_or("").to_string());
        if !password.is_empty() && password.len() < 8 {
            return Err("an SNMPv3 password is 8 characters or more".into());
        }
        let id = {
            let mut st = state();
            let id = st.sources.iter().map(|x| x.id).max().unwrap_or(0) + 1;
            st.sources.push(SourceCfg { id, name: default_name(&link), link: link.clone(), user, password, retransmit: false });
            save(&st);
            id
        };
        event(format!("added {link}"));
        walk(id);
        agent::stale();
    } else if let Some(id) = body.get("remove").and_then(|v| v.as_u64()) {
        let mut st = state();
        st.sources.retain(|x| x.id != id as u32);
        st.walks.remove(&(id as u32));
        save(&st);
        drop(st);
        agent::stale();
    } else if let Some(id) = body.get("walk").and_then(|v| v.as_u64()) {
        walk(id as u32);
    } else if let Some(r) = body.get("retransmit") {
        let id = r.get("id").and_then(|v| v.as_u64()).ok_or("retransmit needs id")? as u32;
        let on = r.get("on").and_then(|v| v.as_bool()).ok_or("retransmit needs on")?;
        let mut st = state();
        let src = st.sources.iter_mut().find(|x| x.id == id).ok_or("no such MIB")?;
        src.retransmit = on;
        let name = src.name.clone();
        save(&st);
        drop(st);
        agent::stale();
        event(format!("{name}: re-transmission {}", if on { "ON" } else { "off" }));
    } else if let Some(on) = body.get("transmit").and_then(|v| v.as_bool()) {
        let mut st = state();
        st.transmit = on;
        save(&st);
        drop(st);
        event(format!("transmitter {}", if on { "on" } else { "off" }));
    } else if let Some(c) = body.get("community").and_then(|v| v.as_str()) {
        let c = c.trim();
        if c.is_empty() {
            return Err("a community of one character or more".into());
        }
        let mut st = state();
        st.community = c.to_string();
        save(&st);
    } else {
        return Err("expected add, remove, walk, retransmit, transmit or community".into());
    }
    Ok(status(""))
}

/// SNMP's devices (GET /api/plugins): the agent and one receiver per MIB added.
pub fn devices() -> Vec<wbs_plugin::Device> {
    if !installed() {
        return Vec::new();
    }
    let port = agent::PORT.load(std::sync::atomic::Ordering::Relaxed);
    let mut v = vec![wbs_plugin::Device {
        id: "agent".into(), label: "SNMP AGENT".into(), kind: "snmp-agent".into(), on: serving() && port > 0,
        endpoints: vec!["/api/snmp#transmit".into(), "/api/snmp/mib".into()], extra: json!({"port": port, "root": mib::root().to_string()}), ..Default::default()
    }];
    let st = state();
    for s in &st.sources {
        let w = st.walks.get(&s.id);
        v.push(wbs_plugin::Device {
            id: format!("mib{}", s.id), label: s.name.clone(), kind: "snmp-receiver".into(), on: w.is_some_and(|w| w.state == "ok"),
            endpoints: vec![format!("/api/snmp#retransmit:{}", s.id)], extra: json!({"link": s.link, "objects": w.map(|w| w.tree.len()).unwrap_or(0), "retransmit": s.retransmit}),
            ..Default::default()
        });
    }
    v
}

pub fn start() {
    started();
    if !installed() {
        wbs_log::info("SNMP", "not installed (tap.json \"snmp\": false): nothing started");
        return;
    }
    let want: u16 = std::env::var("WBS_SNMP_PORT").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(161);
    let bound = std::net::UdpSocket::bind(("0.0.0.0", want)).or_else(|e| {
        if want == 161 {
            wbs_log::warn("SNMP", &format!("UDP 161: {e}; on 1161 instead (the installer's setcap gives 161)"));
            std::net::UdpSocket::bind(("0.0.0.0", 1161))
        } else {
            Err(e)
        }
    });
    match bound {
        Ok(sock) => {
            let port = sock.local_addr().map(|a| a.port()).unwrap_or(want);
            agent::PORT.store(port, std::sync::atomic::Ordering::Relaxed);
            event(format!("transmitter on UDP {port}, root {}", mib::root()));
            std::thread::Builder::new().name("snmp-agent".into()).spawn(move || agent::serve(sock)).ok();
        }
        Err(e) => event(format!("transmitter not started: UDP {want}: {e}")),
    }
    std::thread::Builder::new().name("snmp-rewalk".into()).spawn(rewalker).ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_page() {
        let t: Vec<(Oid, Value)> = (1..=5).map(|i| (Oid(vec![1, 3, 6, 1, i]), Value::Int(i as i64))).collect();
        let (r, next) = rows(&t, None, 2);
        assert_eq!(r.len(), 2);
        assert_eq!(next.as_deref(), Some("1.3.6.1.2"));
        let (r, next) = rows(&t, Some(&"1.3.6.1.4".parse().unwrap()), 10);
        assert_eq!((r.len(), next), (1, None));
    }
}
