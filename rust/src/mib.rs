// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! The tree that the SNMP transmitter serves (WBS-TAP-MIB, rust/WBS-TAP-MIB.txt). It holds MIB-II's system group.
//! Under the Tap's root, it holds the whole NMOS IS-12 control tree (each module a device, each object of it, as
//! IS-12 numbers them), each IS-07 tally and its state, the MIBs received, and the MIBs picked for re-transmission,
//! each under its own arc.
//!
//! Why a separate file: the layout of the tree is one job, apart from the collection of its data (tap_tree.rs). It
//! has no I/O, so that the tests can check it. tap_tree.rs, agent.rs and lib.rs use it.
//!
//! The root is 1.3.6.1.4.1.32473.1. 32473 is IANA's enterprise number for documentation (RFC 5612), until Ward-Beck
//! has its own number. WBS_SNMP_ROOT moves it.

use crate::ber::{Oid, Value};
use serde_json::Value as Json;
use std::collections::BTreeMap;

/// The default root of the Tap's tree. Why: WBS-TAP-MIB.txt uses this root.
pub const DEFAULT_ROOT: [u32; 8] = [1, 3, 6, 1, 4, 1, 32473, 1];
/// The MIB module (WBS-TAP-MIB.txt). Why: GET /api/snmp/mib serves it, so that a manager can name the OIDs.
pub const MIB_TEXT: &str = include_str!("../WBS-TAP-MIB.txt");

/// Gives the root: WBS_SNMP_ROOT (min. 2 arcs), else `DEFAULT_ROOT`. Why: a site can move the tree to its own number.
pub fn root() -> Oid {
    std::env::var("WBS_SNMP_ROOT").ok().and_then(|s| s.parse::<Oid>().ok()).filter(|o| o.0.len() >= 2).unwrap_or_else(|| Oid(DEFAULT_ROOT.to_vec()))
}

/// The tree: OID → value, in SNMP order. Why: GETNEXT and GETBULK need the next OID quickly.
pub type Tree = BTreeMap<Oid, Value>;

/// One IS-12 object, as the transmitter lists it. Why: one row of wbsIs12ObjectTable.
pub struct Is12Obj {
    pub oid: u32,
    pub role: String,
    pub class_id: String,
    pub kind: &'static str,
    pub description: String,
    pub owner: u32,
    pub value: String,
    pub path: String,
    pub label: String,
}

/// One IS-12 device (a Tap module). Why: one row of wbsIs12DeviceTable, and its objects.
pub struct Is12Dev {
    pub module: String,
    pub href: String,
    pub objs: Vec<Is12Obj>,
}

/// One IS-07 tally. Why: one row of wbsTallyTable.
pub struct Tally {
    pub path: String,
    pub label: String,
    pub group: String,
    pub value: Json,
    pub from: String,
    pub at: f64,
}

/// A MIB received (a source), and its tree when it is re-transmitted. Why: one row of wbsSourceTable.
pub struct Source {
    pub id: u32,
    pub name: String,
    pub link: String,
    pub objects: usize,
    pub state: String,
    pub retransmit: bool,
    pub tree: Vec<(Oid, Value)>,
}

/// All the data of one tree. Why: `build` takes the data in one value, so that the tests can give their own.
pub struct Inputs<'a> {
    pub host: String,
    pub version: String,
    pub uptime_ticks: u32,
    pub devices: &'a [Is12Dev],
    pub tallies: &'a [Tally],
    pub sources: &'a [Source],
}

/// Gives a JSON value as text (a string without its quotes, null as empty). Why: wbsTallyValue is text.
fn json_text(v: &Json) -> String {
    match v {
        Json::Null => String::new(),
        Json::String(s) => s.clone(),
        v => v.to_string(),
    }
}

/// Gives the state of a tally: 1 off, 2 on (a lamp or key), 3 a value (a number, a word).
///
/// Why: wbsTallyState is an enumeration, so that a manager can show it as off / on.
pub fn tally_state(v: &Json) -> i64 {
    match v {
        Json::Bool(false) => 1,
        Json::Bool(true) => 2,
        _ => 3,
    }
}

/// Builds the tree from the data, under `root`.
///
/// Why: the agent serves this tree. The column and index numbers follow WBS-TAP-MIB.txt.
pub fn build(root: &Oid, i: &Inputs) -> Tree {
    let mut t = Tree::new();
    let mut put = |o: Oid, v: Value| {
        t.insert(o, v);
    };
    // MIB-II system (1.3.6.1.2.1.1).
    let sys = Oid(vec![1, 3, 6, 1, 2, 1, 1]);
    put(sys.child(&[1, 0]), Value::text(format!("Ward-Beck Audio Tap {} on {}: NMOS IS-12 tree, IS-07 tallies, received MIBs", i.version, i.host)));
    put(sys.child(&[2, 0]), Value::Oid(root.clone()));
    put(sys.child(&[3, 0]), Value::Ticks(i.uptime_ticks));
    put(sys.child(&[4, 0]), Value::text("Ward-Beck Systems (WBSps.ca)"));
    put(sys.child(&[5, 0]), Value::text(&i.host));
    put(sys.child(&[6, 0]), Value::text(""));
    put(sys.child(&[7, 0]), Value::Int(72));

    // wbsTapInfo (.1).
    let info = root.child(&[1]);
    put(info.child(&[1, 0]), Value::text(&i.host));
    put(info.child(&[2, 0]), Value::text(&i.version));
    put(info.child(&[3, 0]), Value::Ticks(i.uptime_ticks));
    put(info.child(&[4, 0]), Value::Gauge32(i.devices.len() as u32));
    put(info.child(&[5, 0]), Value::Gauge32(i.tallies.len() as u32));
    put(info.child(&[6, 0]), Value::Gauge32(i.sources.len() as u32));

    // wbsIs12DeviceTable (.2.1.1.<col>.<dev>).
    let dev = root.child(&[2, 1, 1]);
    for (n, d) in i.devices.iter().enumerate() {
        let x = n as u32 + 1;
        put(dev.child(&[1, x]), Value::Int(x as i64));
        put(dev.child(&[2, x]), Value::text(&d.module));
        put(dev.child(&[3, x]), Value::text(&d.href));
        put(dev.child(&[4, x]), Value::Gauge32(d.objs.len() as u32));
    }
    // wbsIs12ObjectTable (.3.1.1.<col>.<dev>.<oid>): each object of each device. Its IS-12 oid is the second index.
    let obj = root.child(&[3, 1, 1]);
    for (n, d) in i.devices.iter().enumerate() {
        let x = n as u32 + 1;
        for o in &d.objs {
            let ix = [x, o.oid];
            let at = |c: u32| obj.child(&[c]).child(&ix);
            put(at(1), Value::Gauge32(o.oid));
            put(at(2), Value::text(&o.role));
            put(at(3), Value::text(&o.class_id));
            put(at(4), Value::text(o.kind));
            put(at(5), Value::text(&o.description));
            put(at(6), Value::Gauge32(o.owner));
            put(at(7), Value::text(&o.value));
            put(at(8), Value::text(&o.path));
            put(at(9), Value::text(&o.label));
        }
    }
    // wbsTallyTable (.4.1.1.<col>.<n>).
    let tal = root.child(&[4, 1, 1]);
    for (n, ty) in i.tallies.iter().enumerate() {
        let x = n as u32 + 1;
        put(tal.child(&[1, x]), Value::Int(x as i64));
        put(tal.child(&[2, x]), Value::text(&ty.path));
        put(tal.child(&[3, x]), Value::text(&ty.label));
        put(tal.child(&[4, x]), Value::text(&ty.group));
        put(tal.child(&[5, x]), Value::text(json_text(&ty.value)));
        put(tal.child(&[6, x]), Value::Int(tally_state(&ty.value)));
        put(tal.child(&[7, x]), Value::text(&ty.from));
        put(tal.child(&[8, x]), Value::Int(ty.at as i64));
    }
    // wbsSourceTable (.5.1.1.<col>.<id>) and the re-transmitted MIBs (.6.<id>.<their own OID>).
    let src = root.child(&[5, 1, 1]);
    for s in i.sources {
        let x = s.id;
        put(src.child(&[1, x]), Value::Int(x as i64));
        put(src.child(&[2, x]), Value::text(&s.name));
        put(src.child(&[3, x]), Value::text(&s.link));
        put(src.child(&[4, x]), Value::Gauge32(s.objects as u32));
        put(src.child(&[5, x]), Value::text(&s.state));
        put(src.child(&[6, x]), Value::Int(if s.retransmit { 1 } else { 2 }));
        if s.retransmit {
            let base = root.child(&[6, x]);
            for (o, v) in &s.tree {
                if !v.is_exception() {
                    put(base.child(&o.0), v.clone());
                }
            }
        }
    }
    t
}

/// Gives a name that a person reads, for the OIDs that each agent has (MIB-II system, interfaces) and the Tap's own.
///
/// Why: the face shows names, not only numbers, in each tree. None for other OIDs.
pub fn name_of(o: &Oid, root: &Oid) -> Option<String> {
    const SYS: [&str; 9] = ["", "sysDescr", "sysObjectID", "sysUpTime", "sysContact", "sysName", "sysLocation", "sysServices", "sysORLastChange"];
    const IF: [&str; 23] = ["", "ifIndex", "ifDescr", "ifType", "ifMtu", "ifSpeed", "ifPhysAddress", "ifAdminStatus", "ifOperStatus", "ifLastChange", "ifInOctets",
        "ifInUcastPkts", "ifInNUcastPkts", "ifInDiscards", "ifInErrors", "ifInUnknownProtos", "ifOutOctets", "ifOutUcastPkts", "ifOutNUcastPkts", "ifOutDiscards",
        "ifOutErrors", "ifOutQLen", "ifSpecific"];
    let a = &o.0;
    let rest = |n: usize| a[n..].iter().map(|x| x.to_string()).collect::<Vec<_>>().join(".");
    if a.starts_with(&[1, 3, 6, 1, 2, 1, 1]) && a.len() >= 8 {
        return SYS.get(a[7] as usize).filter(|s| !s.is_empty()).map(|s| format!("{s}.{}", rest(8)).trim_end_matches('.').to_string());
    }
    if a.starts_with(&[1, 3, 6, 1, 2, 1, 2, 2, 1]) && a.len() >= 10 {
        return IF.get(a[9] as usize).filter(|s| !s.is_empty()).map(|s| format!("{s}.{}", rest(10)));
    }
    if o.starts_with(root) && a.len() > root.0.len() {
        let r = &a[root.0.len()..];
        let tail = |n: usize| r[n..].iter().map(|x| x.to_string()).collect::<Vec<_>>().join(".");
        /// Gives the name of column `c` (empty when unknown). Why: each table has its own column names.
        fn col(names: &[&'static str], c: u32) -> &'static str {
            names.get(c as usize).copied().unwrap_or("")
        }
        let s = match (r.first(), r.get(3)) {
            (Some(1), _) => format!("{}.0", col(&["", "wbsTapHost", "wbsTapVersion", "wbsTapUpTime", "wbsTapDevices", "wbsTapTallies", "wbsTapSources"], r.get(1).copied().unwrap_or(0))),
            (Some(2), Some(&c)) => format!("{}.{}", col(&["", "wbsIs12DevIndex", "wbsIs12DevModule", "wbsIs12DevControl", "wbsIs12DevObjects"], c), tail(4)),
            (Some(3), Some(&c)) => format!("{}.{}", col(&["", "wbsIs12ObjOid", "wbsIs12ObjRole", "wbsIs12ObjClassId", "wbsIs12ObjKind", "wbsIs12ObjDescription", "wbsIs12ObjOwner", "wbsIs12ObjValue", "wbsIs12ObjPath", "wbsIs12ObjUserLabel"], c), tail(4)),
            (Some(4), Some(&c)) => format!("{}.{}", col(&["", "wbsTallyIndex", "wbsTallyPath", "wbsTallyLabel", "wbsTallyGroup", "wbsTallyValue", "wbsTallyState", "wbsTallyFrom", "wbsTallyChanged"], c), tail(4)),
            (Some(5), Some(&c)) => format!("{}.{}", col(&["", "wbsSourceIndex", "wbsSourceName", "wbsSourceLink", "wbsSourceObjects", "wbsSourceState", "wbsSourceRetransmit"], c), tail(4)),
            (Some(6), _) => format!("wbsRetransmit.{}", tail(1)),
            _ => return None,
        };
        return Some(s);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Checks the OIDs of the tables, a re-transmitted MIB, sysName and the names.
    #[test]
    fn tree_layout() {
        let root = Oid(DEFAULT_ROOT.to_vec());
        let devices = [Is12Dev { module: "faders".into(), href: "ws://h/x".into(), objs: vec![Is12Obj { oid: 4, role: "faders-3-level".into(), class_id: "1.2.0.3".into(),
            kind: "parameter", description: "Fader 3".into(), owner: 1, value: "-6".into(), path: "faders/3/level".into(), label: String::new() }] }];
        let tallies = [Tally { path: "m490/1/on".into(), label: "CH ON 1".into(), group: "FADERS".into(), value: json!(true), from: "xtm".into(), at: 5.0 }];
        let sources = [Source { id: 7, name: "switch".into(), link: "10.0.0.2".into(), objects: 1, state: "ok".into(), retransmit: true,
            tree: vec![("1.3.6.1.2.1.1.5.0".parse().unwrap(), Value::text("sw1"))] }];
        let t = build(&root, &Inputs { host: "h".into(), version: "1".into(), uptime_ticks: 100, devices: &devices, tallies: &tallies, sources: &sources });
        let get = |s: &str| t.get(&s.parse::<Oid>().unwrap()).cloned();
        assert_eq!(get("1.3.6.1.4.1.32473.1.3.1.1.7.1.4"), Some(Value::text("-6")));
        assert_eq!(get("1.3.6.1.4.1.32473.1.4.1.1.6.1"), Some(Value::Int(2)));
        assert_eq!(get("1.3.6.1.4.1.32473.1.6.7.1.3.6.1.2.1.1.5.0"), Some(Value::text("sw1")));
        assert_eq!(get("1.3.6.1.2.1.1.5.0"), Some(Value::text("h")));
        assert_eq!(name_of(&"1.3.6.1.4.1.32473.1.4.1.1.6.1".parse().unwrap(), &root).as_deref(), Some("wbsTallyState.1"));
        assert_eq!(name_of(&"1.3.6.1.2.1.2.2.1.10.3".parse().unwrap(), &root).as_deref(), Some("ifInOctets.3"));
        assert_eq!(name_of(&"1.3.6.1.2.1.1.5.0".parse().unwrap(), &root).as_deref(), Some("sysName.0"));
    }
}
