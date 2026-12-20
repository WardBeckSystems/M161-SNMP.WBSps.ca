// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! The tree that the SNMP (Simple Network Management Protocol) transmitter serves (WBS-TAP-MIB, rust/WBS-TAP-MIB.txt).
//! It holds MIB-II's system group. Under the Tap's root, it holds the whole NMOS (Networked Media Open Specifications)
//! IS-12 control tree (each module a device, each object of it, as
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
/// The MIB (Management Information Base) module (WBS-TAP-MIB.txt). Why: GET /api/snmp/mib serves it, so that a
/// manager can name the OIDs.
pub const MIB_TEXT: &str = include_str!("../WBS-TAP-MIB.txt");

/// Gives the root: WBS_SNMP_ROOT (at least 2 arcs), else `DEFAULT_ROOT`. Why: a site can move the tree to its own number.
pub fn root() -> Oid {
    std::env::var("WBS_SNMP_ROOT").ok().and_then(|setting| setting.parse::<Oid>().ok()).filter(|object_identifier| object_identifier.0.len() >= 2).unwrap_or_else(|| Oid(DEFAULT_ROOT.to_vec()))
}

/// The tree: OID (Object Identifier) → value, in SNMP order. Why: GETNEXT (SNMP GetNextRequest) and GETBULK (SNMP
/// GetBulkRequest) need the next OID quickly.
pub type Tree = BTreeMap<Oid, Value>;

/// One IS-12 object, as the transmitter lists it. Why: one row of wbsIs12ObjectTable.
pub struct Is12Object {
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
pub struct Is12Device {
    pub module: String,
    pub href: String,
    pub objects: Vec<Is12Object>,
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
    pub devices: &'a [Is12Device],
    pub tallies: &'a [Tally],
    pub sources: &'a [Source],
}

/// Gives a JSON (JavaScript Object Notation) value as text (a string without its quotes, null as empty). Why:
/// wbsTallyValue is text.
fn json_text(value: &Json) -> String {
    match value {
        Json::Null => String::new(),
        Json::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// Gives the state of a tally: 1 off, 2 on (a lamp or key), 3 a value (a number, a word).
///
/// Why: wbsTallyState is an enumeration, so that a manager can show it as off / on.
pub fn tally_state(value: &Json) -> i64 {
    match value {
        Json::Bool(false) => 1,
        Json::Bool(true) => 2,
        _ => 3,
    }
}

/// Builds the tree from the data, under `root`.
///
/// Why: the agent serves this tree. The column and index numbers follow WBS-TAP-MIB.txt.
pub fn build(root: &Oid, inputs: &Inputs) -> Tree {
    let mut tree = Tree::new();
    let mut put = |object_identifier: Oid, value: Value| {
        tree.insert(object_identifier, value);
    };
    // MIB-II system (1.3.6.1.2.1.1).
    let system = Oid(vec![1, 3, 6, 1, 2, 1, 1]);
    put(system.child(&[1, 0]), Value::text(format!("Ward-Beck Audio Tap {} on {}: NMOS IS-12 tree, IS-07 tallies, received MIBs", inputs.version, inputs.host)));
    put(system.child(&[2, 0]), Value::Oid(root.clone()));
    put(system.child(&[3, 0]), Value::Ticks(inputs.uptime_ticks));
    put(system.child(&[4, 0]), Value::text("Ward-Beck Systems (WBSps.ca)"));
    put(system.child(&[5, 0]), Value::text(&inputs.host));
    put(system.child(&[6, 0]), Value::text(""));
    put(system.child(&[7, 0]), Value::Int(72));

    // `wbsTapInfo` (.1).
    let tap_information = root.child(&[1]);
    put(tap_information.child(&[1, 0]), Value::text(&inputs.host));
    put(tap_information.child(&[2, 0]), Value::text(&inputs.version));
    put(tap_information.child(&[3, 0]), Value::Ticks(inputs.uptime_ticks));
    put(tap_information.child(&[4, 0]), Value::Gauge32(inputs.devices.len() as u32));
    put(tap_information.child(&[5, 0]), Value::Gauge32(inputs.tallies.len() as u32));
    put(tap_information.child(&[6, 0]), Value::Gauge32(inputs.sources.len() as u32));

    // wbsIs12DeviceTable (.2.1.1.<column>.<device>).
    let device_table = root.child(&[2, 1, 1]);
    for (device_position, device) in inputs.devices.iter().enumerate() {
        let device_index = device_position as u32 + 1;
        put(device_table.child(&[1, device_index]), Value::Int(device_index as i64));
        put(device_table.child(&[2, device_index]), Value::text(&device.module));
        put(device_table.child(&[3, device_index]), Value::text(&device.href));
        put(device_table.child(&[4, device_index]), Value::Gauge32(device.objects.len() as u32));
    }
    // wbsIs12ObjectTable (.3.1.1.<column>.<device>.<oid>): each object of each device. Its IS-12 object number is the
    // second index.
    let object_table = root.child(&[3, 1, 1]);
    for (device_position, device) in inputs.devices.iter().enumerate() {
        let device_index = device_position as u32 + 1;
        for object in &device.objects {
            let row_index = [device_index, object.oid];
            let at = |column: u32| object_table.child(&[column]).child(&row_index);
            put(at(1), Value::Gauge32(object.oid));
            put(at(2), Value::text(&object.role));
            put(at(3), Value::text(&object.class_id));
            put(at(4), Value::text(object.kind));
            put(at(5), Value::text(&object.description));
            put(at(6), Value::Gauge32(object.owner));
            put(at(7), Value::text(&object.value));
            put(at(8), Value::text(&object.path));
            put(at(9), Value::text(&object.label));
        }
    }
    // wbsTallyTable (.4.1.1.<column>.<index>).
    let tally_table = root.child(&[4, 1, 1]);
    for (tally_position, tally) in inputs.tallies.iter().enumerate() {
        let tally_index = tally_position as u32 + 1;
        put(tally_table.child(&[1, tally_index]), Value::Int(tally_index as i64));
        put(tally_table.child(&[2, tally_index]), Value::text(&tally.path));
        put(tally_table.child(&[3, tally_index]), Value::text(&tally.label));
        put(tally_table.child(&[4, tally_index]), Value::text(&tally.group));
        put(tally_table.child(&[5, tally_index]), Value::text(json_text(&tally.value)));
        put(tally_table.child(&[6, tally_index]), Value::Int(tally_state(&tally.value)));
        put(tally_table.child(&[7, tally_index]), Value::text(&tally.from));
        put(tally_table.child(&[8, tally_index]), Value::Int(tally.at as i64));
    }
    // wbsSourceTable (.5.1.1.<column>.<id>) and the re-transmitted MIBs (.6.<id>.<their own OID>).
    let source_table = root.child(&[5, 1, 1]);
    for source in inputs.sources {
        let source_index = source.id;
        put(source_table.child(&[1, source_index]), Value::Int(source_index as i64));
        put(source_table.child(&[2, source_index]), Value::text(&source.name));
        put(source_table.child(&[3, source_index]), Value::text(&source.link));
        put(source_table.child(&[4, source_index]), Value::Gauge32(source.objects as u32));
        put(source_table.child(&[5, source_index]), Value::text(&source.state));
        put(source_table.child(&[6, source_index]), Value::Int(if source.retransmit { 1 } else { 2 }));
        if source.retransmit {
            let base = root.child(&[6, source_index]);
            for (object_identifier, value) in &source.tree {
                if !value.is_exception() {
                    put(base.child(&object_identifier.0), value.clone());
                }
            }
        }
    }
    tree
}

/// Gives a name that a person reads, for the OIDs that each agent has (MIB-II system, interfaces) and the Tap's own.
///
/// Why: the face shows names, not only numbers, in each tree. None for other OIDs.
pub fn name_of(object_identifier: &Oid, root: &Oid) -> Option<String> {
    const SYSTEM: [&str; 9] = ["", "sysDescr", "sysObjectID", "sysUpTime", "sysContact", "sysName", "sysLocation", "sysServices", "sysORLastChange"];
    const INTERFACES: [&str; 23] = ["", "ifIndex", "ifDescr", "ifType", "ifMtu", "ifSpeed", "ifPhysAddress", "ifAdminStatus", "ifOperStatus", "ifLastChange", "ifInOctets",
        "ifInUcastPkts", "ifInNUcastPkts", "ifInDiscards", "ifInErrors", "ifInUnknownProtos", "ifOutOctets", "ifOutUcastPkts", "ifOutNUcastPkts", "ifOutDiscards",
        "ifOutErrors", "ifOutQLen", "ifSpecific"];
    let arcs = &object_identifier.0;
    let rest = |from: usize| arcs[from..].iter().map(|arc| arc.to_string()).collect::<Vec<_>>().join(".");
    if arcs.starts_with(&[1, 3, 6, 1, 2, 1, 1]) && arcs.len() >= 8 {
        return SYSTEM.get(arcs[7] as usize).filter(|name| !name.is_empty()).map(|name| format!("{name}.{}", rest(8)).trim_end_matches('.').to_string());
    }
    if arcs.starts_with(&[1, 3, 6, 1, 2, 1, 2, 2, 1]) && arcs.len() >= 10 {
        return INTERFACES.get(arcs[9] as usize).filter(|name| !name.is_empty()).map(|name| format!("{name}.{}", rest(10)));
    }
    if object_identifier.starts_with(root) && arcs.len() > root.0.len() {
        let under_root = &arcs[root.0.len()..];
        let tail = |from: usize| under_root[from..].iter().map(|arc| arc.to_string()).collect::<Vec<_>>().join(".");
        /// Gives the name of column `column` (empty when unknown). Why: each table has its own column names.
        fn column_name(names: &[&'static str], column: u32) -> &'static str {
            names.get(column as usize).copied().unwrap_or("")
        }
        let name = match (under_root.first(), under_root.get(3)) {
            (Some(1), _) => format!("{}.0", column_name(&["", "wbsTapHost", "wbsTapVersion", "wbsTapUpTime", "wbsTapDevices", "wbsTapTallies", "wbsTapSources"], under_root.get(1).copied().unwrap_or(0))),
            (Some(2), Some(&column)) => format!("{}.{}", column_name(&["", "wbsIs12DevIndex", "wbsIs12DevModule", "wbsIs12DevControl", "wbsIs12DevObjects"], column), tail(4)),
            (Some(3), Some(&column)) => format!("{}.{}", column_name(&["", "wbsIs12ObjOid", "wbsIs12ObjRole", "wbsIs12ObjClassId", "wbsIs12ObjKind", "wbsIs12ObjDescription", "wbsIs12ObjOwner", "wbsIs12ObjValue", "wbsIs12ObjPath", "wbsIs12ObjUserLabel"], column), tail(4)),
            (Some(4), Some(&column)) => format!("{}.{}", column_name(&["", "wbsTallyIndex", "wbsTallyPath", "wbsTallyLabel", "wbsTallyGroup", "wbsTallyValue", "wbsTallyState", "wbsTallyFrom", "wbsTallyChanged"], column), tail(4)),
            (Some(5), Some(&column)) => format!("{}.{}", column_name(&["", "wbsSourceIndex", "wbsSourceName", "wbsSourceLink", "wbsSourceObjects", "wbsSourceState", "wbsSourceRetransmit"], column), tail(4)),
            (Some(6), _) => format!("wbsRetransmit.{}", tail(1)),
            _ => return None,
        };
        return Some(name);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Checks the OIDs (Object Identifiers) of the tables, a re-transmitted MIB, sysName and the names.
    #[test]
    fn tree_layout() {
        let root = Oid(DEFAULT_ROOT.to_vec());
        let devices = [Is12Device { module: "faders".into(), href: "ws://h/x".into(), objects: vec![Is12Object { oid: 4, role: "faders-3-level".into(), class_id: "1.2.0.3".into(),
            kind: "parameter", description: "Fader 3".into(), owner: 1, value: "-6".into(), path: "faders/3/level".into(), label: String::new() }] }];
        let tallies = [Tally { path: "m490/1/on".into(), label: "CH ON 1".into(), group: "FADERS".into(), value: json!(true), from: "xtm".into(), at: 5.0 }];
        let sources = [Source { id: 7, name: "switch".into(), link: "10.0.0.2".into(), objects: 1, state: "ok".into(), retransmit: true,
            tree: vec![("1.3.6.1.2.1.1.5.0".parse().unwrap(), Value::text("sw1"))] }];
        let tree = build(&root, &Inputs { host: "h".into(), version: "1".into(), uptime_ticks: 100, devices: &devices, tallies: &tallies, sources: &sources });
        let get = |text: &str| tree.get(&text.parse::<Oid>().unwrap()).cloned();
        assert_eq!(get("1.3.6.1.4.1.32473.1.3.1.1.7.1.4"), Some(Value::text("-6")));
        assert_eq!(get("1.3.6.1.4.1.32473.1.4.1.1.6.1"), Some(Value::Int(2)));
        assert_eq!(get("1.3.6.1.4.1.32473.1.6.7.1.3.6.1.2.1.1.5.0"), Some(Value::text("sw1")));
        assert_eq!(get("1.3.6.1.2.1.1.5.0"), Some(Value::text("h")));
        assert_eq!(name_of(&"1.3.6.1.4.1.32473.1.4.1.1.6.1".parse().unwrap(), &root).as_deref(), Some("wbsTallyState.1"));
        assert_eq!(name_of(&"1.3.6.1.2.1.2.2.1.10.3".parse().unwrap(), &root).as_deref(), Some("ifInOctets.3"));
        assert_eq!(name_of(&"1.3.6.1.2.1.1.5.0".parse().unwrap(), &root).as_deref(), Some("sysName.0"));
    }
}
