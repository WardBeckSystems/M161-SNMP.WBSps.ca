// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! SNMP plugs in /api/snmp and /api/snmp/mib, and starts its transmitter and its re-walks (only when installed).

use wbs_plugin::reply::loads_obj;
use wbs_plugin::{json_reply, Plugin, RouteResult};

struct Snmp;

impl Plugin for Snmp {
    wbs_plugin::endpoints!();
    fn name(&self) -> &'static str {
        "snmp"
    }
    fn devices(&self) -> Vec<wbs_plugin::Device> {
        crate::devices()
    }
    fn start(&self) {
        crate::start();
    }
    fn get(&self, path: &str, query: &str) -> Option<RouteResult> {
        match path {
            "/api/snmp" => Some(Ok(json_reply(&crate::status(query)))),
            "/api/snmp/mib" => Some(Ok(wbs_plugin::reply::Reply::Raw(200, vec![("Content-Type".into(), "text/plain; charset=utf-8".into())], crate::mib::MIB_TEXT.as_bytes().to_vec()))),
            _ => None,
        }
    }
    fn post(&self, path: &str, body: &str) -> Option<RouteResult> {
        (path == "/api/snmp").then(|| loads_obj(body).and_then(|d| crate::control(&d)).map(|v| json_reply(&v)))
    }
}

/// Plug SNMP into the host.
pub fn plug() {
    wbs_plugin::register(&Snmp);
}
