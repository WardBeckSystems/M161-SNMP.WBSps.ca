// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! The plugin of SNMP (Simple Network Management Protocol) for the Tap host: the routes /api/snmp and /api/snmp/mib, the devices and the start (the
//! transmitter and the re-walks, only when installed).
//!
//! Why a separate file: the connection to the host is one job, apart from the module (lib.rs). The host calls `plug`.

use wbs_plugin::reply::loads_object;
use wbs_plugin::{json_reply, Plugin, RouteResult};

/// The SNMP plugin. Why: the host finds the routes, the devices and the start through the `Plugin` trait.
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
        (path == "/api/snmp").then(|| loads_object(body).and_then(|body| crate::control(&body)).map(|reply| json_reply(&reply)))
    }
}

/// Registers the plugin with the host. Why: the Tap calls this once at the start; without it, /api/snmp does not exist.
pub fn plug() {
    wbs_plugin::register(&Snmp);
}
