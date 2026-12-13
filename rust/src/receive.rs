// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! The receivers: the walk of each MIB in a thread, and the new walk of the re-transmitted MIBs each 5 min.
//!
//! Why a separate file: the walk threads are one job, apart from the API (lib.rs) and the SNMP session (client.rs).
//! lib.rs calls `walk`, `rewalker` and `default_name`, and re-exports `walk`.

use crate::ber::Oid;
use crate::store::{save, state};
use crate::{agent, client, event};
use std::sync::Arc;
use std::time::{Duration, Instant};
use wbs_common::now_f64;

/// The time after which the thread walks a re-transmitted MIB again.
///
/// Why: the transmitter must carry the received MIBs with values that are not too old.
const REWALK: Duration = Duration::from_secs(300);

/// Gives the name of a MIB until its walk names it (sysName): its host, in capitals.
///
/// Why: a new module needs a name at once. After the walk, the agent's sysName replaces this name.
pub(crate) fn default_name(link: &str) -> String {
    link.trim().trim_start_matches("snmp://").trim_start_matches("udp://").split(['/', '?']).next().unwrap_or("").to_uppercase()
}

/// Walks the MIB `id` in a thread. A MIB that is already walking is not walked again.
///
/// Why: a walk can take up to 3 min. The API must answer at once, and the face shows the progress.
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
                // Name the module after the agent's sysName, but only while it has the name it got when added (its host).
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

/// Each 30 s, walks again each re-transmitted MIB whose last walk is more than 5 min old. It stops at the Tap's stop.
///
/// Why: the transmitter must carry the re-transmitted MIBs with recent values.
pub(crate) fn rewalker() {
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
