// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! The receivers: the walk of each MIB (Management Information Base) in a thread, and the new walk of the
//! re-transmitted MIBs each 5 minutes.
//!
//! Why a separate file: the walk threads are one job, apart from the API (Application Programming Interface, lib.rs) and the
//! SNMP (Simple Network Management Protocol) session (client.rs).
//! lib.rs calls `walk`, `rewalker` and `default_name`, and re-exports `walk`.

use crate::ber::Oid;
use crate::store::{save, state};
use crate::{agent, client, event};
use std::sync::Arc;
use std::time::{Duration, Instant};
use wbs_common::now_seconds;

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
/// Why: a walk can take up to 3 minutes. The API must answer at once, and the face shows the progress.
pub fn walk(id: u32) {
    let configuration = {
        let mut st = state();
        let Some(source) = st.sources.iter().find(|source| source.id == id).cloned() else { return };
        let walked = st.walks.entry(id).or_default();
        if walked.state == "walking" {
            return;
        }
        walked.state = "walking";
        walked.error.clear();
        walked.progress = 0;
        source
    };
    std::thread::Builder::new().name(format!("snmp-walk-{id}")).spawn(move || {
        let started = Instant::now();
        let result = client::Session::open(&configuration.link, &configuration.user, &configuration.password).and_then(|mut session| {
            let security = client::describe(&session);
            session.walk(&Oid(client::ROOT.to_vec()), |object_count| {
                if let Some(walked) = state().walks.get_mut(&id) {
                    walked.progress = object_count;
                }
            })
            .map(|tree| (security, tree))
        });
        let mut st = state();
        st.walks.entry(id).or_default().at = now_seconds();
        match result {
            Ok((security, tree)) => {
                let object_count = tree.len();
                // Name the module after the agent's sysName, but only while it has the name it got when added (its host).
                let system_name: Oid = "1.3.6.1.2.1.1.5.0".parse().unwrap_or_default();
                let named = tree
                    .iter()
                    .find(|(object_identifier, _)| *object_identifier == system_name)
                    .map(|(_, value)| value.show().trim().to_uppercase())
                    .filter(|name| !name.is_empty());
                if let (Some(agent_name), Some(source)) = (named, st.sources.iter_mut().find(|source| source.id == id)) {
                    if source.name == default_name(&source.link) && source.name != agent_name {
                        source.name = agent_name;
                        save(&st);
                    }
                }
                let walked = st.walks.entry(id).or_default();
                walked.state = "ok";
                walked.security = security.clone();
                walked.progress = object_count;
                walked.tree = Arc::new(tree);
                drop(st);
                event(format!("{}: {object_count} objects ({security}, {:.1} s)", configuration.name, started.elapsed().as_secs_f64()));
            }
            Err(error) => {
                let walked = st.walks.entry(id).or_default();
                walked.state = "error";
                walked.error = error.clone();
                drop(st);
                event(format!("{}: {error}", configuration.name));
            }
        }
        agent::stale();
    }).ok();
}

/// Each 30 seconds, walks again each re-transmitted MIB whose last walk is more than 5 minutes old. It stops at the Tap's stop.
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
            st.sources
                .iter()
                .filter(|source| source.retransmit)
                .filter(|source| st.walks.get(&source.id).map(|walked| walked.state != "walking" && now_seconds() - walked.at > REWALK.as_secs_f64()).unwrap_or(true))
                .map(|source| source.id)
                .collect()
        };
        due.into_iter().for_each(walk);
    }
}
