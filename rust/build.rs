// Copyright (c) 2016 Tony Kuzub, contributor and maintainer (i@like.audio). Licensed under the Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0). Ward-Beck Systems is a trademark (Ward-Beck.com - Ward-Beck.ca).
//! The build step: writes the plugin's endpoint catalogue (Plugin::endpoints), as for each Tap plugin.
//!
//! Why: `wbs_plugin::endpoints!()` in plugin.rs reads the catalogue. A change of WBS-TAP-MIB.txt builds the crate
//! again, because mib.rs includes that file.

/// Writes the endpoint catalogue and watches WBS-TAP-MIB.txt. Why: Cargo runs it before each build of the crate.
fn main() {
    wbs_plugin_build::endpoints();
    println!("cargo:rerun-if-changed=WBS-TAP-MIB.txt");
}
