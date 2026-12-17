# M161 SNMP: receivers and transmitter

SNMP.WBSps.ca holds the **SNMP** module of the Ward-Beck Audio Tap: its face (`web/`) and its Tap plugin (`rust/`,
crate `wbs-snmp`). It is an **install option**: the Tap runs it only where the user chose it.

- The XTM shows it as the **SNMP** tab of the Discovery bay. Each module has the model number **M161**: the UDP port of
  SNMP. The text at the foot tells them apart.
- The Ward-Beck Audio Tap runs it (`/api/snmp`, crate `wbs-snmp`).
- The user asked for it (user, 2026-12-12: "I would like a SNMP module … a receiver that runs as a plugin to the tap.
  it can take a link, and name and password and read all the items in the tree. there should be a click button that
  enables the re-transmission of the MIB … everytime a mib is added a new module shows up", "a mib transmitter that is
  sending the data tree of the whole IS-12 control protocol and tally status", "this SNMP module should be an
  installation option").
- It started from [LikeDotAudio/APK.plugin.protocol.SNMP](https://github.com/LikeDotAudio/APK.plugin.protocol.SNMP)
  (its OID grammar).

## How to use

SNMP AGENT does two jobs. TRANSMIT lets other equipment read this Tap. The form at its foot adds a device that you want
to read: type its link and its name, then push Add. A new module opens for that device and shows all that it says. Push
RETRANSMIT on it to send that tree on with the Tap's own.

## Receivers: the whole MIB of an agent

- Add a MIB with a **link** (`snmp://host:161`, `host:port`, `host`), a **name** and a **password**:
  - No password: SNMPv2c, with the name as the community (`public` when it is empty), walked with GETBULK. When an
    agent does not answer v2c, the receiver asks in v1 (GETNEXT).
  - A password (8 characters or more): SNMPv3, with the name as the user. The receiver discovers the engine. Then it
    tries SHA + AES-128, MD5 + AES-128, SHA, MD5, in that order, and keeps the first that the agent accepts. The same
    password is used for the authentication and the privacy.
- The receiver walks the whole MIB (all under `1.3.6.1`, max. 100 000 objects or 3 min). Each MIB becomes **a module
  of its own** in the XTM, named after the agent's `sysName`.
- A bad login tells why: `wrong password (digest)`, `unknown user name`, `the agent refuses this security level`.

## Transmitter: the Tap's tree

The transmitter is an agent on **UDP 161** (`WBS_SNMP_PORT`). When 161 is refused, it uses 1161 (the Linux
installer's `setcap cap_net_bind_service` gives it 161). It is read only, v1 and v2c, with its community (`public` by
default). It answers GET, GETNEXT and GETBULK. SET gets notWritable. It serves:

| OID | What |
|---|---|
| `1.3.6.1.2.1.1` | MIB-II system: sysDescr, sysObjectID, sysUpTime, sysName … |
| `wbsTap.1` | wbsTapInfo: host, version, uptime, counts |
| `wbsTap.2.1` | wbsIs12DeviceTable: each Tap module as its NMOS IS-12 device (module, control URL, objects) |
| `wbsTap.3.1` | wbsIs12ObjectTable: **the whole IS-12 control tree**, indexed by device and IS-12 oid: role, class id, kind (block / manager / endpoint / parameter / monitor), description, owner, value, path, user label |
| `wbsTap.4.1` | wbsTallyTable: **each NMOS IS-07 tally**: path, label, group, value, state (off 1 / on 2 / value 3), from, changed |
| `wbsTap.5.1` | wbsSourceTable: the MIBs received, their state, and if they are re-transmitted |
| `wbsTap.6.<id>.…` | wbsRetransmit: each re-transmitted MIB, with its own OIDs after its id |

`wbsTap` is `1.3.6.1.4.1.32473.1`. 32473 is IANA's enterprise number for documentation (RFC 5612). The Tap uses it
until Ward-Beck has its own number. `WBS_SNMP_ROOT` moves it. The MIB module is
[`rust/WBS-TAP-MIB.txt`](rust/WBS-TAP-MIB.txt). It is also at `GET /api/snmp/mib` and behind the face's **MIB** key.

The agent builds the tree when someone asks for it, max. once in 2 s. When nobody asks, it does no work.

## Controls

SNMP AGENT:

| Control | What it does |
|---|---|
| TRANSMIT | Turns the agent on and off (lit while on) |
| TREE | Shows the tree that the agent sends, as a module (SNMP TRANSMITTED) |
| MIB | Saves WBS-TAP-MIB.txt |
| The screen | `UDP <port> · <community>`, or `OFF`, `PROFILE: NOT SERVED`, `PORT TAKEN`, `NO TAP`, `NOT INSTALLED` |
| The form | Link, name, password and **Add**: adds a MIB |

One module for each MIB (the name of the device is at its foot):

| Control | What it does |
|---|---|
| The head | The link, the security (v2c, v1, v3 SHA+AES …), the user and the state (`WALKING · n`, `n OBJECTS`, `ERROR`, `WAITING`) |
| RETRANSMIT | A latching key, lit while on: puts the MIB's tree into the transmitter under `wbsRetransmit.<id>`. A re-transmitted MIB is walked again each 5 min. |
| WALK | Reads the whole MIB again |
| × | Forgets the MIB (after a confirmation) |
| The tree | The whole tree (MIB-II names where known), 400 rows at a time while you scroll |

## Install option

- `tap.json` `"snmp": true` turns it on. `WBS_SNMP=1` / `0` overrides it.
- Linux / macOS: `install.sh --snmp` / `--no-snmp`. Windows: `install.ps1 -Snmp` / `-NoSnmp`. A new install asks. An
  upgrade keeps the choice.
- Not installed: nothing starts, and nothing listens. `/api/snmp` answers `{"installed": false}`, and the XTM tab
  shows NOT INSTALLED.
- The install profile still applies: with a profile that serves nothing (listen, local), the agent does not answer.

## API

On the Tap, `localhost:8467`:

```
GET  /api/snmp                                         {installed, transmit, sources, events}
GET  /api/snmp?tree=<id|tap>[&from=<oid>][&limit=n]    the rows of a walked tree (tap: what the transmitter sends)
GET  /api/snmp/mib                                     WBS-TAP-MIB (text)
POST /api/snmp  {"add": {link, name, password}} | {"remove": id} | {"walk": id}
                | {"retransmit": {id, on}} | {"transmit": bool} | {"community": text}
```

| Field | Contents |
|---|---|
| `transmit` | `on`, `serving`, `port`, `community`, `root`, `versions`, `requests`, `refused`, `announce` |
| `sources[]` | `id`, `name`, `link`, `user`, `has_password`, `retransmit`, `state`, `error`, `security`, `objects`, `progress`, `at`, `arc` |
| `events[]` | `t`, `msg` (max. 100) |
| `?tree=` reply | `tree`, `name`, `total`, `rows[]` (`oid`, `name`, `type`, `value`), `next` (the `from` of the next page, or null) |

The reply to a `POST` is the `GET` reply. The Tap keeps the settings in `snmp.json` beside its log (`WBS_SNMP_FILE`
moves it). The file has mode 0600, because it holds the v3 passwords.

## Build with it

The crate is a member of the Tap's workspace. In a crate of that workspace:

```toml
wbs-snmp.workspace = true
```

This example asks for one object and answers from a tree of its own:

```rust
use wbs_snmp::ber::{Oid, Value};
use wbs_snmp::{agent, mib::Tree, pdu::{self, Pdu}};

let name: Oid = "1.3.6.1.2.1.1.5.0".parse().unwrap(); // sysName.0
let tree = Tree::from([(name.clone(), Value::text("BENCH"))]);

let ask = Pdu::new(pdu::GET, 1, vec![(name, Value::Null)]);
let wire = pdu::community_encode(1, b"public", &ask); // v2c: send these bytes over UDP

let (version, _community, request) = pdu::community_decode(&wire).unwrap();
let reply = agent::answer(&tree, &request, version == 0);
assert_eq!(reply.binds[0].1, Value::text("BENCH"));
```

Build and test it in the Tap: `cargo test -p wbs-snmp`. The test compiles and runs the example (it is in
`rust/src/lib.rs`).

## Reuse it

- **The wire format alone**: `ber`, `pdu` and `usm` need no Tap. Use them to read or write SNMP in another program.
- **A receiver**: `client::Session::open(link, name, password)`, then `walk`, reads a whole MIB.
- **An agent of your own tree**: `agent::answer` gives the reply to one request over a `mib::Tree`.
- **In a Tap**: the host calls `wbs_snmp::plug()`. This adds `/api/snmp`. SNMP must be installed (see above).

## Files

| File | Job |
|---|---|
| `rust/src/lib.rs` | The install switch, `GET`/`POST /api/snmp`, the devices list and the start |
| `rust/src/store.rs` | The shared state, `snmp.json` and the events |
| `rust/src/receive.rs` | The walk threads: each MIB, and the re-walk of the re-transmitted MIBs |
| `rust/src/client.rs` | The SNMP session to one agent (v1, v2c, v3) and the walk of its tree |
| `rust/src/tap_tree.rs` | The IS-12 devices, the IS-07 tallies and the MIBs, collected for the transmitted tree |
| `rust/src/mib.rs` | The layout of the transmitted tree (WBS-TAP-MIB) and the names of known OIDs |
| `rust/src/agent.rs` | The agent on UDP: GET, GETNEXT, GETBULK, SET |
| `rust/src/pdu.rs` | The SNMP messages: the PDU, the v1 / v2c message and the v3 message |
| `rust/src/ber.rs` | BER: the OID and the values |
| `rust/src/usm.rs` | SNMPv3 security: the keys, the HMAC-96 digest and AES-128 |
| `rust/src/plugin.rs` | The plugin for the Tap host: the routes, the devices and the start |
| `rust/build.rs` | Writes the plugin's endpoint catalogue |
| `rust/WBS-TAP-MIB.txt` | The MIB module of the transmitter |
| `web/index.ts` | The face (M161): SNMP AGENT, the form and one module for each MIB |
| `web/snmp.css` | The face's styles |
| `module.json` | The cards of the modules: what each is, its engine and its guide |
| `test/module-test.json` | The checks for `tools/module-test.mjs` (see [TEST.md](TEST.md)) |

SNMP mirrors the IS-12 tree and the IS-07 tallies, and adds no state of its own to them. It reads them from two
libraries: `wbs-nmos-model` (the Tap's `utils/nmos-model`: the device model and ids that the IS-12 plugin serves) and
`wbs-tally` (the Tap's `utils/tally`: the one store of tallies that the IS-07 plugin writes). It does not depend on the
IS-12 or IS-07 plugins (the Tap's `host/tests/modular.rs`: a plugin depends only on libraries).

Where it is mounted:

- Tap: `modules/SNMP.WBSps.ca` (`rust/` is a workspace member; the host calls `wbs_snmp::plug()`).
- XTM: `SNMP.WBSps.ca/`. `SnmpView` mounts in `src/views/discovery-view.ts` (bucket page "SNMP"). `css/xtm.css` imports
  `web/snmp.css`.

Test procedure: [TEST.md](TEST.md).

## Licence

Licensed under the Apache License 2.0 (see LICENSE and NOTICE). © 2016 Tony Kuzub, contributor and maintainer.
Ward-Beck Systems is a trademark.
