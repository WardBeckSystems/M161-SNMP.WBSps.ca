# Block diagrams: SNMP.WBSps.ca

Written from `blocks.json` by `tools/block_diagrams.py`; do not edit by hand. Solid lines: audio or data. Dotted lines: side chain or control.

## M161-AGENT SNMP Agent and Transmitted tree

Read from: [rust/src/lib.rs](rust/src/lib.rs), [rust/src/plugin.rs](rust/src/plugin.rs), [rust/src/store.rs](rust/src/store.rs), [rust/src/agent.rs](rust/src/agent.rs), [rust/src/pdu.rs](rust/src/pdu.rs), [rust/src/ber.rs](rust/src/ber.rs), [rust/src/mib.rs](rust/src/mib.rs), [rust/src/tap_tree.rs](rust/src/tap_tree.rs)

```mermaid
flowchart LR
    M161_AGENT__udp(["UDP 161"])
    M161_AGENT__access{{"TRANSMIT, COMMUNITY"}}
    M161_AGENT__answer["GET, NEXT, BULK"]
    M161_AGENT__modules(["TAP MODULES"])
    M161_AGENT__tallies(["IS-07 TALLIES"])
    M161_AGENT__tree[("OID TREE")]
    M161_AGENT__reply(["RESPONSE PDU"])
    M161_AGENT__face(["TRANSMITTED ROWS"])
    M161_AGENT__udp --> M161_AGENT__access
    M161_AGENT__access --> M161_AGENT__answer
    M161_AGENT__modules --> M161_AGENT__tree
    M161_AGENT__tallies --> M161_AGENT__tree
    M161_AGENT__tree --> M161_AGENT__answer
    M161_AGENT__answer --> M161_AGENT__reply
    M161_AGENT__tree --> M161_AGENT__face
```

| Block | Role | What it does | Parameters |
|---|---|---|---|
| UDP 161 | input | WBS_SNMP_PORT; 1161 when 161 is refused; runs only when SNMP is installed | – |
| TRANSMIT, COMMUNITY | switch | Silent unless TRANSMIT is on and the profile announces; v1 and v2c with the community (public), v3 refused | – |
| GET, NEXT, BULK | processor | Read only, SET is refused; at most 200 repetitions, about 60000 bytes a reply | – |
| TAP MODULES | input | Each module as its IS-12 device: objects, values, user labels | – |
| IS-07 TALLIES | input | Every tally with its path, state and time | – |
| OID TREE | store | MIB-II system and WBS-TAP-MIB under 1.3.6.1.4.1.32473.1, built on demand and kept 2 s | – |
| RESPONSE PDU | output | Back to the asking address | – |
| TRANSMITTED ROWS | output | GET /api/snmp?tree=tap, 400 rows a page | – |

## M161-RECEIVER SNMP Receiver (one per device added)

Read from: [rust/src/lib.rs](rust/src/lib.rs), [rust/src/store.rs](rust/src/store.rs), [rust/src/receive.rs](rust/src/receive.rs), [rust/src/client.rs](rust/src/client.rs), [rust/src/pdu.rs](rust/src/pdu.rs), [rust/src/usm.rs](rust/src/usm.rs)

```mermaid
flowchart LR
    M161_RECEIVER__add(["ADD LINK"])
    M161_RECEIVER__walker[["WALK THREAD"]]
    M161_RECEIVER__session["SNMP SESSION"]
    M161_RECEIVER__remote(["REMOTE AGENT"])
    M161_RECEIVER__walked[("WALKED TREE")]
    M161_RECEIVER__face(["TREE ROWS"])
    M161_RECEIVER__add --> M161_RECEIVER__walker
    M161_RECEIVER__session --> M161_RECEIVER__remote
    M161_RECEIVER__remote --> M161_RECEIVER__session
    M161_RECEIVER__session --> M161_RECEIVER__walked
    M161_RECEIVER__walked --> M161_RECEIVER__face
    M161_RECEIVER__walker -.-> M161_RECEIVER__session
```

| Block | Role | What it does | Parameters |
|---|---|---|---|
| ADD LINK | input | Link, name, password (8 or more for v3); kept in snmp.json, mode 0600 on Unix | – |
| WALK THREAD | control | WALK, ADD or the first look starts one walk of 1.3.6.1 | – |
| SNMP SESSION | processor | v2c else v1 with no password; v3 SHA-1 or MD5, AES-128 or none; 1.5 s timeout, 2 retries | – |
| REMOTE AGENT | input | UDP port 161 by default; GETBULK of 25, GETNEXT in v1 | – |
| WALKED TREE | store | At most 100000 objects or 180 s; sysName names the module | – |
| TREE ROWS | output | GET /api/snmp?tree=, shown only: never retransmitted | – |
