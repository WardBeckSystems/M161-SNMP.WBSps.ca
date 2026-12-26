# Test: M161 SNMP

## Automated test

From a clone of this repository alone: `node test/run.mjs` (it fetches the shell that
[module-interface.json](module-interface.json) names and writes `test/results/`; the guide is "Test a module" in the XTM's
[docs/SDK.md](https://github.com/WardBeckSystems/XTM.WBSps.ca/blob/main/docs/SDK.md#test-a-module)).

Run this command in the XTM ([XTM.WBSps.ca](https://github.com/WardBeckSystems/XTM.WBSps.ca)):

```sh
node tools/module-test.mjs SNMP.WBSps.ca
```

The command uses [test/module-test.json](test/module-test.json). It checks these items:

| Check | What it checks |
|---|---|
| Links | The links in the documents |
| `cargo test -p wbs-snmp` | See the list below |
| The XTM, headless, on DISCOVERY | The SNMP AGENT module on the page, and its model number `M161` |
| `GET /api/snmp` (only when the Tap answers) | The key `installed` |

`cargo test -p wbs-snmp` (in the [Tap](https://github.com/WardBeckSystems/Ward-Beck-Audio-Tap)) checks these items:

| Check | What it checks |
|---|---|
| `ber.rs` | The OID text and BER round trip (also large arcs), the SNMP order of OIDs, the round trip of each value type |
| `pdu.rs` | A v2c message round trip. The v3 layout: the auth octets are found, and the message reads back. |
| `usm.rs` | RFC 3414's key vectors (`maplesyrup`, MD5 and SHA). An AES round trip. A signature that fails after a change. |
| `client.rs` | The links: the default port, a port, a path, IPv6, an empty link |
| `mib.rs` | The layout of the tree: the IS-12 object table, the tally state, a re-transmitted MIB, sysName, the names |
| `agent.rs` | The agent's GET, GETNEXT, GETBULK, the end of the MIB in v1, and SET |
| `lib.rs` | The example of "Build with it" in the README. The pages of a tree in `GET /api/snmp?tree=` |

These checks need no network.

## Test by hand

You need an SNMP agent (for example net-snmp `snmpd`) and the net-snmp tools. Install the Tap with `--snmp`.

1. Open the Discovery bay, tab SNMP. Make sure that the screen shows `UDP 161 · public` (or `UDP 1161`).
2. Add the agent with a link and no password. Make sure that a module comes, shows `WALKING · n`, then `n OBJECTS`,
   and takes the agent's sysName.
3. Add the agent again with a v3 user and its password. Make sure that the head shows `v3 SHA+AES` (or the security
   that the agent uses). Add it with a wrong password: make sure that the module shows `wrong password (digest)`.
4. Send `POST /api/snmp {"retransmit": {"id": 1, "on": true}}`. Make sure that the Tap refuses it. The agent never
   sends the MIB of another device.
5. Run `snmpwalk -v2c -c public <tap> 1.3.6.1.4.1.32473.1.4`. Make sure that the IS-07 tallies come back. Run
   `snmpget -v1` on `sysName.0`: make sure that it answers. Use a wrong community: make sure that nothing answers.
6. Load `rust/WBS-TAP-MIB.txt` into net-snmp. Make sure that it names the OIDs
   (`WBS-TAP-MIB::wbsTallyState.1 = INTEGER: on(2)`).

Last test by hand: 2026-12-12 (before the removal of RETRANSMIT on 2026-12-17), against net-snmp 5.9 `snmpd`. v2c, v3 SHA+AES and v3 MD5 each walked the whole agent
(29 090 objects in approx. 0.5 s). A wrong password and an unknown user were reported as such. `snmpwalk -v2c` over
the Tap's transmitter read 102 098 varbinds (45 IS-12 devices, 5 550 IS-12 objects, 5 220 tallies). `snmpget -v1`
answered, and a wrong community got no answer. A re-transmitted MIB's `sysName` was read back under `wbsTap.6.2`.
net-snmp loaded `WBS-TAP-MIB` and named what the Tap sends. Each MIB module took the agent's sysName (`BENCH-AGENT`).

## Test this repository alone

A clone of this repository is enough: the shared crates come from git.

```sh
cargo test --locked --manifest-path rust/Cargo.toml
```
