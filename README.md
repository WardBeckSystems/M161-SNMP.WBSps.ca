# SNMP · WBSps.ca

The Ward-Beck Audio Tap's **SNMP**, as a module: its face (`web/`, a tab of the XTM Discovery bay) and its Tap plugin (`rust/`, crate `wbs-snmp`), together. It is an **install option**: the Tap runs it only where it was chosen.

Started from [LikeDotAudio/APK.plugin.protocol.SNMP](https://github.com/LikeDotAudio/APK.plugin.protocol.SNMP) (its OID grammar).

## Receivers: any agent's whole MIB

- Add a MIB with a **link** (`snmp://host:161`, `host:port`, `host`), a **name** and a **password**:
  - no password: SNMPv2c, the name as the community (`public` when empty), walked with GETBULK; an agent that does not answer v2c is asked in v1 (GETNEXT).
  - a password (8 characters or more): SNMPv3, the name as the user. The engine is discovered, then SHA + AES-128, MD5 + AES-128, SHA, MD5 are tried in that order; the first the agent takes is kept. The same password is used for authentication and privacy.
- Each MIB is walked whole (everything under `1.3.6.1`, up to 100 000 objects or 3 minutes) and becomes **a module of its own** in the XTM, named after the agent's `sysName`. The module shows its link, the security it settled on, its object count and the whole tree (MIB-II names where known), 400 rows at a time.
- **RETRANSMIT** (a latching key, lit while on) puts that MIB's tree into the transmitter, under `wbsRetransmit.<id>` followed by the agent's own OIDs. A re-transmitted MIB is walked again every 5 minutes. **WALK** reads it all again.
- Bad credentials say why: `wrong password (digest)`, `unknown user name`, `the agent refuses this security level`.

## Transmitter: the Tap's tree

An agent on **UDP 161** (`WBS_SNMP_PORT`; it falls back to 1161 when 161 is refused. The Linux installer's `setcap cap_net_bind_service` gives it 161). It is read only, v1 and v2c, with its community (`public` by default). It answers GET, GETNEXT and GETBULK; SET answers notWritable. It serves:

| OID | What |
|---|---|
| `1.3.6.1.2.1.1` | MIB-II system: sysDescr, sysObjectID, sysUpTime, sysName … |
| `wbsTap.1` | wbsTapInfo: host, version, uptime, counts |
| `wbsTap.2.1` | wbsIs12DeviceTable: every Tap module as its NMOS IS-12 device (module, control URL, objects) |
| `wbsTap.3.1` | wbsIs12ObjectTable: **the whole IS-12 control tree**, indexed by device and IS-12 oid: role, class id, kind (block / manager / endpoint / parameter), description, owner, value, path, user label |
| `wbsTap.4.1` | wbsTallyTable: **every NMOS IS-07 tally**: path, label, group, value, state (off 1 / on 2 / value 3), from, changed |
| `wbsTap.5.1` | wbsSourceTable: the MIBs received, their state and whether they are re-transmitted |
| `wbsTap.6.<id>.…` | wbsRetransmit: each re-transmitted MIB, its own OIDs whole after its id |

`wbsTap` is `1.3.6.1.4.1.32473.1`. 32473 is IANA's enterprise number for documentation (RFC 5612), used until Ward-Beck has its own. `WBS_SNMP_ROOT` moves it. The MIB module is [`rust/WBS-TAP-MIB.txt`](rust/WBS-TAP-MIB.txt), also at `GET /api/snmp/mib` and behind the face's **MIB** key.

The tree is built when someone asks for it, at most once every 2 seconds. When nobody asks, it does no work.

## Install option

- `tap.json` `"snmp": true` turns it on. `WBS_SNMP=1` / `0` overrides it.
- Linux / macOS: `install.sh --snmp` / `--no-snmp`. Windows: `install.ps1 -Snmp` / `-NoSnmp`. A new install asks; an upgrade keeps the choice.
- Not installed: nothing starts, nothing listens. `/api/snmp` answers `{"installed": false}` and the XTM tab says NOT INSTALLED.
- The install profile still applies: a profile that serves nothing (listen, local) does not answer on the agent.

## API (on the Tap, `localhost:8467`)

    GET  /api/snmp                       {installed, transmit, sources, events}
    GET  /api/snmp?tree=<id|tap>[&from=<oid>][&limit=n]   a walked tree's rows (tap: what the transmitter sends)
    GET  /api/snmp/mib                   WBS-TAP-MIB (text)
    POST /api/snmp  {"add": {link, name, password}} | {"remove": id} | {"walk": id}
                    | {"retransmit": {id, on}} | {"transmit": bool} | {"community": text}

Saved in `snmp.json` beside the Tap's log (mode 0600: it holds the v3 passwords).

## Checked

- `cargo test -p wbs-snmp`: BER, OIDs and their order, PDUs, the v3 message layout, RFC 3414's key vectors (`maplesyrup`), AES round trip, the tree layout, the agent's GET / GETNEXT / GETBULK / SET.
- Against net-snmp 5.9 `snmpd` (2026-12-12): v2c, v3 SHA+AES and v3 MD5 each walked the whole agent (29 090 objects in about 0.5 s). A wrong password and an unknown user were reported as such. `snmpwalk -v2c` over the Tap's transmitter read 102 098 varbinds (45 IS-12 devices, 5 550 IS-12 objects, 5 220 tallies). `snmpget -v1` answered, a wrong community got no answer, and a re-transmitted MIB's `sysName` was read back under `wbsTap.6.2`. net-snmp loads `WBS-TAP-MIB` and names what the Tap sends (`WBS-TAP-MIB::wbsTallyState.1 = INTEGER: on(2)`). Each MIB module took the agent's sysName (`BENCH-AGENT`).

## Where it is mounted

- Tap: `modules/SNMP.WBSps.ca` (`rust/` is a workspace member; the host plugs `wbs_snmp::plug()`).
- XTM: `SNMP.WBSps.ca/`. `SnmpView` mounts in `src/views/discovery-view.ts` (rack page "SNMP"); `web/snmp.css` is imported in `css/xtm.css`.

© 2016 Tony Kuzub. Ward-Beck Systems is a trademark. See LICENSE.
