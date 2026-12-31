# M161 SNMP: receivers and transmitter

<!-- made:blocks -->
## Block diagrams

Solid lines: audio or data. Dotted lines: side chain or control. What each block does: [BLOCKS.md](BLOCKS.md).

### M161-AGENT SNMP Agent and Transmitted tree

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

### M161-RECEIVER SNMP Receiver (one per device added)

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

<!-- /made:blocks -->

<!-- made:top -->
| Module | What it does | Live module | Archive document | Core code |
|---|---|---|---|---|
| **M161 SNMP Agent** | SENDS THE TREE OF THE TAP | [#discovery-8](https://xtm.wbsps.ca/#discovery-8) | new module | [wbs-snmp](https://github.com/WardBeckSystems/M161-SNMP.WBSps.ca/tree/main/rust/src) |
| **M161 SNMP Receiver** | READS THE WHOLE MIB OF ONE DEVICE | [#discovery](https://xtm.wbsps.ca/#discovery) | new module | [wbs-snmp](https://github.com/WardBeckSystems/M161-SNMP.WBSps.ca/tree/main/rust/src) |
| **M161 SNMP Transmitted** | THE TREE THAT THE AGENT SENDS | [#discovery](https://xtm.wbsps.ca/#discovery) | new module | [wbs-snmp](https://github.com/WardBeckSystems/M161-SNMP.WBSps.ca/tree/main/rust/src) |
<!-- /made:top -->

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

## Manual

<!-- made:manual -->
The same manual is in the console: put the pointer on the module and press **?**.

- M161 SNMP Agent
- M161 SNMP Receiver
- M161 SNMP Transmitted

### M161 SNMP Agent

#### What it is for

This module lets a network monitoring system read the Audio Tap, and lets the console read other equipment. SNMP (Simple Network Management Protocol) is the usual protocol for the supervision of switches, power supplies and transmitters.

#### How it works

The module does two jobs. TRANSMIT starts an agent that answers questions about the Tap: its modules, all parameters and all tallies. It is read only, for SNMP v1 and v2c. The form at the bottom adds another device. The Tap reads all its data one time, and a new module shows it. The agent never sends the data of another device.

#### On the face

| No. | Control | What it does |
|---|---|---|
| 1 | **TRANSMIT** | Starts and stops the agent. The key lights while it is on. It starts on. |
| 2 | **TREE** | Shows all that the agent sends, in the module SNMP TRANSMITTED. Push it again to close that module. |
| 3 | **MIB** | Saves the file WBS-TAP-MIB.txt. A MIB (Management Information Base) tells the monitoring system the names of the data. |
| 4 | **State screen** | Shows UDP (User Datagram Protocol), the port and the community. OFF means that the agent is stopped. |
| 5 | **Link** | The address of the device to read, such as snmp://10.0.0.5:161. |
| 6 | **Community or user** | The community for v2c, or the user name for v3. An empty box means public. |
| 7 | **Password** | The password for SNMP v3, 8 characters or more. Leave it empty for v2c. |
| 8 | **ADD** | Adds the device and starts to read it. |
| 9 | **Message line** | Shows the error when the device cannot be added. |

#### How to let a monitoring system read the Tap

1. Push TRANSMIT until it lights.
2. Push MIB and put the file in the monitoring system.
3. Read the port and the community on the state screen.
4. Set the address of this computer, the port and the community in the monitoring system.
5. Start a walk there.

**Result:** The monitoring system shows the modules, parameters and tallies of the Tap.

#### How to read another device

1. Type the link of the device.
2. Type its community, or its user name and password.
3. Push ADD.
4. Wait for the new module.

**Result:** A new module with the name of the device shows all its data.

#### If something is wrong

| What you see or hear | Why | What to do |
|---|---|---|
| The state screen shows NO TAP. | The Audio Tap does not run on this computer. | Start the Ward-Beck Audio Tap on this computer. If you do not have it, push the NO TAP screen to download it. |
| The screen shows NOT INSTALLED. | SNMP is an option of the installer, and it was not selected. | Install the Tap again with the option --snmp. |
| The screen shows PROFILE: NOT SERVED. | The install profile of the Tap does not serve the network. | Install the Tap again with a profile that announces. |
| The port on the screen is 1161 and not 161. | The system did not permit port 161 to the Tap. | Set port 1161 in the monitoring system, or install the Tap with its installer. |
| The monitoring system gets no answer. | The community is different, or the firewall blocks the port. | Compare the community with the state screen. Then open the UDP port. |

#### Good to know

- The agent uses the number 1.3.6.1.4.1.32473.1. This is a number for documentation, until Ward-Beck has its own.

### M161 SNMP Receiver

#### What it is for

This module shows all the data of one SNMP device. There is one module for each device that you added in SNMP AGENT, with the name of the device at its foot. SNMP is the Simple Network Management Protocol.

#### How it works

The Audio Tap asks the device for each object, one after the other. This is a walk. It stops at 100 000 objects or after 3 min. The values are those of the last walk: they do not change until you push WALK. Without a password the Tap uses v2c, and v1 when the device does not answer. With a password it uses v3.

#### On the face

| No. | Control | What it does |
|---|---|---|
| 1 | **Link line** | Shows the address of the device. |
| 2 | **State line** | Shows the version of SNMP, the community or user, and the state: WAITING, WALKING with a count, OBJECTS with the total, or ERROR. |
| 3 | **WALK** | Reads the whole device again. The key lights during the walk. |
| 4 | **×** | Forgets the device. A question comes first. |
| 5 | **Tree** | Shows the name or number of each object with its value. Scroll down to load more, 400 lines at a time. Hold the pointer on a line to read its number and type. |

#### How to read the newest values

1. Push WALK.
2. Wait until the state line shows OBJECTS.
3. Scroll to the object that you need.

**Result:** The tree shows the values of this moment.

#### How to find the object number for a monitoring system

1. Find the value that you know in the tree.
2. Hold the pointer on its line.
3. Read the number.

**Result:** You have the object number and its type for the monitoring system.

#### If something is wrong

| What you see or hear | Why | What to do |
|---|---|---|
| The state line shows ERROR. | The device did not answer, or the login is wrong. | Read the red text. Test the address, then add the device again with the correct community or password. |
| The text says “wrong password (digest)”. | The v3 password is not correct. | Push × and add the device again with the correct password. |
| The values do not change. | The module shows the last walk, not live data. | Push WALK. |

### M161 SNMP Transmitted

#### What it is for

This module shows what the SNMP agent of the Audio Tap sends. Use it to find the object number of a parameter or tally for a monitoring system. SNMP is the Simple Network Management Protocol.

#### How it works

The tree has the system data, a table of the Tap modules, a table of all parameters and a table of all tallies. The Tap builds it at the moment that someone asks. The module shows the tree of the moment when you opened it with TREE.

#### On the face

| No. | Control | What it does |
|---|---|---|
| 1 | **Root line** | Shows the number that all objects of the Tap start with, and the parts of the tree. |
| 2 | **Tree** | Shows the name or number of each object with its value. Scroll down to load more, 400 lines at a time. Hold the pointer on a line to read its number and type. |

#### How to find the object number of a tally

1. Push TREE in SNMP AGENT.
2. Scroll to the tallies, near the end of the tree.
3. Hold the pointer on the line of the tally.
4. Read the number and type it in the monitoring system.

**Result:** The monitoring system can read the state of that tally.

#### How to see the newest values

1. Push TREE in SNMP AGENT to close this module.
2. Push TREE again.

**Result:** The tree shows the values of this moment.

#### If something is wrong

| What you see or hear | Why | What to do |
|---|---|---|
| The module is not there. | TREE is off. | Push TREE in SNMP AGENT. |
| The tree shows data, but the monitoring system gets nothing. | The agent is stopped. The tree also shows without it. | Push TRANSMIT in SNMP AGENT until it lights. |
<!-- /made:manual -->

## Front

<!-- made:front -->
<img src="docs/front.png" alt="The front of the M161 SNMP Agent" height="420">
<!-- /made:front -->

## In its bucket

<!-- made:bucket -->
<img src="docs/bucket.png" alt="The whole bucket: DISCOVERY in the XTM" width="100%">
<!-- /made:bucket -->

## Its board

<!-- made:board -->
Hold the model number M161 for 0.6 s: the board opens.

<img src="docs/pcb.png" alt="The board: IN, GUIDE, CIRCUIT, SETTINGS, OUT" width="100%">
<!-- /made:board -->

## How to use

<!-- made:use -->
Open the XTM at [#discovery-8](https://xtm.wbsps.ca/#discovery-8) and [#discovery](https://xtm.wbsps.ca/#discovery). The [Ward-Beck Audio Tap](https://github.com/WardBeckSystems/Ward-Beck-Audio-Tap) must run on the same computer.

**M161 SNMP Agent**

1. PUSH TRANSMIT until it lights: the agent runs.
2. PUSH TREE to see what it sends.
3. TYPE a device's link, like snmp://10.0.0.5:161.
4. TYPE its community below, for example public.
5. PUSH ADD to read its MIB.
6. WATCH a new module open for it.

**M161 SNMP Receiver**

1. PUSH WALK to read the whole MIB.
2. WATCH OBJECTS. It counts what was read.
3. TURN the wheel to scroll the tree.
4. WATCH the rows. Each row is one object.

**M161 SNMP Transmitted**

1. PUSH TRANSMIT on the agent until it lights.
2. PUSH TREE on the agent module.
3. WATCH the rows. Each row is one object.
<!-- /made:use -->

SNMP AGENT does two jobs. TRANSMIT lets other equipment read this Tap. The form at its foot adds a device that you want
to read: type its link and its name, then push Add. A new module opens for that device and shows all that it says. It is
shown here only: the agent never sends another device's MIB on (a protocol passes on only the Tap's own data; another
device's value goes on only through LOGIC's Scratch blocks).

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
| WALK | Reads the whole MIB again |
| × | Forgets the MIB (after a confirmation) |
| The tree | The whole tree (MIB-II names where known), 400 rows at a time while you scroll |

## Ins and outs

<!-- made:io -->
In: data only, no audio; out: data only, no audio.
<!-- /made:io -->

## API

<!-- made:api -->
The Tap answers on `http://localhost:8467`. The answers below are from a Tap with no settings, cut where "…" stands. Send a body with `curl -s localhost:8467/<route> -d '<body>'`.

**`GET /api/snmp`**

```json
{
  "installed": true,
  "transmit": {
    "on": true,
    "serving": true,
    "port": 161,
    "community": "public",
    "root": "1.3.6.1.4.1.32473.1",
    "versions": ["v1", "v2c"],
    "requests": 0,
    "refused": 0,
    "…": "1 more key"
  },
  "sources": [],
  "events": [{ "t": 1797520000, "msg": "transmitter on UDP 161, root 1.3.6.1.4.1.32473.1" }]
}
```

**`POST /api/snmp`**. The answer is the new state, as `GET` gives it.

```jsonc
{"transmit":true}
{"transmit":false}
```

**`GET /api/snmp/mib`**: WBS-TAP-MIB, the MIB module of the transmitter (text)

The answer is text/plain.
<!-- /made:api -->

On the Tap, `localhost:8467`:

```
GET  /api/snmp                                         {installed, transmit, sources, events}
GET  /api/snmp?tree=<id|tap>[&from=<oid>][&limit=n]    the rows of a walked tree (tap: what the transmitter sends)
GET  /api/snmp/mib                                     WBS-TAP-MIB (text)
POST /api/snmp  {"add": {link, name, password}} | {"remove": id} | {"walk": id}
                | {"transmit": bool} | {"community": text}
```

`{"retransmit": …}` gives an error. The user removed this function (2026-12-17): the agent sends only the data of the
Tap. `sources[].retransmit` is always `false`.

| Field | Contents |
|---|---|
| `transmit` | `on`, `serving`, `port`, `community`, `root`, `versions`, `requests`, `refused`, `announce` |
| `sources[]` | `id`, `name`, `link`, `user`, `has_password`, `retransmit`, `state`, `error`, `security`, `objects`, `progress`, `at`, `arc` |
| `events[]` | `t`, `msg` (max. 100) |
| `?tree=` reply | `tree`, `name`, `total`, `rows[]` (`oid`, `name`, `type`, `value`), `next` (the `from` of the next page, or null) |

The reply to a `POST` is the `GET` reply. The Tap keeps the settings in `snmp.json` beside its log (`WBS_SNMP_FILE`
moves it). The file has mode 0600, because it holds the v3 passwords.

## Hooks and handles

<!-- made:hooks -->
### DSP and engine

Crate [`wbs-snmp`](https://github.com/WardBeckSystems/M161-SNMP.WBSps.ca/tree/main/rust/src)

<details>
<summary>113 public items</summary>

| Public item | What it does |
|---|---|
| `static PORT: AtomicU16 = AtomicU16::new(0)` (`agent`) | The UDP port of the agent (0: not started). |
| `static REQUESTS: AtomicU64 = AtomicU64::new(0)` (`agent`) | The number of requests answered. |
| `static REFUSED: AtomicU64 = AtomicU64::new(0)` (`agent`) | The number of requests refused (v3, a wrong version or community). |
| `fn tree() -> Arc<Tree>` (`agent`) | Gives the tree now. |
| `fn stale()` (`agent`) | Forgets the kept tree, so that the next request builds it again. |
| `fn answer(tree: &Tree, request: &Pdu, version_1: bool) -> Pdu` (`agent`) | Gives the answer to one request PDU (Protocol Data Unit) over `tree`. |
| `fn serve(socket: UdpSocket)` (`agent`) | Answers the requests on `socket` until the Tap stops. |
| `struct Oid(pub Vec<u32>)` (`ber`) | An OBJECT IDENTIFIER: its arcs. |
| `fn starts_with(&self, prefix: &Oid) -> bool` (`ber`, `Oid`) | True when `prefix` is a prefix of this OID. |
| `fn child(&self, arcs: &[u32]) -> Oid` (`ber`, `Oid`) | Gives this OID with `arcs` added. |
| `fn to_ber(&self) -> Vec<u8>` (`ber`, `Oid`) | Gives the X.690 §8.19 contents octets (the first two arcs in one subidentifier). |
| `fn from_ber(contents: &[u8]) -> Result<Oid, String>` (`ber`, `Oid`) | Reads the contents octets of an OID. |
| `const TAG_INTEGER: u8 = 0x02` (`ber`) | INTEGER. |
| `const TAG_OCTET_STRING: u8 = 0x04` (`ber`) | OCTET STRING. |
| `const TAG_NULL: u8 = 0x05` (`ber`) | NULL: no value (a request). |
| `const TAG_OBJECT_IDENTIFIER: u8 = 0x06` (`ber`) | OBJECT IDENTIFIER. |
| `const TAG_SEQUENCE: u8 = 0x30` (`ber`) | SEQUENCE. |
| `const TAG_IP_ADDRESS: u8 = 0x40` (`ber`) | IpAddress. |
| `const TAG_COUNTER32: u8 = 0x41` (`ber`) | Counter32. |
| `const TAG_GAUGE32: u8 = 0x42` (`ber`) | Gauge32 (also Unsigned32). |
| `const TAG_TIME_TICKS: u8 = 0x43` (`ber`) | TimeTicks: hundredths of a second. |
| `const TAG_OPAQUE: u8 = 0x44` (`ber`) | Opaque. |
| `const TAG_COUNTER64: u8 = 0x46` (`ber`) | Counter64 (not in v1). |
| `const TAG_NO_SUCH_OBJECT: u8 = 0x80` (`ber`) | noSuchObject: the agent does not know the object. |
| `const TAG_NO_SUCH_INSTANCE: u8 = 0x81` (`ber`) | noSuchInstance: the object has no such instance. |
| `const TAG_END_OF_MIB_VIEW: u8 = 0x82` (`ber`) | endOfMibView: nothing comes after. |
| `enum Value` (`ber`) | The value of a varbind. |
| `fn text(text: impl AsRef<str>) -> Value` (`ber`, `Value`) | Gives an OCTET STRING of the text. |
| `fn kind(&self) -> &'static str` (`ber`, `Value`) | Gives the name of the type, as a MIB (Management Information Base) writes it. |
| `fn show(&self) -> String` (`ber`, `Value`) | Gives the value as a person reads it: text as text (hexadecimal when it is not printable), ticks as `d hh:mm:ss`. |
| `fn is_exception(&self) -> bool` (`ber`, `Value`) | True for an exception (noSuchObject …), not a value. |
| `fn encode(&self, out: &mut Vec<u8>)` (`ber`, `Value`) | Writes the value as a TLV (Type-Length-Value). |
| `fn decode(tag: u8, contents: &[u8]) -> Result<Value, String>` (`ber`, `Value`) | Reads a value from its tag and contents. |
| `fn length_bytes(length: usize, out: &mut Vec<u8>)` (`ber`) | Writes a BER length (short form below 128, else long form). |
| `fn tlv(tag: u8, body: &[u8], out: &mut Vec<u8>)` (`ber`) | Writes a tag, the length and the body. |
| `fn integer_bytes(integer: i64) -> Vec<u8>` (`ber`) | Gives the shortest two's-complement octets of `integer`. |
| `fn integer_of(contents: &[u8]) -> Result<i64, String>` (`ber`) | Reads a BER INTEGER (1 … 8 octets). |
| `struct Reader<'bytes>` (`ber`) | A reader over BER: one TLV at a time. |
| `fn new(bytes: &'bytes [u8]) -> Self` (`ber`, `Reader`) | Gives a reader at the start of `bytes`. |
| `fn done(&self) -> bool` (`ber`, `Reader`) | True at the end of the buffer. |
| `fn tlv(&mut self) -> Result<(u8, &'bytes [u8], std::ops::Range<usize>), String>` (`ber`, `Reader`) | Reads the next TLV: (tag, contents, the span of the whole TLV in the buffer). |
| `fn expect(&mut self, tag: u8) -> Result<&'bytes [u8], String>` (`ber`, `Reader`) | Reads the next TLV and checks its tag. |
| `fn integer(&mut self) -> Result<i64, String>` (`ber`, `Reader`) | Reads the next INTEGER. |
| `const ROOT: [u32; 4] = [1, 3, 6, 1]` (`client`) | The top of the tree where a walk starts (all that an agent serves under iso.org.dod.internet). |
| `const MOST_OBJECTS: usize = 100_000` (`client`) | The most objects from one agent. |
| `const LONGEST_WALK: Duration = Duration::from_secs(180)` (`client`) | The longest time of one walk. |
| `fn address(link: &str) -> Result<SocketAddr, String>` (`client`) | Gives the agent's address from "snmp://host:port", "udp:host:port", "host:port" or "host" (UDP (User Datagram Protocol) 161 by default). |
| `struct Session` (`client`) | A session to one agent: a connected UDP socket and its security. |
| `fn describe(session: &Session) -> String` (`client`) | Gives the security that the session uses ("v2c", "v1", "v3 SHA+AES" …). |
| `fn open(link: &str, name: &str, password: &str) -> Result<Session, String>` (`client`, `Session`) | Opens a session to the agent at `link`: v2c (or v1) with no password, else SNMPv3. |
| `fn request(&mut self, mut request: Pdu) -> Result<Pdu, String>` (`client`, `Session`) | Sends one request and gives its response PDU (Protocol Data Unit). |
| `fn walk(&mut self, root: &Oid, mut progress: impl FnMut(usize)) -> Result<Vec<(Oid, Value)>, String>` (`client`, `Session`) | Gives the whole tree under `root`, in order, to its end: GETBULK (v2c, v3) or GETNEXT (v1). |
| `const DEFAULT_ROOT: [u32; 8] = [1, 3, 6, 1, 4, 1, 32473, 1]` (`mib`) | The default root of the Tap's tree. |
| `const MIB_TEXT: &str = include_str!("../WBS-TAP-MIB.txt")` (`mib`) | The MIB (Management Information Base) module (WBS-TAP-MIB.txt). |
| `fn root() -> Oid` (`mib`) | Gives the root: WBS_SNMP_ROOT (at least 2 arcs), else `DEFAULT_ROOT`. |
| `type Tree = BTreeMap<Oid, Value>` (`mib`) | The tree: OID (Object Identifier) → value, in SNMP order. |
| `struct Is12Object` (`mib`) | One IS-12 object, as the transmitter lists it. |
| `struct Is12Device` (`mib`) | One IS-12 device (a Tap module). |
| `struct Tally` (`mib`) | One IS-07 tally. |
| `struct Source` (`mib`) | A MIB received (a source), and its tree when it is re-transmitted. |
| `struct Inputs<'a>` (`mib`) | All the data of one tree. |
| `fn tally_state(value: &Json) -> i64` (`mib`) | Gives the state of a tally: 1 off, 2 on (a lamp or key), 3 a value (a number, a word). |
| `fn build(root: &Oid, inputs: &Inputs) -> Tree` (`mib`) | Builds the tree from the data, under `root`. |
| `fn name_of(object_identifier: &Oid, root: &Oid) -> Option<String>` (`mib`) | Gives a name that a person reads, for the OIDs that each agent has (MIB-II system, interfaces) and the Tap's own. |
| `const GET: u8 = 0xa0` (`pdu`) | GetRequest: the value of each object named. |
| `const GETNEXT: u8 = 0xa1` (`pdu`) | GetNextRequest: the object after each one named. |
| `const RESPONSE: u8 = 0xa2` (`pdu`) | Response: the answer. |
| `const SET: u8 = 0xa3` (`pdu`) | SetRequest: write a value (this agent refuses it). |
| `const GETBULK: u8 = 0xa5` (`pdu`) | GetBulkRequest: many objects after the one named (not in v1). |
| `const REPORT: u8 = 0xa8` (`pdu`) | Report: a v3 engine tells what is wrong, or its id and time. |
| `const NO_ERROR: i64 = 0` (`pdu`) | noError. |
| `const TOO_BIG: i64 = 1` (`pdu`) | tooBig: the answer does not fit in one message. |
| `const NO_SUCH_NAME: i64 = 2` (`pdu`) | noSuchName: the v1 answer for an object that is not there. |
| `const GENERAL_ERROR: i64 = 5` (`pdu`) | `genErr`: any other fault. |
| `const NOT_WRITABLE: i64 = 17` (`pdu`) | notWritable: the answer to each SET. |
| `struct Pdu` (`pdu`) | One PDU: its tag, its request identifier, two numbers and the varbinds (variable bindings). |
| `fn new(tag: u8, id: i32, binds: Vec<(Oid, Value)>) -> Pdu` (`pdu`, `Pdu`) | Gives a PDU with both numbers 0. |
| `fn encode(&self) -> Vec<u8>` (`pdu`, `Pdu`) | Writes the PDU as BER. |
| `fn decode(tag: u8, body: &[u8]) -> Result<Pdu, String>` (`pdu`, `Pdu`) | Reads a PDU from its tag and contents. |
| `fn community_encode(version: i64, community: &[u8], pdu: &Pdu) -> Vec<u8>` (`pdu`) | Writes a v1 (0) / v2c (1) message: version, community, PDU. |
| `fn version_of(message: &[u8]) -> Result<i64, String>` (`pdu`) | Gives the version of a message (0 v1, 1 v2c, 3 v3). |
| `fn community_decode(message: &[u8]) -> Result<(i64, Vec<u8>, Pdu), String>` (`pdu`) | Reads a v1 / v2c message: (version, community, PDU). |
| `const FLAG_AUTHENTICATION: u8 = 1` (`pdu`) | The message is signed. |
| `const FLAG_PRIV: u8 = 2` (`pdu`) | The scoped PDU is encrypted. |
| `const FLAG_REPORTABLE: u8 = 4` (`pdu`) | The other side can answer with a Report. |
| `struct Usm` (`pdu`) | The UsmSecurityParameters (RFC 3414 §2.4). |
| `struct V3Out` (`pdu`) | A v3 message laid out: its bytes and where the 12 authentication octets are. |
| `enum Data<'a>` (`pdu`) | The msgData: a plaintext ScopedPDU, or the encrypted ScopedPDU (an OCTET STRING). |
| `fn scoped_pdu(context_engine: &[u8], pdu: &Pdu) -> Vec<u8>` (`pdu`) | Writes a ScopedPDU: the context engine, an empty context name and the PDU. |
| `fn version_3_encode(message_id: i32, flags: u8, usm: &Usm, data: Data) -> V3Out` (`pdu`) | Writes a v3 message with the USM (User-based Security Model) parameters and the data. |
| `struct V3In<'a>` (`pdu`) | A v3 message read: its identifier, flags, USM parameters (and where its authentication octets are), and msgData. |
| `fn version_3_decode(message: &[u8]) -> Result<V3In<'_>, String>` (`pdu`) | Reads a v3 message. |
| `fn scoped_decode(scoped: &[u8]) -> Result<(Vec<u8>, Pdu), String>` (`pdu`) | Reads a ScopedPDU (the plaintext, or the decrypted bytes): (context engine, PDU). |
| `fn plug()` (`plugin`) | Registers the plugin with the host. |
| `fn walk(id: u32)` | Walks the MIB `id` in a thread. |
| `struct SourceConfiguration` | One MIB (Management Information Base) that the user added: its link, its name (community or v3 user) and its password. |
| `struct Walk` | The result of the last walk of one MIB. |
| `fn current_tree() -> mib::Tree` | Builds the whole transmitted tree now (agent.rs keeps it for 2 seconds). |
| `enum AuthenticationProtocol` (`usm`) | The authentication protocol. |
| `fn name(self) -> &'static str` (`usm`, `AuthenticationProtocol`) | Gives "MD5" or "SHA". |
| `fn localized_key(protocol: AuthenticationProtocol, password: &[u8], engine_id: &[u8]) -> Vec<u8>` (`usm`) | Gives the localized key (RFC 3414 A.2): the password repeated to 1 megabyte and hashed (`Ku`), then `H(Ku \| engineID \| Ku)`. |
| `fn digest(protocol: AuthenticationProtocol, key: &[u8], message: &[u8]) -> [u8; 12]` (`usm`) | Gives HMAC-96: the first 12 octets of the HMAC over the whole message (its authentication octets are zero for the HMAC). |
| `fn sign(protocol: AuthenticationProtocol, key: &[u8], message: &mut [u8], at: usize)` (`usm`) | Signs a message: its 12 authentication octets at `at` become the digest. |
| `fn verify(protocol: AuthenticationProtocol, key: &[u8], message: &[u8], at: usize) -> bool` (`usm`) | True when the digest of a message (its authentication octets at `at`) is correct. |
| `fn encrypt(key: &[u8], boots: u32, time: u32, salt: &[u8; 8], plain: &[u8]) -> Vec<u8>` (`usm`) | Encrypts a scoped PDU (Protocol Data Unit). |
| `fn decrypt(key: &[u8], boots: u32, time: u32, salt: &[u8; 8], encrypted: &[u8]) -> Vec<u8>` (`usm`) | Decrypts a scoped PDU. |
| `fn installed() -> bool` | True when SNMP is installed: WBS_SNMP=1 / 0, else tap.json "snmp" (false when it is not there). |
| `fn serving() -> bool` | True when the transmitter answers: SNMP is installed, TRANSMIT is on, and the install profile serves the network. |
| `fn community() -> String` | Gives the community of the transmitter. |
| `fn status(query: &str) -> Json` | Gives the reply of GET /api/snmp: the transmitter, the MIBs and the events, or one page of a tree with `tree=`. |
| `fn control(body: &Map<String, Json>) -> Result<Json, String>` | Applies POST /api/snmp: add, remove, walk, retransmit, transmit or community. |
| `fn devices() -> Vec<wbs_plugin::Device>` | Gives the devices of SNMP (GET /api/plugins): the agent, and one receiver for each MIB. |
| `fn start()` | Starts the agent on UDP 161 (WBS_SNMP_PORT; 1161 when 161 is refused) and the re-walk thread. |

</details>

### Face

| Export | File | What it is |
|---|---|---|
| `class SnmpView` | [web/index.ts](web/index.ts) | The view of the SNMP tab. |

`data-*` handles (the code looks for them): `data-snmp`, `data-snmp-act`, `data-snmp-add`, `data-snmp-list`, `data-snmp-mode`, `data-snmp-msg`, `data-snmp-src`, `data-snmp-tree`.

`data-*` marks (the face writes them; the XTM's shell or CSS reads them): `data-rack-break`, `data-rack-group`, `data-rack-units`.
<!-- /made:hooks -->

## Build with it

<!-- made:build -->
The crate `wbs-snmp` is a member of the workspace of the [Ward-Beck Audio Tap](https://github.com/WardBeckSystems/Ward-Beck-Audio-Tap), where this repo is `modules/SNMP.WBSps.ca`. It builds there, not alone. Another crate of the workspace uses it with:

```toml
[dependencies]
wbs-snmp = { path = "../../SNMP.WBSps.ca/rust" }
```

The example [rust/src/lib.rs](rust/src/lib.rs):

```rust
// Ask for one object and answer from a tree of your own. No network, no Tap.
use wbs_snmp::ber::{Oid, Value};
use wbs_snmp::{agent, mib::Tree, pdu::{self, Pdu}};

let name: Oid = "1.3.6.1.2.1.1.5.0".parse().unwrap(); // sysName.0
let tree = Tree::from([(name.clone(), Value::text("BENCH"))]);

let ask = Pdu::new(pdu::GET, 1, [(name, Value::Null)].into());
let wire = pdu::community_encode(1, b"public", &ask); // v2c: send these bytes over the network

let (version, _community, request) = pdu::community_decode(&wire).unwrap();
let reply = agent::answer(&tree, &request, version == 0);
assert_eq!(reply.binds[0].1, Value::text("BENCH"));
```

Build and test:

```sh
git clone --recurse-submodules https://github.com/WardBeckSystems/Ward-Beck-Audio-Tap && cd Ward-Beck-Audio-Tap
cargo test -p wbs-snmp

# the face, in the XTM
git clone --recurse-submodules https://github.com/WardBeckSystems/XTM.WBSps.ca && cd XTM.WBSps.ca
npm install && npx vite
```
<!-- /made:build -->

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

<!-- made:reuse -->
- **As a Tap plugin**: `wbs-snmp` plugs into the Audio Tap. Put it in the dependencies of `host/`; the host finds its `plug()`. Leave it out, and the Tap runs without it.
- **As a face**: the XTM mounts this repo as `SNMP.WBSps.ca/`. The face imports the parts that it shares (the module shell, the dot screens) from the `src/` of the XTM, so it runs inside the XTM or a page with that folder. The XTM uses it so (`src/views/discovery-view.ts`):

  ```ts
  import { SnmpView } from '../../SNMP.WBSps.ca/web';
  ```
- **Licence**: Apache 2.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)). Keep the notices. Ward-Beck Systems is a trademark; the licence does not cover the name.
<!-- /made:reuse -->

- **The wire format alone**: `ber`, `pdu` and `usm` need no Tap. Use them to read or write SNMP in another program.
- **A receiver**: `client::Session::open(link, name, password)`, then `walk`, reads a whole MIB.
- **An agent of your own tree**: `agent::answer` gives the reply to one request over a `mib::Tree`.
- **In a Tap**: the host calls `wbs_snmp::plug()`. This adds `/api/snmp`. SNMP must be installed (see above).

## Test

<!-- made:test -->
The tests and the procedure by hand: [TEST.md](TEST.md). From the XTM's folder:

```sh
node tools/module-test.mjs SNMP.WBSps.ca
```
<!-- /made:test -->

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

`wbsTap` is `1.3.6.1.4.1.32473.1`. 32473 is IANA's enterprise number for documentation (RFC 5612). The Tap uses it
until Ward-Beck has its own number. `WBS_SNMP_ROOT` moves it. The MIB module is
[`rust/WBS-TAP-MIB.txt`](rust/WBS-TAP-MIB.txt). It is also at `GET /api/snmp/mib` and behind the face's **MIB** key.

The agent builds the tree when someone asks for it, max. once in 2 s. When nobody asks, it does no work.

## Install option

- `tap.json` `"snmp": true` turns it on. `WBS_SNMP=1` / `0` overrides it.
- Linux / macOS: `install.sh --snmp` / `--no-snmp`. A new install asks. An upgrade keeps the choice.
- Windows: the DOS release has no installer. Set `WBS_SNMP=1` before `WARD-BECK-TAP.bat`, or `"snmp": true` in
  `tap.json`.
- Not installed: nothing starts, and nothing listens. `/api/snmp` answers `{"installed": false}`, and the XTM tab
  shows NOT INSTALLED.
- The install profile still applies: with a profile that serves nothing (listen, local), the agent does not answer.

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

## MIDI (Musical Instrument Digital Interface) 2.0

See [midi/README.md](midi/README.md) and `midi/profile.json`. The profile is a draft and a generator writes it. The module publishes no MIDI 2.0 parameter.

## Install and deploy

SNMP is an install option (see "Install option"). The plugin is part of the Audio Tap (`modules/SNMP.WBSps.ca`).
To build it from the source:

1. Get [Ward-Beck-Audio-Tap](https://github.com/WardBeckSystems/Ward-Beck-Audio-Tap).
2. In the Tap, run `git submodule update --init Generators PTP Watermark modules`.
3. Run `cargo build --release`.
4. On Linux, run `linux/install.sh --snmp` to install your build as a user service.

The face ships with the XTM. The owner of the site deploys it with `python3 deploy.py` in the XTM.

## Test this repository alone

A clone of this repository is enough: the shared crates come from git.

```sh
cargo test --locked --manifest-path rust/Cargo.toml
```

## Licence

Licensed under the Apache License 2.0 (see LICENSE and NOTICE). © 2016 Tony Kuzub, contributor and maintainer.
Ward-Beck Systems is a trademark.
