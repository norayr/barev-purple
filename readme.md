# Barev — Bonjour like Pidgin/libpurple plugin & protocol for Yggdrasil network

**Barev** was started initially as a fork of Pidgin’s Bonjour protocol plugin, adapted for **manual peer addressing** (no mDNS / no Avahi required).
It’s meant for direct peer-to-peer chats (and related features) over IPv6—commonly used with **Yggdrasil**.

Current release: **3.2.2**. See [the changelog](CHANGELOG.md) for release details.

Before making **Barev**, the [attempt](https://github.com/norayr/ybb) of using **Bonjour** over Yggdrasil was made. It works, but is limited. Thus this project.

# Compile

## Gentoo note
If you're on Gentoo, just add [my overlay](https://github.com/norayr/norayr-overlay) and build from there. No need to manually build.

## Windows note
If you're on Windows, you should instantinate MinGW x86 compiler set, because with native x64 compiler stack it will compile purely 64-bit results, and Pidgin won't recognize them. There's a separate repository for it, which bootstraps on your system the latest version of MinGW for x86.

## Requirements

You need Pidgin (libpurple) development headers and common build tools.
GStreamer and Farstream development headers are required to build voice/video
support.

The Linux [local D-Bus interface](dbus.md) uses GIO 2.54 or newer and Python 3
at build time. GIO is part of GLib; Pidgin's own D-Bus option is independent.
Use `DBUS=0` to disable this interface. It is disabled by default on Windows.

## Dependencies

On Gentoo: net-im/pidgin, dev-libs/libxml2, dev-libs/openssl (1.1.1 or newer)

On Debian and derivatives, install the build dependencies with:

```sh
sudo apt install build-essential pkg-config libpurple-dev libglib2.0-dev \
  libxml2-dev libssl-dev libgstreamer1.0-dev libfarstream-0.2-dev python3
```

The conversation security shield additionally needs Pidgin/GTK 2 development
headers. On Debian and derivatives, install `pidgin-dev` before building and use
`env USE_VV=1 PIDGIN_UI=1 make` to include voice/video and the adapter explicitly.
Use `USE_VV=0` for a messaging-only build. The default build omits the adapter
when `pkg-config` cannot find `pidgin`. See the
[conversation security indicator](identity.md#conversation-security-indicator)
for display requirements and diagnostics.

For voice/video at runtime, the usual GStreamer plugins are recommended:

```sh
sudo apt install gstreamer1.0-plugins-base gstreamer1.0-plugins-good \
  gstreamer1.0-plugins-bad gstreamer1.0-pulseaudio
```

### Pinebook VP8 decoder workaround

On Pinebook systems, the GStreamer `v4l2slvp8dec` hardware decoder may fail
allocation negotiation. Calls then show only one video frame and the log reports
`streaming stopped, reason not-negotiated (-4)`. Start Pidgin with the hardware
decoder disabled so GStreamer uses the software `vp8dec` decoder instead:

```sh
GST_PLUGIN_FEATURE_RANK=v4l2slvp8dec:NONE pidgin
```

Telepathy-Farstream and Telepathy-Haze are not required for a regular
Pidgin/libpurple installation.

## Actual build

```
git clone https://github.com/norayr/barev
cd barev
make USE_VV=1
```

Voice/video support is enabled automatically when both GStreamer and Farstream
are found. Use `USE_VV=1` to require it, or `USE_VV=0` to build messaging and
file-transfer support only.

then
```
sudo make install
```
or just manually copy libbarev.so to ~/.purple/plugins. But then you won't have the icons. So better install systemwide.

```
cp libbarev.so ~/.purple/plugins
```

restart pidgin.

## TLS transport tests

The TLS transport adapter links OpenSSL `libssl` and `libcrypto`. Its headless
tests use disposable identities and local sockets:

```sh
make test-tls
```

The test driver requires Python `cryptography` and checks mutual Ed25519
authentication, exact peer-key pins, partial I/O and failure cleanup.

`make test-auth-stream test-auth-protocol` checks STARTTLS and SASL EXTERNAL
sequencing, stream restarts and live pinned socket paths using disposable
profiles. Live checks also cover pre-authentication traffic, corrupt pins,
contact binding, queued messages and blocked writes.

`make test-security-ui` checks conversation-header states, merged-account
switching, window recreation and reentrant cleanup using a headless GTK test
double. Live authentication tests also check the displayed fingerprint policy,
including pin changes on existing authenticated and legacy connections.
Visual placement and icon-theme rendering require an interactive Pidgin check.

`make test-contact-qr test-addresses` checks contact URI escaping, QR image
contents and the **My Barev address** dialog using isolated profiles. The QR
symbol comparison requires the Python `qrcode` and Pillow packages and checks
the rendered image against an independent encoder at medium error correction.
The C encoder is [vendored from Project Nayuki](vendor/qrcodegen/README.md).
With the optional Python `zxing-cpp` package, run
`python3 tests/check-contact-qr.py ./libbarev.so --decode` to also scan the
generated images in both orientations.

# Usage
Because Barev does not do discovery, you must exchange contact details out-of-band.

Each side provides the other party their
* nick
* yggdrasil ip
* port (on which barev is listening)

Add your buddy (Buddies -> Add Buddy).

Enter the peer's nick@ipv6

The contact will be added to ` ~/.purple/blist.xml`

Currently, if you want to change your contact's port, you need to

* Stop pidgin
* Edit that file, change port
* Start pidgin

# What works

* p2p Serverless Messaging (XEP-0174) - This is the core protocol for serverless (peer-to-peer) XMPP. However, note that Barev uses a version without full XEP-0174, but the idea is similar, the MDNS parts are replaced with the XEPs below.
**  Messaging like described in Core XMPP (RFC 6120 and RFC 6121)

*** Stream management (the stream:stream opening and closing, and the basic stanza exchange).

*** Presence stanzas for status.

*** Message stanzas for chat.

* XMPP pings (XEP-0199) - Used for ping/pong to keep the connection alive and check availability.

* file transfers based on
** Stream initiation(XEP-0095) - Used for initiating the file transfer stream.
** SI File Transfer (XEP-0096) - Used for the actual file transfer over the stream.

* statuses: available, away, do not disturb, status lines.
* avatars (XEP-0153), with advertised SHA-1 comparison and persistent libpurple
  cache reuse. See [avatar exchange and caching](barev.md#4-avatars-xep-0153).
* Chat State Notification (XEP-0085) - a bit of composing events.
* Persistent local Ed25519 keys and fingerprint display in **My Barev address**.
  See [account identities, authenticated chats and backups](identity.md).
* Contact QR codes in **My Barev address**, interoperable with Barev Pascal
  mobile's versioned contact URI.
* Manual peer-key pinning through the contact menu's **Peer identity...** action,
  with fingerprint comparison and explicit approval of replacements.
* STARTTLS, mutual TLS 1.3 and SASL EXTERNAL for pinned contacts. Both peers must
  save each other's key and reconnect. Unpinned contacts retain legacy transport.
* Jingle RTP audio/video calls when built with `USE_VV=1`.

# What does not work

* Multi-user chats.

# Dreams

XMPP publishing.

---

# Appendix

# Barev XMPP Extension Protocols (XEPs) Reference

## Core XEPs Used in Barev

### 1. **XMPP Core (RFC 6120)**
The foundation of all XMPP protocols. Barev implements a minimal subset:
- **Streams**: `<stream:stream>` with `jabber:client` namespace
- **Stanzas**: `<message>`, `<presence>`, `<iq>`
- **Basic Addressing**: JIDs with `localpart@domain` format

### 2. **XMPP IM (RFC 6121)**
Basic instant messaging functionality:
- **Presence**: `<show>` and `<status>` elements
- **Messages**: Basic `<message>` stanzas with `<body>`
- **Roster**: Simplified buddy list management

### 3. **XEP-0174: Serverless Messaging**
**This is the core of Barev!**
- Peer-to-peer XMPP without servers
- Direct TCP connections between peers
- DNS-SD for service discovery (replaced by Yggdrasil addressing in Barev)
- **Barev modification**: Uses Yggdrasil IPv6 addresses instead of mDNS

### 4. **XEP-0095: Stream Initiation (SI)**
File transfer initiation:
- `<si>` element for transfer offers
- Session ID management
- MIME type and file size negotiation

### 5. **XEP-0096: SI File Transfer**
Actual file transfer protocol:
- Bytestreams negotiation (`<bytestreams>`)
- Streamhost selection
- Direct TCP data transfer

### 6. **XEP-0199: XMPP Ping**
Connection keepalive:
- `<ping xmlns="urn:xmpp:ping">`
- Periodic ping/pong for connection health
- **Barev addition**: Also supports `urn:yggb:ping` namespace for compatibility

### 7. **XEP-0085: Chat State Notifications**
Typing indicators:
- `<composing/>` element in `jabber:x:event` namespace
- implemented.

### 8. **XEP-0004: Data Forms**
Form-based data negotiation:
- Used in file transfer method selection
- `<x xmlns="jabber:x:data" type="form">`

### 9. **XEP-0071: XHTML-IM**
Formatted messaging:
- `<html xmlns="http://www.w3.org/1999/xhtml">`
- iChat compatibility with custom extensions
- **iChat extensions**: `ABSZ`, `ichatballooncolor`, `ichattextcolor`

---

## Barev-Specific Extensions and Modifications

### 1. **Yggdrasil Addressing**
**Not a standard XEP**
- Uses Yggdrasil IPv6 addresses (0200::/7 range) in JIDs
- Replaces traditional domain names
- Example: `inky@201:af82:9f2f:7809:be0c:360a:1587:6be7`

### 2. **Direct Connection Model**
**Modified from XEP-0174**
- No DNS-SD or mDNS
- Direct TCP connections only
- No fallback to server-based routing
- Port 5299 fixed (vs. dynamic port assignment in XEP-0174)

### 3. **Simplified Stream Features**
**Pinned authentication using RFC 6120 stream negotiation**
- STARTTLS with mutual TLS 1.3 authentication against manually pinned Ed25519 keys
- SASL EXTERNAL mapping the authenticated key to the selected contact
- XML stream restarts after TLS and SASL, with application traffic gated until completion
- Legacy streams for unpinned contacts

### 4. **One-Pipe Connection Model**
**Barev-specific optimization**
- Single bidirectional connection per buddy pair
- No parallel connections
- Connection persistence until failure

---

## Presence Status Mapping

### Standard XMPP Presence to Barev Status:

| XMPP `<show>` | Barev Status | Description |
|---------------|--------------|-------------|
| (none) | `available` | Online/available |
| `away` | `away` | Temporarily away |
| `xa` | `away` | Extended away |
| `dnd` | `busy` | Do not disturb |
| `type="unavailable"` | `offline` | Offline |

### Barev Status Codes:
- `BONJOUR_STATUS_ID_AVAILABLE`
- `BONJOUR_STATUS_ID_AWAY`
- `BONJOUR_STATUS_ID_BUSY`
- `BONJOUR_STATUS_ID_OFFLINE`

---

## Message Format Support

### 1. **Plain Text Messages**
```xml
<message type="chat">
  <body>Hello world</body>
</message>
```

### 2. **XHTML-IM Messages (iChat compatibility)**
```xml
<message type="chat">
  <body>Hello world</body>
  <html xmlns="http://www.w3.org/1999/xhtml">
    <body>
      <font face="Helvetica" ABSZ="14" color="#000000">
        Hello world
      </font>
    </body>
  </html>
</message>
```

### 3. **Typing Notifications**
```xml
<message type="chat">
  <x xmlns="jabber:x:event">
    <composing/>
  </x>
</message>
```

---

## IQ Stanza Types Used

### 1. **Get/Result (Ping)**
```xml
<!-- Request -->
<iq type="get" id="ping-123">
  <ping xmlns="urn:xmpp:ping"/>
</iq>

<!-- Response -->
<iq type="result" id="ping-123"/>
```

### 2. **Set/Result (File Transfer)**
```xml
<!-- File offer -->
<iq type="set" id="ft-123">
  <si xmlns="http://jabber.org/protocol/si">...</si>
</iq>

<!-- Acceptance -->
<iq type="result" id="ft-123">...</iq>
```

### 3. **Error Responses**
```xml
<iq type="error" id="some-id">
  <error code="403" type="auth">
    <forbidden xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/>
  </error>
</iq>
```

---

## Namespaces Used

### Core Namespaces:
- `jabber:client` - Main stream namespace
- `http://etherx.jabber.org/streams` - Stream namespace
- `urn:ietf:params:xml:ns:xmpp-stanzas` - Error namespace

### Extension Namespaces:
- `urn:xmpp:ping` - Ping/pong (also `urn:yggb:ping` in Barev)
- `urn:ietf:params:xml:ns:xmpp-tls` - STARTTLS negotiation
- `urn:ietf:params:xml:ns:xmpp-sasl` - SASL EXTERNAL
- `http://jabber.org/protocol/si` - Stream initiation
- `http://jabber.org/protocol/bytestreams` - File transfer
- `http://jabber.org/protocol/feature-neg` - Feature negotiation
- `jabber:x:data` - Data forms
- `jabber:x:event` - Chat events
- `http://www.w3.org/1999/xhtml` - Formatted messages

---

## Protocol Flow Summary

### 1. **Connection Establishment** (XEP-0174 inspired)

Unpinned contacts use the legacy flow below. Pinned contacts complete STARTTLS,
mutual TLS 1.3 and SASL EXTERNAL before exchanging presence or messages. See
[authenticated chats](identity.md#authenticated-chats).

```
Client A                                  Client B
    |                                         |
    |-- TCP Connect to B:5299 -------------->|
    |                                         |
    |-- <stream:stream from="A" to="B"> ---->|
    |                                         |
    |<-- <stream:stream from="B" to="A"> ----|
    |                                         |
    |-- <presence/> ------------------------>|
    |                                         |
    |<-- <presence/> ------------------------|
    |                                         |
    [Connection established for messaging]
```

### 2. **File Transfer** (XEP-0095 + XEP-0096)
```
    |                                         |
    |-- <iq type="set"><si>...</si></iq> --->| (XEP-0095)
    |                                         |
    |<-- <iq type="result">...--------------->| (XEP-0095)
    |                                         |
    |-- <iq type="set"><bytestreams>...</iq>->| (XEP-0096)
    |                                         |
    |<-- <iq type="result"><streamhost-used>--| (XEP-0096)
    |                                         |
    |<-- TCP Connect to streamhost -----------|
    |                                         |
    |-- File data over TCP ------------------>|
    |                                         |
    |-- <iq type="set">(complete) ----------->|
    |                                         |
    |<-- <iq type="result"/> -----------------|
```

### 3. **Keepalive** (XEP-0199)
```
    |                                         |
    |-- <iq type="get"><ping/></iq> -------->| (every 30s)
    |                                         |
    |<-- <iq type="result"/> ----------------| (within 10s)
    |                                         |
    [If 3 failures: mark buddy offline]
```

---

## Omitted XEPs (Not Used in Barev)

### 1. **Security**
- **XEP-0116**: Encryption - Not used

### 2. **Advanced Features**
- **XEP-0045**: MUC - No group chat
- **XEP-0047**: In-band Bytestreams - Uses direct TCP instead
- **XEP-0065**: SOCKS5 Bytestreams - Not used
- **XEP-0234**: Jingle - No voice/video

### 3. **Discovery & Capabilities**
- **XEP-0030**: Service Discovery - Not used
- **XEP-0115**: Entity Capabilities - Not used
- **XEP-0128**: Service Discovery Extensions - Not used

### 4. **Time & Version**
- **XEP-0090**: Entity Time - Not used
- **XEP-0092**: Software Version - Not used

---

## Implementation References in Code

### 1. **XEP-0174 (Serverless Messaging)**
- `bonjour_find_buddy_by_localpart()` - JID matching
- Direct TCP connections without servers
- Peer-to-peer presence broadcasting

### 2. **XEP-0095/0096 (File Transfer)**
- `xep_si_parse()` - Stream initiation parsing
- `xep_bytestreams_parse()` - Bytestreams negotiation
- `bonjour_jabber_get_local_ips()` - Yggdrasil address selection

### 3. **XEP-0199 (XMPP Ping)**
- `bonjour_jabber_send_ping_request()`
- `bonjour_jabber_handle_ping()`
- `bonjour_jabber_ping_timeout_cb()`

### 4. **XEP-0085 (Chat States)**
- `<composing/>` element parsing in `_jabber_parse_and_write_message_to_ui()`
- `jabber:x:event` namespace handling

### 5. **XEP-0071 (XHTML-IM)**
- `_jabber_parse_and_write_message_to_ui()` - HTML message parsing
- `_font_size_ichat_to_purple()` - iChat compatibility

---

## Compatibility Notes

### 1. **Interoperability with Standard XMPP**
- **Not compatible** with standard XMPP servers
- Pinned peers require mutual Ed25519 TLS authentication and SASL EXTERNAL
- **Only compatible** with other Barev implementations

### 2. **Backwards Compatibility**
- All versions must support basic stanzas (`message`, `presence`, `iq`)
- New versions can add optional features
- Unknown application stanzas are ignored once the stream is ready

### 3. **Forward Compatibility**
- Future versions should maintain basic protocol flow
- Can add new XEPs but must not break existing functionality
- Should gracefully handle missing optional features

---

## Quick XEP Reference Table

| XEP | Purpose | Barev Implementation | Notes |
|-----|---------|---------------------|-------|
| RFC 6120 | Core XMPP | Partial | Streams and stanzas only |
| RFC 6121 | IM | Partial | Basic presence and messaging |
| XEP-0174 | Serverless Messaging | Core | Modified for Yggdrasil |
| XEP-0095 | Stream Initiation | Full | File transfer offers |
| XEP-0096 | SI File Transfer | Full | Direct TCP bytestreams |
| XEP-0199 | XMPP Ping | Full | Keepalive mechanism |
| XEP-0085 | Chat States | Partial | Parsed but not fully used |
| XEP-0071 | XHTML-IM | Partial | iChat compatibility |
| XEP-0004 | Data Forms | Partial | File transfer negotiation |
| XEP-0030 | Service Discovery | None | Not needed in Yggdrasil |
| XEP-0115 | Entity Capabilities | None | Not implemented |

---

## For Client Developers: Required XEP Support

**Minimum required for Barev compatibility:**
1. XMPP Core (RFC 6120) - Streams and stanzas
2. XMPP IM (RFC 6121) - Presence and messages
3. XEP-0174 - Serverless messaging model
4. XEP-0199 - Ping/pong keepalive

**Recommended for full compatibility:**
1. XEP-0095/0096 - File transfer
2. XEP-0071 - Formatted messages
3. XEP-0085 - Typing notifications

**Optional (can be ignored):**
1. XEP-0030 - Service discovery
2. XEP-0115 - Entity capabilities
3. Any other XEPs

---
