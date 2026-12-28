# virtual-ip-pool: Virtual Address Pool + Peer Discovery + UDP Hole Punching

Devices join a **virtual dual-stack subnet** (IPv4 `25.60.0.0/24` + IPv6
`24fd:6402:8f0c::/64` by default). On registration each device is leased a
unique virtual IPv4 **and** IPv6 address, can discover every other device in
the subnet, and then performs **peer-to-peer UDP hole punching (NAT
traversal)** coordinated by a lightweight signaling server. Once the hole is
punched, devices talk directly — payload traffic never touches the server.

Implemented in pure Python standard library, zero third-party pip dependencies
(Python 3.8+). **Encryption is mandatory** — there is no plaintext mode:
signaling and P2P traffic are always protected with ChaCha20 + HMAC-SHA256.
Running without `--key` uses the built-in default passphrase
(`vaddr-pool-default-key`) for out-of-the-box use; pass `--key <passphrase>`
to override it (strongly recommended on any non-local network). Since P2 the
cipher is C-accelerated through the system OpenSSL (ctypes), with an automatic
pure-Python fallback — still nothing to pip-install.

## Files

| File | Purpose |
|---|---|
| `protocol.py` | Wire protocol (UTF-8 JSON over UDP) and constants |
| `crypto.py` | Mandatory crypto layer: ChaCha20 + HMAC-SHA256 + PBKDF2 + anti-replay + nonce domain separation; **P2**: C acceleration via system OpenSSL (ctypes), pure-Python fallback |
| `server.py` | Signaling server: dual-stack address pools, discovery, punch coordination, leases |
| `client.py` | Device node: register / heartbeat / discover / punch / P2P I/O, interactive CLI |
| `demo.py` | Automated end-to-end demo (default/custom passphrase, wrong-key rejection) |
| `tun.py` | Platform-independent TUN abstraction: `TunDevice` (read/write/waitable), `NetOps` (host network config), `TunDeviceLinux` (`ioctl(TUNSETIFF)` + iproute2), `TunDeviceFake` (in-memory backend), `TunDeviceWintun` (ctypes `wintun.dll` + `WindowsNet` netsh), `create_device()` factory; legacy function API kept for compatibility |
| `tunnel.py` | **P0** TUN tunnel daemon: binary data plane, packet pump, keepalive, stats |
| `tun_demo.py` | **P0** verification in two network namespaces: ping v4/v6, MTU boundary, TCP throughput |
| `mesh.py` | **P1** mesh daemon: control plane + TUN data plane in one event loop (auto addressing, full-mesh punching, multi-peer routing, roaming) |
| `mesh_demo.py` | **P1** verification in four network namespaces (server/router + 3 hosts): auto addressing, mesh connectivity, on-demand punching, VIP reuse, roaming, wrong-key rejection |
| `fake_demo.py` | Platform-abstraction regression (no root, no netns): `TunDeviceFake` + `FakeNet` drive two real mesh nodes — dual-stack packets, encryption, anti-spoof, command contracts |
| `win_selftest.py` | Windows Wintun self-test: admin check, DLL symbols, adapter/session, `netsh` addressing, and ICMP echo round-trip through the TUN |
| `changelog.txt` | Version history (v0.0.1 → v0.4.1) |

## Quick Start

```bash
# One-shot verification of the whole flow (spins up a server and virtual devices locally)
python3 demo.py

# Quick local try: no --key needed (uses the built-in default passphrase)
python3 server.py --host 0.0.0.0 --port 9000
python3 client.py --server <SERVER_IP>:9000 --name phone

# Real deployment: always set a private passphrase with --key (must match on all nodes)
python3 server.py --host 0.0.0.0 --port 9000 \
    --pool 25.60.0.0/24 --pool6 24fd:6402:8f0c::/64 --key my-secret
python3 client.py --server <SERVER_IP>:9000 --name phone  --key my-secret
python3 client.py --server <SERVER_IP>:9000 --name laptop --key my-secret
```

IPv6 signaling is supported since v0.4.1: run the server with `--host ::`
(dual-stack) or a specific IPv6 address, and use bracketed IPv6 endpoints on
nodes:

```bash
python3 server.py --host :: --port 9000 --key my-secret
sudo python3 mesh.py --server '[2408:db8::1]:9000' --key my-secret
python3 client.py --server '[2408:db8::1]:9000' --name phone --key my-secret
```

Interactive commands (`punch` / `send` accept **either** the virtual IPv4 or
IPv6 address of the target):

```text
phone(25.60.0.2)> peers                       # discover devices in the subnet
  25.60.0.3    24fd:6402:8f0c::3    laptop    online  public 1.2.3.4:54321  -
phone(25.60.0.2)> punch 24fd:6402:8f0c::3     # punch using the peer's virtual IPv6
  hole punched, direct channel ready
phone(25.60.0.2)> send 25.60.0.3 hello        # direct P2P send (bypasses server)
  delivered (ACK received)
```

## How It Works

### 1. Dual-Stack Virtual Address Pools
- Two parallel pools: virtual IPv4 (default `25.60.0.0/24`, gateway
  `25.60.0.1`) and virtual IPv6 (default `24fd:6402:8f0c::/64`, gateway
  `24fd:6402:8f0c::1`). The gateway address represents the server itself.
- Every device gets one address from each pool. A stable `client_id` lets a
  reconnecting device **reuse its previous virtual addresses**.
- Lazy allocation: the IPv6 `/64` is never enumerated (2^64 addresses); an
  integer cursor hands out addresses sequentially, and released addresses go
  to a free list for reuse. Works for any prefix size.
- Leases: no heartbeat for 60 s (configurable) → addresses reclaimed; `leave`
  returns them immediately.
- Either virtual address identifies the same device: the server resolves
  `punch` targets by IPv4 or IPv6, and clients keep a v6→v4 alias map so
  sessions stay keyed consistently.

### 2. Peer Discovery
- The server records the source address of each heartbeat — that is the
  device's **NAT public mapping `(ip:port)`** — plus LAN candidate endpoints
  reported by the device itself (fallback for same-LAN direct links).
- `list` (and the register response) returns every online device with its
  virtual IPv4/IPv6, name, public mapping and LAN candidates.

### 3. UDP Hole Punching (the core)
Key invariant: **signaling and P2P share one UDP socket (one local port)**,
so the public mapping observed by the server is exactly the mapping used for
punching.

```text
   A (behind NAT-A)         Signaling Server         B (behind NAT-B)
      |---- punch(B.vip) ------->|                       |
      |<------ punch_cmd --------|------- punch_cmd ---->|  <- both told peer's endpoints
      |==== p2p_hello ========> NAT-B (first packet may drop, but opens NAT-A's hole)
      |<====================== p2p_hello ====|             <- B punches back simultaneously
      |---- p2p_hello_ack ------>|<-------- p2p_hello_ack ---|
      |<=========== direct channel established, bidirectional P2P ===========>|
```

- On `punch_cmd`, both sides immediately probe the peer's public mapping and
  LAN candidates every 250 ms (up to ~6 s).
- The first outbound probe creates a mapping on the local NAT; the peer's
  simultaneous packets then match that mapping and get through.
- Receiving `p2p_hello` / `p2p_hello_ack` marks the channel established; the
  actual source address is stored as the session endpoint.
- Heartbeats keep NAT mappings alive.

### 4. Lightweight Reliability
`p2p_data` carries a sequence id; the receiver replies `p2p_data_ack`.
Unacknowledged data is retransmitted after 0.6 s (up to 3 attempts).

### 5. Encryption (mandatory)

Dependency-free, implemented in `crypto.py`; the ChaCha20 implementation is
verified against the official RFC 8439 test vectors. There is **no plaintext
mode**: all signaling and P2P traffic is always encrypted. Without `--key` the
built-in `vaddr-pool-default-key` is used (convenient for local tests only; the
default passphrase is public in source code, so always set `--key` on real
deployments).

| Aspect | Scheme |
|---|---|
| Key derivation | passphrase → PBKDF2-HMAC-SHA256 (100k rounds) → separate enc/mac subkeys |
| Confidentiality | ChaCha20 (RFC 8439), fresh nonce per packet |
| Integrity | HMAC-SHA256 (Encrypt-then-MAC, truncated to 16 bytes); constant-time `hmac.compare_digest`, failures silently dropped |
| Anti-replay | sliding window of the last 4096 nonces (control plane) / 65536 (data plane); duplicates dropped |
| Plane separation | separate `Cipher` instances and disjoint nonce spaces (first nonce byte `0x00` control, `0x01` data, 88 bits random) |

Packet format: `"VP1"(3B) + nonce(12B) + ciphertext + tag(16B)`.
Devices with a mismatched passphrase cannot even register. Retransmissions
(punch probes, data retries) are re-sealed with a fresh nonce each time so the
anti-replay window never rejects legitimate retries.

Security scope: one PSK shared by the whole subnet; no forward secrecy, no
per-device authentication. A leaked passphrase compromises the subnet. For
serious deployments upgrade to a Noise handshake or DTLS.

### Crypto backend (P2): C acceleration, zero pip dependencies

Since v0.3.0 the ChaCha20 primitive is accelerated by calling the **system
OpenSSL** (`EVP_chacha20`) through `ctypes` — still no pip packages. The
backend is selected at import time:

1. Load `libcrypto` via `ctypes.util.find_library("crypto")`;
2. Self-test against the official RFC 8439 §2.4.2 vector — any mismatch or
   load failure **silently falls back to the pure-Python implementation**;
3. HMAC already runs at C speed through `hashlib`.

The wire format is **unchanged** (`VP1`/`VT1` envelopes, same ChaCha20 +
HMAC construction), so P2 nodes interoperate with P0/P1 nodes — verified by
cross-backend seal/open tests in both directions. One documented edge case:
on 32-bit block-counter overflow OpenSSL carries into the first nonce word
while the pure-Python code wraps per RFC; the protocol always starts at
counter 1 with packets ≤ 64 KB (~1024 blocks), so this is unreachable.

| Benchmark (this machine) | Pure Python | C backend |
|---|---|---|
| ChaCha20 bulk throughput | ≈ 1 MB/s | ≈ 1100 MB/s |
| Per-packet 1400 B | ≈ 740 pkt/s | ≈ 238k pkt/s |
| Full envelope seal+open | ≈ 740 /s | ≈ 48k /s |
| **TUN TCP throughput (encrypted)** | **≈ 7.3 Mbps** | **≈ 550 Mbps** |

## TUN Prototype (P0) — Real Virtual NIC

The app-layer project above only carries its own JSON messages. The P0 prototype
adds a **real Layer-3 virtual interface**, so *any* application (ping, ssh, a
browser, any TCP/UDP socket) can use the virtual addresses.

```text
app -> kernel route (25.60.0.0/24 dev vp0) -> tun fd -> daemon
    -> binary frame + encrypt -> UDP -> peer daemon -> decrypt -> tun fd -> peer app
```

TUN (not TAP) is used deliberately: it carries raw IP packets with no Ethernet
header, MAC learning, ARP or broadcast emulation — a perfect match for a
point-to-point virtual subnet.

### Run it (two Linux hosts, root on both)

```bash
# Host A
sudo python3 tunnel.py --vip 25.60.0.2/24 --vip6 24fd:6402:8f0c::2/64 \
    --listen 51820 --peer <B_REAL_IP>:51820 --key my-secret

# Host B
sudo python3 tunnel.py --vip 25.60.0.3/24 --vip6 24fd:6402:8f0c::3/64 \
    --listen 51820 --peer <A_REAL_IP>:51820 --key my-secret

# Then any IP traffic just works:
ping 25.60.0.3
ssh  25.60.0.3
```

Reproduce the full verification locally (creates two netns + a veth pair,
needs root, cleans up after itself):

```bash
sudo python3 tun_demo.py
```

### Data plane framing

JSON is unusable for a packet pump (Base64 inflates ~33% and per-packet parsing
is expensive), so the data plane is binary while the control plane stays JSON:

| Layout | Overhead |
|---|---|
| `"VT1"` + type(1B) + nonce(12B) + ciphertext + tag(16B) | 32 B |

`type`: 1 = DATA (IP packet), 2 = KEEPALIVE (keeps NAT mappings alive).
The magic and type bytes are authenticated as additional data, so they cannot
be tampered with. Anti-replay window is widened to 65536 nonces for packet-rate
traffic. On ingress, the packet's source virtual IP is checked against the
registered VIP bound to the UDP endpoint (`src_vip == session.assigned_vip`),
and DATA packets never create or overwrite sessions — preventing IP spoofing
and session hijacking; roaming is only accepted via server-coordinated
signaling. Control plane and data plane use **separate `Cipher` instances**
(4096 vs 65536 nonce windows) and **disjoint nonce spaces** (first nonce byte
fixed to `0x00` for control, `0x01` for data, remaining 88 bits random), so
packet-rate DATA traffic can never consume control-plane replay state or reuse
a keystream; the wire format and key derivation are unchanged, preserving
interoperability with older nodes. Multicast/broadcast (NDP, mDNS) is filtered
— the tunnel is unicast-only.

### Measured results (two netns over a veth pair, MTU 1280)

| Test | Result |
|---|---|
| Virtual IPv4 ping `25.60.0.2 → .3` | PASS |
| Virtual IPv6 ping `24fd:6402:8f0c::2 → ::3` | PASS |
| 1200 B payload with DF set (fits MTU) | PASS |
| 1400 B payload with DF set (exceeds MTU) | correctly rejected, no silent blackhole |
| 4 MB TCP transfer, byte-exact delivery | PASS |
| Throughput, **encrypted** (P2 C backend) | **≈ 370–550 Mbps** (was ≈ 7.3 Mbps with pure Python) |

With the P2 C backend the remaining cost is per-packet HMAC, framing and
syscalls, not the cipher. On hosts without a usable `libcrypto`, the
pure-Python fallback still works (at the old ~7 Mbps ceiling); the startup
log shows which backend is active.

### P0 scope and gotchas already handled

- Static peer (`--peer`); integrating the existing signaling / discovery /
  hole-punching control plane is done in **P1** (`mesh.py`, see below).
- **Routing loop prevention**: the peer's real IP is pinned to a /32 route via
  its original egress before the tunnel comes up, so encapsulated packets can
  never be routed back into the tunnel.
- **MTU**: default 1280 (IPv6 minimum) leaves room for outer IP/UDP + framing;
  TCP MSS clamping is applied best-effort.
- **No added reliability**: TCP already retransmits; adding ACK/retry under it
  would cause retransmission meltdown. The data plane is best-effort.
- Requires root / `CAP_NET_ADMIN`. **Android without root cannot use
  `/dev/net/tun`** — it needs a `VpnService` app to hand over the tun fd.
- `ip netns exec` forks a child, so killing the wrapper PID leaves the daemon
  orphaned; the test script reaps by namespace PID instead.

## Mesh Daemon (P1) — Control Plane + TUN Data Plane

`mesh.py` wires the P0 data plane to the existing signaling server, turning
the whole project into a self-configuring virtual LAN:

1. **Auto addressing** — on `register_ok` the daemon creates the TUN device
   and configures both leased virtual addresses, prefix routes, MTU and
   loop-safe bypass routes automatically. No manual `ip` commands.
2. **Discovery + full-mesh punching** — the server now pushes `peer_update`
   (new device / endpoint change) and `peer_left` (leave / lease expiry) to
   every other online device; the daemon also polls `list` every 15 s as a
   fallback. With auto-punch on (default) every pair of devices punches a
   direct channel.
3. **Multi-peer session routing** — raw IP packets read from the TUN fd are
   routed by destination virtual address (v4 or v6) to the matching punched
   session; incoming frames are attributed to a peer by the *inner* source
   address and written back into the kernel.
4. **On-demand punching** — `--no-auto-punch` makes a node lazy: the first
   packet toward an unpunched peer triggers a punch automatically (the first
   packet is dropped; TCP/applications retransmit).
5. **Roaming & reconnection** — heartbeats renew the lease and keep NAT
   mappings alive; `heartbeat_ok` now reports the server-observed public
   mapping so a node notices its own NAT rebind. When a peer's endpoint
   changes, sessions are re-punched via server-coordinated `peer_update` +
   `p2p_hello` signaling (DATA packets never create or overwrite sessions,
   blocking IP spoofing / session hijacking). With a fixed `--id`, a
   restarted node **reuses its virtual addresses**.

Same key invariant as before: signaling (JSON/`VP1`) and the binary data
plane (`VT1`) share **one UDP socket**, dispatched by magic prefix in a
single-threaded selector loop.

### Run it (any number of Linux hosts, root on each)

```bash
# Signaling server (unchanged)
python3 server.py --host 0.0.0.0 --port 9000 --key my-secret

# Each host: register, auto-configure TUN, auto-punch the whole subnet
sudo python3 mesh.py --server <SERVER_IP>:9000 --name laptop \
    --key my-secret --id 7f3a9c01        # fixed identity -> stable virtual IPs

# Then any IP traffic just works, to every other node:
ping 25.60.0.3
ssh  24fd:6402:8f0c::4
```

Reproduce the full P1 verification locally (4 netns: server/router + 3 hosts,
needs root, cleans up after itself):

```bash
sudo python3 mesh_demo.py
```

### Measured results (P1, three hosts behind a router netns, MTU 1280)

| Test | Result |
|---|---|
| Auto addressing: TUN created with leased v4 + v6 on all 3 nodes | PASS |
| Full-mesh auto punching: a↔b, a↔c, b↔c (v4) and a↔c (v6) | PASS |
| 2 MB TCP transfer across the mesh, byte-exact delivery | PASS (≈ 466 Mbps with the P2 C backend; was ≈ 7.3 Mbps) |
| Kill -9 + restart with same `--id`: virtual addresses reused | PASS |
| On-demand punching (`--no-auto-punch` node, traffic-triggered) | PASS |
| Roaming: peer restarts on a new UDP port, sessions update in place | PASS |
| Wrong passphrase: registration rejected | PASS |

P1 scope notes: sessions are still unicast-only; symmetric NAT may still
defeat classic punching (relay fallback remains future work). Data-plane
performance since P2: ≈ 466 Mbps encrypted across the mesh (C backend).

## Platform Abstraction & Windows Support (Wintun)

TUN-specific code used to be scattered across `tunnel.py` / `mesh.py` as raw
`os.read` / `os.write` on a file descriptor. It is now split into two
replaceable layers in `tun.py`, so `tunnel.py` / `mesh.py` need no platform
branches at all:

| Layer | Contract | Implementations |
|---|---|---|
| `TunDevice` | `open`, `waitable`, `read_packet`, `write_packet`, `close`, plus `configure` / `bypass_route` / `pin_bypass_route` / `clamp_mss` / `cleanup` / `reconfigure` | `TunDeviceLinux`, `TunDeviceFake`, `TunDeviceWintun` |
| `NetOps` | host-level commands: addresses, MTU, routes, MSS clamp, loop-safe bypass routes | `LinuxNet` (iproute2/iptables), `FakeNet` (records commands for assertions), `WindowsNet` (netsh) |

`waitable()` returns something `selectors` can register. Linux returns the TUN
fd; `TunDeviceFake` and `TunDeviceWintun` use a loopback UDP socket plus a
reader thread to turn "packet available" into a socket-readable event, so the
single-threaded event loop in `mesh.py` stays platform-independent.

### Running on Windows

Requirements: **64-bit Python 3.11+**, **Administrator** (first
`WintunCreateAdapter` installs the signed Wintun NDIS driver), and
`wintun.dll` (from [wintun.net](https://www.wintun.net/), `bin/amd64/wintun.dll`)
next to the scripts or in `PATH` / `WINTUN_DLL`.

```powershell
# Verify driver, netsh addressing and an ICMP echo round-trip through the TUN
python win_selftest.py

# Then run the mesh daemon exactly as on Linux
python mesh.py --server <server-ip>:9000 --name win-laptop --key <passphrase>
```

`crypto.py` automatically loads Windows OpenSSL DLLs
(`libcrypto-3-x64.dll`, `libcrypto-1_1-x64.dll`, ...), falling back to pure
Python if unavailable. `TunDeviceWintun` reuses/cleans up a stale adapter with
the same name after an abnormal exit.

Run the in-memory regression anywhere, with no root and no network namespaces:

```bash
python3 fake_demo.py
```

It starts a real signaling server plus two real `MeshNode`s whose TUN devices
are `TunDeviceFake`, then injects raw IPv4/IPv6 packets. It covers interface
conformance, command-layer contracts, auto addressing, auto punching,
byte-exact dual-stack forwarding, multicast/no-route drops, encrypted
source-IP spoofing rejection, wrong-key rejection, and cleanup — about one
second end to end. The netns suites (`tun_demo.py`, `mesh_demo.py`) remain
the Linux integration tests. Both the Windows backend and the full regression
were verified on a real Windows Server 2022 host (Wintun 0.14.1, amd64).

## Known Limitations

- **Windows scope**: Wintun L3 TUN, `netsh` IPv4/IPv6 addressing, MTU, loop-safe
  bypass routes and OpenSSL C acceleration are implemented and verified on a
  real Windows host. TCP MSS clamping is a no-op on Windows (relies on the
  1280-byte interface MTU and PMTU discovery); asymmetric/symmetric NAT relay
  fallback and per-device identity authentication remain future work.
- **Symmetric NAT**: mappings differ per destination, so classic hole punching
  may fail (the client reports a timeout). Production systems need port
  prediction or a TURN-style relay fallback.
- **Two layers, two scopes**: the app-layer project (`client.py` / `server.py`)
  maps virtual IPs to real UDP endpoints in userspace and carries only its own
  JSON messages. Arbitrary IP traffic requires the TUN layer: P0 (`tunnel.py`)
  for a single static peer, P1 (`mesh.py`) for a self-configuring multi-peer
  mesh on Linux.
- **Illustrative prefixes**: the defaults (`25.60.0.0/24`, `24fd:6402:8f0c::/64`)
  are syntactically valid but fall inside real, assigned public address space.
  They are fine as overlay-only identifiers; to avoid any overlap with the
  real internet, prefer RFC 1918 space (e.g. `10.99.0.0/24`) and IPv6 ULA
  (`fd00::/8`, e.g. `fd64:28f0:c0de::/64`) via `--pool` / `--pool6`.
- **Default passphrase**: omitting `--key` uses the public built-in passphrase
  `vaddr-pool-default-key` (encryption is still on, but anyone knowing the
  source can join). Always set a private `--key` on real deployments; the
  encryption is a simple PSK scheme (see security scope above).