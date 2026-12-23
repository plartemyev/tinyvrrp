# tinyvrrp specification

Status: draft 2 — 2026-12-23. Baseline implemented and field-tested; shared
virtual-MAC support (§3.1) implemented and field-validated with RouterOS
7.25.2 and OpenWrt 25.12.6/25.12.7 (`ath79/mips_24kc`, `kmod-macvlan`),
including an attended `owut` sysupgrade. See README.md for build/test status.

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted
as described in RFC 2119.

## 1. Purpose and scope

`tinyvrrp` is a minimal VRRPv3 IPv4 speaker intended for constrained Linux
systems, primarily OpenWrt routers with limited flash/overlay space.

The reference problem is a two-router LAN:

- a primary router (for example MikroTik RouterOS 7.x), normally the master;
- a backup router (OpenWrt 25.12.x on a small MIPS/ath79 device), normally the
  backup;
- one shared IPv4 address used as clients' default gateway and DNS server;
- a backup router with roughly 2 MiB of free overlay space, where `keepalived`
  and its dependencies do not fit.

The protocol must provide deterministic failover and handback without probing
the shared IP itself or relying on ICMP/ARP reachability heuristics.

## 2. Protocol subset

`tinyvrrp` implements VRRPv3 IPv4 as defined by RFC 5798 with these limits:

- VRRP version 3, IPv4 only. VRRPv2 and IPv6 MUST NOT be required.
- One virtual router instance per process and one virtual IPv4 address.
- Multicast advertisements to `224.0.0.18`, IP protocol 112, TTL 255.
- Advertisement source address MUST be the primary IPv4 address of the
  configured interface. With shared virtual-MAC support (§3.1), the Ethernet
  source MAC of advertisements, ARP replies and gratuitous ARP MUST be the
  VRRP virtual MAC.
- The VIP's L2 identity MUST be the shared VRRP IPv4 virtual MAC
  `00:00:5e:00:01:<VRID>` when vMAC support is enabled (§3.1).
- VRID range 1..255; priority range 1..254. Priority 255 (address owner) is
  out of scope and MUST be rejected by configuration validation.
- No authentication (authentication is deprecated in VRRPv3); packets with
  invalid checksum, version, type, VRID, TTL, virtual-address list or
  advertisement interval MUST be discarded.
- Advertisement interval is configured in whole seconds, default 1 s, range
  1..40 s (12-bit centisecond field), and is encoded in centiseconds in the
  VRRPv3 header. Both peers MUST use the same interval.
- Checksum MUST use the IPv4 pseudo-header and the VRRP message, per RFC 5798.
- Preemption is configurable (default enabled). On MASTER, receiving an
  advertisement with higher priority (or equal priority and higher primary
  address) MUST cause transition to BACKUP.
- A master MUST send an advertisement with priority 0 when releasing the role
  gracefully before shutdown.
- Master_Down_Interval is `3 * advert_int + skew_time`, where
  `skew_time = ((256 - priority) / 256) * advert_int`.

## 3. State machine and data plane

States: `INIT`, `BACKUP`, `MASTER`.

- On startup, stale managed state from a previous crash MUST be cleaned up
  before entering `BACKUP` (remove any address entries for the configured VIP
  IP regardless of prefix if present, invoke the backup notification if
  configured).
- A non-owner instance starts in `BACKUP` and waits for Master_Down_Interval
  unless it receives a valid advertisement.
- Receiving a priority-0 advertisement MUST reset the master-down timer and
  allow takeover according to RFC 5798 timing.
- BACKUP -> MASTER:
  1. add the VIP to the configured interface;
  2. send an advertisement with the configured priority;
  3. send gratuitous ARP for the VIP (at least three frames);
  4. invoke the notify hook with `MASTER`.
- MASTER -> BACKUP / graceful shutdown:
  1. on graceful shutdown, send a priority-0 advertisement when possible
     (preemption handback follows RFC 5798 without a priority-0 frame);
  2. invoke the notify hook with `BACKUP` (allowing a DHCP hook to stop first);
  3. remove the VIP from the interface.
- VIP add/remove MUST use the system `ip` utility or equivalent and MUST check
  command exit status. A failure to add the VIP MUST be logged and the
  instance MUST NOT claim MASTER as if it succeeded.
- Gratuitous ARP MUST be implemented in-process (raw `AF_PACKET` socket) so no
  external `arping` tool is required.
- Legacy baseline operation (`vmac 0`) uses the interface's physical MAC
  address for the VIP and sends GARP on every MASTER transition, like
  `keepalived` without VMAC. Shared VRRP virtual-MAC operation (`vmac 1`,
  default) is a required implementation addition specified in §3.1.
- The daemon MUST NOT modify routing tables, DHCP, DNS or firewall rules.
  State-dependent actions are delegated to the configured notification script.

### 3.1 Shared virtual-MAC support (vMAC)

The physical-MAC baseline leaves a real convergence gap when interoperating
with RouterOS: RouterOS uses the standard VRRP virtual MAC for the VIP, while
a physical-MAC backup uses its own interface MAC. After handback, clients may
retain the backup MAC in their ARP cache until neighbor revalidation; traffic
can then be hairpinned or ICMP-redirected through the backup instead of going
directly to the primary.

The next implementation revision MUST implement shared VRRP virtual-MAC
support so all peers have the same L2 identity for the VIP:

- Use the standard RFC 5798 IPv4 virtual MAC `00:00:5e:00:01:<VRID>` for the
  VIP, gratuitous ARP, ARP replies and VRRP advertisement Ethernet source MAC.
  This MUST interoperate with RouterOS VRRP and `keepalived` VMAC.
- Configuration: add boolean `vmac` (`1` default, `0` legacy physical-MAC
  fallback). With `vmac=1`, failure to create/attach the virtual-MAC interface
  MUST be a startup error; the daemon MUST NOT silently fall back to the
  physical MAC. With `vmac=0`, the legacy behavior remains available for
  environments without the required kernel support.
- Create/own a dedicated virtual interface for the VIP-derived MAC (for
  example a `macvlan` in bridge mode on the configured parent interface, or an
  equivalent bridge/veth arrangement) and assign the VIP to that virtual
  interface. The VIP MUST NOT be added to the physical parent interface in a
  way that lets the physical MAC answer ARP for it.
- The virtual interface MUST be L2-reachable through the configured LAN
  bridge/switch path so that clients, DHCP, DNS (including dnsmasq on the
  VIP), routing and notification hooks continue working. Verify this on
  OpenWrt `br-lan` as well as in host netns tests. On shutdown/crash restart,
  stale VIP/interface state MUST be cleaned up without breaking the parent
  interface.
- ARP replies for the VIP MUST use the vMAC, and GARP on MASTER transitions
  MUST be sent from the vMAC. Non-master nodes MUST NOT answer ARP for the VIP.
  Because peers share the same vMAC, client ARP caches remain valid across
  failover and preemptive handback without requiring neighbor refresh.
- On the OpenWrt backup, `vmac=1` requires `kmod-macvlan` (or an equivalent
  kernel facility); the package recipe MUST add that dependency when vMAC
  becomes the default. The UCI option `vmac` must be passed through the init
  script.
- Acceptance MUST include a handback test where a client keeps the same
  `VIP -> vMAC` neighbor entry throughout MASTER -> BACKUP -> MASTER, with no
  hairpin through the former master and no packet path through the backup once
  the primary is MASTER again.

### Notification hook

If `notify` is configured, it is executed as
`<notify> MASTER|BACKUP` with no shell interpretation of the path. It must be
executable and return promptly; failures are logged but do not terminate the
daemon or change VRRP state. The daemon waits at most 2 seconds for a hook (or
an `ip` invocation); a timed-out child is killed and the timeout is logged. The
hook is provided so an OpenWrt wrapper can enable/disable DHCP and reload
`dnsmasq` only while MASTER.

## 4. Daemon interface

Default configuration path: `/etc/tinyvrrp.conf`.

Simple key-value lines; blank lines and `#` comments are ignored. Supported
keys:

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `interface` | yes | — | Network interface for VRRP and VIP |
| `vrid` | yes | — | Virtual router ID, 1..255 |
| `priority` | no | 100 | Priority, 1..254 |
| `advert_int` | no | 1 | Advertisement interval in seconds, 1..40 |
| `preempt` | no | 1 | Enable preemption (`0`/`1`) |
| `vip` | yes | — | Single virtual IPv4 address with prefix, e.g. `192.0.2.254/24` |
| `vmac` | no | 1 | Shared VRRP virtual MAC (`1`; `0` legacy physical-MAC fallback), see §3.1 |
| `notify` | no | — | Absolute path to state-change hook |

Command line:

- `tinyvrrpd [-f] [-c PATH]`
- `-f`: foreground/log to stderr (procd mode); without it, daemonize.
- `-c PATH`: alternate configuration path.
- Non-zero exit on invalid configuration, missing interface/IPv4 address, or
  socket setup failure.

Signals:

- `SIGTERM`/`SIGINT`: graceful release (priority-0 advertisement, notify
  BACKUP, remove VIP, exit).
- No dynamic reload is required in v1; restart via procd/init script.

Logging: uses syslog when daemonized or stderr in foreground; state transitions
and protocol validation errors are logged.

## 5. Implementation constraints

- Language: C23 (`-std=c23`), original code, GPL-2.0-only.
- Build warnings clean with `-Wall -Wextra -Wpedantic -Werror`; also checked
  with `cppcheck`/`clang-tidy` where available.
- No dynamic memory allocation after initialization; fixed static/stack data.
- No recursion; loops have explicit bounds; functions kept small (roughly
  sight-sized, <= ~60 lines); assertions/checks on invariants and return
  values.
- Linux-only socket/interface APIs; musl-compatible; no external libraries
  beyond libc.
- Binary size target: tens of KiB when statically linked; package footprint
  small enough for a router with around 2 MiB free overlay.
- Build: upstream `Makefile` with `all`, `clean`, `install`, `check` targets.

## 6. OpenWrt integration

Package name: `tinyvrrp`. Layout in the OpenWrt packages feed (provided under
`net/tinyvrrp/`):

- `net/tinyvrrp/Makefile` — fetches a tagged source release tarball, pins
  `PKG_HASH`, installs binary, init script and UCI config.
- `/usr/sbin/tinyvrrpd`
- `/etc/init.d/tinyvrrpd` — procd service (`USE_PROCD=1`), translates UCI
  `/etc/config/tinyvrrp` into a runtime config and starts `tinyvrrpd -f -c`.
- `/etc/config/tinyvrrp` — `config instance '<name>'` with the same options as
  the daemon config (`interface`, `vrid`, `priority`, `advert_int`, `preempt`,
  `vip`, `vmac`, `notify`); marked as a conffile.
- No package dependencies beyond base OpenWrt (`ip` from base busybox) for
  `vmac=0`; with shared vMAC (`vmac=1`, §3.1) the package depends on
  `kmod-macvlan` (or equivalent kernel facility).
- Sample notify script for DHCP is provided as documentation/example where
  appropriate; it is operator policy, not part of the daemon.
- With `vmac=1`, the OpenWrt `fw4` LAN zone MUST match the virtual-MAC
  interface (for example `list device 'tv+'`, since the interface name embeds
  the parent ifindex and changes across sysupgrades). The daemon MUST NOT edit
  firewall rules; this requirement MUST be documented for operators. Without
  it, VIP input/forwarding on the macvlan is rejected by the default firewall.
- Config persistence: UCI files under `/etc/config/` are preserved by
  sysupgrade; custom hook files outside `/etc/config/` MUST be listed in
  `/etc/sysupgrade.conf` (and `/etc/sysupgrade.conf` itself listed there) to
  survive future upgrades.
- Package persistence: installed overlay packages are not preserved by stock
  sysupgrade. `kmod-macvlan` MUST be built into the target image for the target
  kernel (attended sysupgrade/`owut` or custom image), or reinstalled matching
  the new kernel; a local `tinyvrrp` package not present in a feed must be
  excluded from the ASU build (`owut ... -r tinyvrrp`) and reinstalled after
  reboot, or supplied via a feed/custom image.

## 7. Safety and operational requirements

- The VIP MUST NOT be configured statically on the primary router's normal
  interface or in recovery/netboot configurations. Only the active VRRP master
  may own it.
- On the primary (for example RouterOS) use a separate real address and assign
  the VIP only to the VRRP interface (RouterOS cannot be priority 255 and
  requires VIP != real interface address).
- Both peers MUST use the same VRID, VIP list, version, interval and compatible
  preemption settings; LAN firewall MUST permit IPv4 protocol 112 from
  `224.0.0.18`.
- Backup DHCP must advertise gateway/DNS as the VIP and use a pool disjoint
  from the primary's pool to avoid conflicts on handback; it must be active
  only in MASTER state.
- A recovery/netboot image without VRRP produces no advertisements and owns no
  VIP; the backup stays MASTER. This is intended behaviour.
- When an OpenWrt/RAM test image shares L2 with the production LAN, use a
  dedicated test configuration with the image's LAN DHCP server disabled
  (`dhcp.lan.ignore=1` or equivalent); otherwise its default `192.168.1.0/24`
  DHCP server can offer bogus leases to production clients.
- With shared vMAC enabled, the VIP MUST live on the virtual-MAC interface and
  the physical parent interface MUST NOT answer ARP for the VIP using its
  physical MAC. On OpenWrt the LAN firewall zone must include the `tv+` vMAC
  interface pattern or VIP traffic will be rejected.
- Limit of protocol: VRRP cannot detect a non-VRRP host that statically owns
  the VIP; that is an operational misconfiguration.

## 8. Non-goals

- IPv6 / VRRPv3 IPv6.
- VRRPv2, authentication, unicast peers, multiple VRIDs per process, multiple
  VIPs per instance.
- LVS/load balancing, health checkers, BFD, connection-tracking sync, GARP
  refresh beyond transitions.
- Link-state tracking beyond normal socket errors, dynamic reload, SNMP, D-Bus.
- Managing DHCP/DNS/firewall/routing configuration directly.
- Replacing `keepalived` for general-purpose Linux servers.

## 9. Verification and acceptance criteria

Host tests:

- Packet encode/decode and VRRPv3 pseudo-header checksum vectors.
- State/timer unit tests: master-down calculation, preemption, priority 0,
  graceful shutdown, malformed packet rejection.
- Two-instance integration test in a `veth`/netns pair: election, failover,
  handback, VIP add/remove, GARP emission, notify invocation, restart cleanup,
  and shared-vMAC mode: VIP/ARP/GARP/advert source MAC equal
  `00:00:5e:00:01:<VRID>`, no reply from physical MAC, stale-state cleanup.
- Shared-vMAC handback test: a client's `VIP -> vMAC` neighbor entry remains
  valid through MASTER -> BACKUP -> MASTER with no backup hairpin/redirect;
  verify `vmac=0` legacy fallback still works.
- OpenWrt `fw4` field test with the `tv+` device in the LAN zone: VIP ping,
  DNS on the VIP, forwarding/NAT, DHCP, notification hook and Wi-Fi toggle all
  work with `vmac=1`; daemon stop/restart removes/recreates the macvlan cleanly.
- Attended sysupgrade field test: configs/hook restored, `kmod-macvlan`
  matching the new kernel present from the image, local `tinyvrrp` excluded
  from the ASU build and reinstalled afterward, service returns to BACKUP, and
  failover/handback passes again.

OpenWrt and interoperability:

- Cross-build for `ath79/mips_24kc` with OpenWrt SDK and at least one second
  architecture (`x86_64`); install and run on OpenWrt 25.12.x with limited
  overlay.
- Interoperate with MikroTik RouterOS 7.25.2 VRRPv3 IPv4 (primary priority
  200, backup priority 100, 1 s interval):
  - abrupt primary outage: backup becomes MASTER within master-down interval
    and clients recover via VIP + GARP;
  - graceful primary disable/reboot: priority-0 triggers prompt takeover;
  - primary booted into netboot/recovery image without VRRP: backup remains
    MASTER, no duplicate VIP;
  - primary returns: preemption restores primary as MASTER and backup cleanly
    releases VIP and stops DHCP;
  - no packet loops, duplicate addresses, or persisting stale VIP after
    daemon stop/restart;
  - verify with `tcpdump` that VRRPv3 adverts have TTL 255, correct checksum,
    multicast destination and expected timing, and verify client gateway and
    DNS recovery (including at least one Wi-Fi client if available).
- `scripts/checkpatch.pl --strict` clean package commit; OpenWrt packages feed
  submission contains only the recipe/init/UCI files, with source fetched from
  a tagged upstream release.

## 10. Open issues / future work

- Shared virtual-MAC support (§3.1) is implemented and field-validated with
  RouterOS and OpenWrt `br-lan`/`kmod-macvlan`; decide whether the OpenWrt
  integration should document or automatically add the `tv+` firewall zone
  device, and whether a feed/custom image should carry `tinyvrrp` for
  attended-sysupgrade persistence.
- Measure and document handback timing and DHCP/DNS behavior with the RouterOS
  `on-master`/`on-backup`/`on-fail` hooks; the tested hooks manage `dhcp1`, and
  `dhcp.lan.force=1` is needed on the OpenWrt dnsmasq side for graceful
  transitions.
- Evaluate optional link-state supervision and multiple instances if demanded.
