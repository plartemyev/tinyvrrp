# tinyvrrp

A tiny VRRPv3 (IPv4) speaker for resource-constrained OpenWrt routers.

`tinyvrrp` provides automatic virtual-gateway failover between a primary
router (for example MikroTik RouterOS) and a small OpenWrt backup router that
cannot afford the disk/RAM footprint of `keepalived` or `frr-vrrpd`.

**Status:** implemented — C23 daemon, host unit/integration tests, and OpenWrt
package files are present. Cross-building with the OpenWrt SDK and
interoperability testing with RouterOS 7.x remain to be validated (see
[SPEC.md](SPEC.md) §9).

## Why

On a small/dated OpenWrt router, `/overlay` may have less than 2 MiB free.
Installing `keepalived` with its dependencies can add over 8 MiB, and
`frr-vrrpd` is larger still. Yet the only hardware redundancy needed is often a
single shared LAN gateway address that moves between a primary router and a
backup router.

Ping/ARP watchdogs are a poor fit for this task:

- once the backup owns the shared IP, pinging that IP probes the backup itself;
- ICMP can be blocked or rate-limited while the primary is healthy;
- booting the primary into a recovery or netboot image must not look like a
  reason to create duplicate IP addresses.

VRRP solves this with explicit protocol advertisements. A recovery image that
does not run VRRP stays silent, so the backup simply remains master. When the
proper router returns with VRRP configured, it advertises and takes the VIP
back cleanly.

## Features

- VRRPv3 IPv4 only (RFC 5798), interoperable with MikroTik RouterOS VRRP and
  `keepalived` VRRPv3 IPv4.
- Single small C23 daemon, no runtime dependencies beyond libc and the base
  `ip` utility; fixed memory use (no dynamic allocation after startup).
- `INIT` / `BACKUP` / `MASTER` state machine, priorities, preemption, skew and
  master-down timers, priority-0 graceful release.
- VIP add/remove and gratuitous ARP on transitions.
- State-change notification script, so an OpenWrt wrapper can enable the DHCP
  server only while the backup is MASTER.
- OpenWrt package (`tinyvrrp`) with UCI configuration and procd service,
  intended to be small enough for routers with very little overlay space.
- Optional virtual-MAC/macvlan support left as a later enhancement; baseline
  operation uses the interface MAC plus gratuitous ARP.

## Reference topology

```text
primary router (e.g. RouterOS)          backup router (OpenWrt)
real IP  192.0.2.251/24                 real IP  192.0.2.252/24
VRRP priority 200                       VRRP priority 100
                  \                     /
                   shared VIP 192.0.2.254/24
                        clients' gateway and DNS
```

The shared address exists only on the VRRP interface. It must not be assigned
statically on the primary router's normal LAN interface or in any recovery
image.

## Configuration

Daemon configuration (generic Linux; default path `/etc/tinyvrrp.conf`):

```ini
interface br-lan
vrid 254
priority 100
advert_int 1
preempt 1
vip 192.0.2.254/24
notify /usr/share/tinyvrrp/notify.sh
```

OpenWrt UCI (`/etc/config/tinyvrrp`):

```text
config instance 'lan'
	option interface 'br-lan'
	option vrid '254'
	option priority '100'
	option advert_int '1'
	option preempt '1'
	option vip '192.0.2.254/24'
	option notify '/usr/share/tinyvrrp/notify.sh'
```

The daemon itself reads the simple key-value format; the OpenWrt init script
translates UCI into a runtime configuration and runs the daemon in foreground
mode under procd.

`advert_int` is in whole seconds and must be 1..40 (the VRRPv3 header encodes
it in centiseconds in a 12-bit field). `tinyvrrpd` accepts `-f` to stay in the
foreground and log to stderr, and `-c PATH` to select an alternate config.
State-change hooks and `ip` invocations are bounded by a 2 s timeout; a hook
that does not finish is killed and logged without changing VRRP state.

## Building and testing

```sh
make
make check
make install
```

`make check` runs the unit tests and a two-namespace `veth` integration test
that exercises election, abrupt failover, restart cleanup, preemptive handback,
graceful priority-0 shutdown, GARP/VIP handling, notification ordering, and
VRRP packet capture validation. It needs `unshare` user namespaces, `ip`,
`tcpdump`, and `ping`. The OpenWrt package recipe, procd init script, and UCI
config live in `net/tinyvrrp/` and can be copied into an OpenWrt packages feed.
`scripts/make-release-tarball.sh 0.1.0` builds the deterministic release
tarball whose digest is pinned by the package recipe.

## Operational notes

- Allow VRRP on the LAN firewall: IPv4 protocol 112 to multicast `224.0.0.18`.
- Clients should use the VIP as their gateway (and DNS, if applicable).
- When the VIP moves, existing connections through the old router break and
  reconnect. If the routers use different WAN uplinks, active VoIP/VoWiFi
  sessions will re-register because the public IP changes.
- IP failover does not provide Wi-Fi SSID redundancy. Critical wireless clients
  need compatible AP coverage separately.
- The primary router must have a real management address distinct from the VIP
  and must not own the VIP outside VRRP.

## Repository layout

| Path | Purpose |
| --- | --- |
| `README.md` | Overview and usage |
| `SPEC.md` | Normative design and acceptance criteria |
| `LICENSE` | GPL-2.0-only |
| `Makefile` | Build, install, and check targets |
| `src/` | `tinyvrrpd` daemon source |
| `tests/` | Unit tests and netns/veth integration test |
| `examples/notify-dhcp.sh` | Example OpenWrt DHCP state hook |
| `net/tinyvrrp/` | OpenWrt package recipe, init script, UCI config |
| `scripts/make-release-tarball.sh` | Release tarball generator |

## License

GPL-2.0-only. See [LICENSE](LICENSE).
