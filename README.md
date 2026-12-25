# tinyvrrp

A tiny VRRPv3 (IPv4) speaker for resource-constrained OpenWrt routers.

`tinyvrrp` provides automatic virtual-gateway failover between a primary
router (for example MikroTik RouterOS) and a small OpenWrt backup router that
cannot afford the disk/RAM footprint of `keepalived` or `frr-vrrpd`.

**Status:** implemented and field-tested — C23 daemon, host
unit/integration tests, OpenWrt package files, SDK cross-build for
`ath79/mips_24kc`, RouterOS 7.25.2 VRRPv3 failover/handback testing, and shared
virtual-MAC support (`vmac`, see [SPEC.md](SPEC.md) §3.1) validated on OpenWrt
25.12.6 (kernel 6.12.112) and OpenWrt 25.12.7 (kernel 6.12.122), including an
attended `owut` sysupgrade and failover retest.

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
- Shared VRRP virtual-MAC operation by default (`vmac 1`, macvlan with
  `00:00:5e:00:01:<VRID>` for the VIP, ARP, GARP and VRRP advertisements);
  `vmac 0` keeps the legacy physical-MAC fallback for environments without
  macvlan support.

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
vmac 1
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
	option vmac '1'
	option vip '192.0.2.254/24'
	option notify '/usr/share/tinyvrrp/notify.sh'
```

The daemon itself reads the simple key-value format; the OpenWrt init script
translates UCI into a runtime configuration and runs the daemon in foreground
mode under procd.

`advert_int` is in whole seconds and must be 1..40 (the VRRPv3 header encodes
it in centiseconds in a 12-bit field). `vmac` defaults to `1` and requires
kernel macvlan support (`kmod-macvlan` on OpenWrt); failure to create the
virtual-MAC interface is a startup error, with no silent fallback. Set
`vmac 0` to use the legacy physical-MAC mode. `tinyvrrpd` accepts `-f` to stay
in the foreground and log to stderr, and `-c PATH` to select an alternate
config.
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
graceful priority-0 shutdown, GARP/VIP handling, notification ordering,
shared-vMAC ARP/GARP/advertisement and client handback behavior, legacy
`vmac=0` fallback, and VRRP packet capture validation. It needs `unshare`
user namespaces, `ip`, `tcpdump`, and `ping`. The OpenWrt package recipe, procd init script, and UCI
config live in `net/tinyvrrp/` and can be copied into an OpenWrt packages feed.
`scripts/make-release-tarball.sh 0.2.0` builds the deterministic release
tarball whose digest is pinned by the package recipe.

## Deployment notes and reproduction workbook

### Reference deployment notes

The reference test used a two-router LAN with a RouterOS primary
(`RouterOS 7.25.2`, VRRPv3 IPv4, priority 200) and an OpenWrt backup
(`OpenWrt 25.12.6` upgraded via `owut` to `25.12.7`, `ath79/mips_24kc`,
priority 100), a 1 s advertisement interval, and one shared VIP used as
gateway and DNS for LAN clients. The backup was a small 16 MB-flash router
with less than 2 MiB free overlay before the upgrade; the OpenWrt SDK-built
`tinyvrrp` 0.2.0 package was about 14 KiB compressed and `kmod-macvlan` about
11 KiB.

Observed behaviour in that setup:

- Graceful shutdown or disabling VRRP on the primary sent priority-0 and the
  backup took over immediately; abrupt reboot/RAM-boot took over in roughly
  3–4 s (master-down timer).
- The backup served DHCP, DNS on the VIP, internet forwarding over its own
  backup uplink, and its 2.4 GHz Wi-Fi networks while MASTER.
- While the primary was running an OpenWrt initramfs without VRRP for over
  five minutes, the backup remained MASTER without flapping.
- RouterOS preempted on return (several seconds; around 8–9 s observed with
  the RouterOS VRRP instance re-enabled), and the backup released the VIP and
  disabled its DHCP/Wi-Fi on the BACKUP transition.
- RouterOS `on-master` / `on-backup` / `on-fail` hooks can enable/disable the
  primary DHCP server cleanly.
- `dnsmasq` on the backup should set `dhcp.lan.force=1`: during graceful
  handoff the primary DHCP server may still be alive and dnsmasq otherwise
  refuses to start (“found already running DHCP-server”).
- Keep the backup DHCP pool disjoint from the primary pool, and use gateway and
  DNS options equal to the VIP.
- **RAM-boot caution:** a stock OpenWrt initramfs has `br-lan 192.168.1.1/24`
  and its LAN DHCP server enabled. If the NetMetal's ports share L2 with the
  production LAN, it can offer `192.168.1.x` leases there alongside the
  production/backup DHCP server. When booting an initramfs on a production LAN,
  use a dedicated test configuration with `dhcp.lan.ignore=1` (or isolate the
  port).
- **Shared vMAC results:** default `vmac 1` creates a macvlan interface named
  `tv<parent-ifindex-hex><vrid-hex>` (e.g. `tv00000007fe` on 25.12.6, changing
  to `tv00000006fe` after the upgrade changed `br-lan`'s ifindex). The VIP is
  assigned only on that interface; host ARP stayed at the shared vMAC before,
  during and after failover/handback with no neighbor refresh, and `tcpdump`
  on the backup showed no hairpinned traffic after handback. Stopping the
  daemon removes the macvlan cleanly; restart recreates it without a stale
  VIP. With `vmac 0`, the backup uses its physical interface MAC and clients
  may retain that MAC after handback until neighbor revalidation.
- **OpenWrt firewall requirement:** with `vmac 1`, add the virtual-MAC
  interface pattern to the LAN firewall zone, e.g.
  `uci add_list firewall.@zone[0].device='tv+'` and reload `firewall`. Without
  this, packets to the VIP on the macvlan interface are rejected by fw4
  (observed as ICMP port-unreachable and DNS connection refused). The daemon
  intentionally does not modify firewall rules; the `tv+` wildcard keeps
  working when the interface name changes after a sysupgrade.
- **Attended sysupgrade and persistence:** all UCI configs under `/etc/config/`
  (tinyvrrp, dhcp, firewall, wireless, etc.) survive sysupgrade
  automatically. Custom files outside `/etc/config/` do not: add
  `/etc/tinyvrrp-notify.sh` and `/etc/sysupgrade.conf` itself to
  `/etc/sysupgrade.conf`, then verify with `sysupgrade -l` or a dry-run
  `sysupgrade -b`.
- **Packages across sysupgrade:** installed overlay packages are not preserved
  by a stock sysupgrade. `kmod-macvlan` must be included in the target image
  (e.g. via attended sysupgrade / `owut` from the official feeds) or
  reinstalled to match the new kernel; never carry the old kernel module
  across a kernel change. For a local `tinyvrrp` package not yet in a feed,
  exclude it from the ASU build with `owut upgrade -r tinyvrrp` (or
  `owut check -r tinyvrrp` first), then reinstall the built `.apk` after
  reboot. In the tested 25.12.6 → 25.12.7 upgrade, ASU included
  `kmod-macvlan-6.12.122-r1` for kernel 6.12.122, restored all configs and the
  hook, and reinstalling `tinyvrrp-0.2.0-r1.apk` recreated the vMAC interface
  and pass the failover test again. A local `.apk` install adds a
  checksum-pinned world entry (e.g. `tinyvrrp><Q1...`); keeping the package in
  a feed/custom image avoids the `-r`/reinstall cycle.
- **Attended download caveat:** on a slow/constrained WAN link `owut download`
  can fail a checksum after a partial transfer. If the ASU build itself
  succeeded, fetch the exact ASU store image elsewhere, verify its SHA-256,
  copy it to the router, and use `owut verify` + `owut install` (or
  `sysupgrade`) instead of rebuilding.

### Workbook (replace documentation addresses and placeholder secrets)

Use documentation addresses such as `192.0.2.0/24` and your own SSIDs/PSKs.
Never commit real keys, exports, or device-unique data.

1. **Primary router (RouterOS example).** Give the bridge a real management
   address distinct from the VIP; move the VIP off the bridge and onto VRRP:

   ```routeros
   /ip address add address=192.0.2.251/24 interface=bridge
   /interface vrrp add name=vrrp-lan interface=bridge vrid=254 version=3 \
       v3-protocol=ipv4 priority=200 interval=1s preemption-mode=yes \
       authentication=none
   /ip address remove [find address="192.0.2.254/24" interface=bridge]
   /ip address add address=192.0.2.254/32 interface=vrrp-lan
   /interface vrrp set [find name="vrrp-lan"] \
       on-master="/ip dhcp-server enable [find name=dhcp1]" \
       on-backup="/ip dhcp-server disable [find name=dhcp1]" \
       on-fail="/ip dhcp-server disable [find name=dhcp1]"
   ```

   Set the primary DHCP network gateway/DNS to the VIP, allow IPv4 protocol
   112 from the LAN if the input firewall is restrictive, and verify
   `/interface vrrp print detail` shows `MASTER`.

2. **Backup router (OpenWrt).** Install the `tinyvrrp` package and configure:

   ```text
   # /etc/config/tinyvrrp
   config instance 'lan'
       option interface 'br-lan'
       option vrid '254'
       option priority '100'
       option advert_int '1'
       option preempt '1'
       option vmac '1'
       option vip '192.0.2.254/24'
       option notify '/etc/tinyvrrp-notify.sh'
   ```

   DHCP (`/etc/config/dhcp`): static reservations as needed, a dynamic pool
   disjoint from the primary pool, and:

   ```text
   config dhcp 'lan'
       option interface 'lan'
       option start '221'
       option limit '19'
       option leasetime '1h'
       option ignore '1'
       option force '1'
       list dhcp_option '3,192.0.2.254'
       list dhcp_option '6,192.0.2.254'
   ```

   Set `ignore=1` for standby; the hook toggles it. `force=1` is required for
   both routers' DHCP servers to coexist briefly during graceful transitions.

   Wi-Fi: keep both radios disabled by default; configure the AP BSSIDs to
   match the primary SSIDs (including PSK and, if used, matching FT settings)
   on the needed band. Example skeleton for a 2.4 GHz radio `radio1`:

   ```text
   config wifi-iface 'wifi_main'
       option device 'radio1'
       option network 'lan'
       option mode 'ap'
       option ssid 'example-main'
       option encryption 'sae-mixed'
       option key '<PSK>'
   ```

   Add a second `wifi-iface` for the second SSID if required. Do not enable
   radio1 persistently; let the notification hook manage it.

   State hook (`/etc/tinyvrrp-notify.sh`, executable):

   ```sh
   #!/bin/sh
   state="$1"
   reload_bg() {
       ( /etc/init.d/dnsmasq reload
         logger -t tinyvrrp-notify "dnsmasq reload rc=$?" ) </dev/null >/dev/null 2>&1 &
   }
   case "$state" in
   MASTER)
       uci -q set dhcp.lan.ignore='0' || exit 1; uci commit dhcp || exit 1
       uci -q set wireless.radio1.disabled='0' || exit 1; uci commit wireless || exit 1
       wifi up radio1 || exit 1
       reload_bg
       ;;
   BACKUP)
       uci -q set dhcp.lan.ignore='1' || exit 1; uci commit dhcp || exit 1
       uci -q set wireless.radio1.disabled='1' || exit 1; uci commit wireless || exit 1
       wifi down radio1 || exit 1
       reload_bg
       ;;
   *) exit 1 ;;
   esac
   ```

   Include the vMAC interface in the LAN firewall zone (the daemon never edits
   firewall rules):

   ```sh
   uci add_list firewall.@zone[0].device='tv+'
   uci commit firewall
   /etc/init.d/firewall reload
   # verify: nft list ruleset | grep 'tv\*'
   ```

   Run `/etc/init.d/tinyvrrpd enable && /etc/init.d/tinyvrrpd start`.
   Verify the backup stays in `BACKUP`, owns no VIP, has no AP interfaces, and
   has no UDP 67 listener while the primary is healthy; `ip link` should show
   a `tv...` macvlan with MAC `00:00:5e:00:01:<VRID>` and no VIP assigned.

3. **Checks before failover.** On the backup, `tcpdump -ni br-lan -e proto 112`
   should show VRRPv3 advertisements (VRID, priority 200, interval 100 cs, TTL
   255); `logread` should show `INIT -> BACKUP` without discard warnings.

4. **Uplink reachability watchdog (RouterOS primary).** Keep VRRP running and
   let the primary demote itself when none of three reachability targets
   answer. RouterOS accepts VRRP priorities `1..254` (not `0`), so the script
   lowers the primary from `200` to `50`, below the backup's `100`; the backup
   then preempts. Create `/system script` `vrrp-reachability` with policy
   `read,write,policy,test` and this source (replace the documentation targets
   with three stable external IPs). The `policy` permission is required for a
   scheduler-launched script to read and update `:global` variables; without it
   the global counter reads as `nothing` on every scheduled run and promotion
   never happens (manual `/system script run` still appears to work):

   ```routeros
   :global vrrpReachOkCount
   :if ([:typeof $vrrpReachOkCount] != "num") do={ :set vrrpReachOkCount 0 }
   :local targets {"198.51.100.1";"198.51.100.2";"198.51.100.3"}
   :local reachable 0
   :foreach target in=$targets do={
       :if ([/ping $target count=1 interval=1s] > 0) do={
           :set reachable ($reachable + 1)
       }
   }
   :local id [/interface vrrp find name="vrrp-lan"]
   :if ([:len $id] != 1) do={
       :log error "vrrp-reachability: interface vrrp-lan not found"
   } else={
       :local priority [/interface vrrp get $id priority]
       :if ($reachable > 0) do={
           :if ($priority = 50) do={
               :set vrrpReachOkCount ($vrrpReachOkCount + 1)
               :if ($vrrpReachOkCount >= 12) do={
                   /interface vrrp set $id priority=200
                   :log info "vrrp-reachability: 12 consecutive successful probes, vrrp-lan priority 50 -> 200"
                   :set vrrpReachOkCount 0
               }
           } else={
               :set vrrpReachOkCount 0
           }
       } else={
           :set vrrpReachOkCount 0
           :if ($priority != 50) do={
               /interface vrrp set $id priority=50
               :log warning ("vrrp-reachability: all targets unreachable, vrrp-lan priority " . $priority . " -> 50")
           }
       }
   }
   ```

   Schedule it every 5 seconds:

   ```routeros
   /system scheduler add name=vrrp-reachability interval=5s \
       on-event=vrrp-reachability policy=read,write,policy,test start-time=startup
   ```

   Each round pings all three targets once. Keep the `1s` ping interval on
   high-latency links: in RouterOS `interval` is also the reply timeout, so a
   `100ms` interval drops replies on an ~80ms RTT LTE path and causes false
   demotions. If all fail, the first failed round immediately demotes the
   primary (`priority=50`). While demoted, every round with at least one reply
   increments the consecutive-success counter,
   while any failed round resets it to zero; only the 12th consecutive
   successful round (about 60 s) restores priority `200`. The counter is a
   RouterOS global in RAM, so it restarts at zero after reboot; a healthy
   primary keeps it at zero. Run the watchdog only on the primary and keep the
   backup's fixed priority `100` with preemption enabled. VRRP advertisements
   must still reach both routers in both directions on the LAN, otherwise
   priority changes do not prevent classic VRRP split-brain. Verify
   `/system scheduler print detail` shows `run-count` increasing,
   `/system script environment print` shows `vrrpReachOkCount` advancing while
   demoted, and `/log print` records only priority transitions (`script,info
   vrrp-reachability: ...`); test by disabling the uplink or temporarily
   pointing the target list at unroutable addresses, then confirm handback
   after 12 successful rounds.

5. **Graceful failover/handback.** Disable/re-enable the primary VRRP
   interface (or stop/start adverts). On takeover verify GARP/VIP, client
   gateway/ARP, DNS/HTTP, DHCP discover, and Wi-Fi BSSIDs. On return verify
   the primary becomes MASTER, the backup returns to BACKUP, removes the VIP,
   stops DHCP, and turns Wi-Fi off; check RouterOS hook logs and DHCP state.
   With `vmac 1`, the client's `VIP -> 00:00:5e:00:01:<VRID>` ARP entry should
   remain unchanged throughout, and a capture on the backup while pinging the
   VIP after handback should show no traffic (no hairpin). With `vmac 0`,
   refresh a test client's neighbor entry if its cache still points at the
   old physical MAC.

6. **Abrupt/RAM-boot test.** On an isolated or carefully prepared BOOTP/TFTP
   network (firewall ports UDP 67/69 open), serve the initramfs, set
   `boot-device=try-ethernet-once-then-nand` and `boot-protocol=bootp` on the
   primary, then reboot. Watch the backup take over after master-down and
   monitor ping/DNS/HTTP/DHCP/logs for at least five minutes. Stop the TFTP
   server before rebooting the initramfs; restore RouterOS and confirm
   `boot-device=nand-if-fail-then-ethernet` plus a clean preemptive switch
   back.

7. **Attended sysupgrade / persistence check.** Persist the custom hook in the
   upgrade backup and verify it:

   ```text
   # /etc/sysupgrade.conf
   /etc/tinyvrrp-notify.sh
   /etc/sysupgrade.conf
   ```

   ```sh
   sysupgrade -l | grep -E 'tinyvrrp|sysupgrade.conf|config/'
   ```

   Ensure `kmod-macvlan` is in the package/image set for the target kernel
   (`owut`/ASU or custom image); do not carry the old module across a kernel
   upgrade. If `tinyvrrp` is installed from a local `.apk` rather than a feed,
   check and upgrade with it excluded, then reinstall the matching built
   package:

   ```sh
   owut check -r tinyvrrp
   owut upgrade -r tinyvrrp
   # after reboot:
   scp tinyvrrp-0.2.0-r1.apk root@<backup>:/tmp/
   ssh root@<backup> 'apk add --allow-untrusted /tmp/tinyvrrp-0.2.0-r1.apk'
   ```

   After reboot verify: release/kernel changed; `kmod-macvlan` version matches
   `uname -r` and `lsmod | grep macvlan`; `/etc/config/tinyvrrp`, DHCP,
   wireless and firewall (`device='tv+'`) plus `/etc/tinyvrrp-notify.sh`
   restored; `tinyvrrpd` runs in BACKUP; the new `tv...` interface exists
   without a VIP; rerun the graceful failover/handback check. If `owut
   download` fails a checksum on a slow link, verify/install the exact ASU
   store image with `owut verify` + `owut install`.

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
