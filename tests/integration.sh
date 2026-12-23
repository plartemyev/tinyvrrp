#!/usr/bin/env bash
set -euo pipefail

BIN_ARG="${1:-./tinyvrrpd}"
SCRIPT_PATH="$(readlink -f "$0")"
BIN_PATH="$(readlink -f "$BIN_ARG")"

if [ "${TINYVRRP_TEST_NS:-0}" != "1" ]; then
    export TINYVRRP_TEST_NS=1
    exec unshare -Urnm bash -c '
        set -e
        mount -t tmpfs tmpfs /run
        mkdir -p /run/netns
        exec bash "$1" "$2"
    ' _ "$SCRIPT_PATH" "$BIN_PATH"
fi

ROOT="$(cd "$(dirname "$SCRIPT_PATH")/.." && pwd)"
BIN="$BIN_PATH"
WORK="$ROOT/tmp/integration"
NS_A="tv-a"
NS_B="tv-b"
NS_C="tv-c"
IF_A="tv-va"
IF_B="tv-vb"
IF_C="tv-vc"
BR="tv-br0"
VIP="192.0.2.254/24"
VIP_ADDR="192.0.2.254"
VRID=254
VMAC="00:00:5e:00:01:fe"

PID_A=""
PID_B=""
CAP_A=""
CAP_B=""
CAP_LEGACY_A=""
CAP_LEGACY_B=""
WATCHDOG=""

cleanup() {
    set +e
    for pid in $PID_A $PID_B $CAP_A $CAP_B $CAP_LEGACY_A $CAP_LEGACY_B $WATCHDOG; do
        if [ -n "$pid" ]; then
            kill "$pid" 2>/dev/null
        fi
    done
    for pid in $PID_A $PID_B $CAP_A $CAP_B $CAP_LEGACY_A $CAP_LEGACY_B $WATCHDOG; do
        if [ -n "$pid" ]; then
            wait "$pid" 2>/dev/null
        fi
    done
}
trap cleanup EXIT

now_ms() {
    date +%s%3N
}

fail() {
    echo "FAIL: $*" >&2
    exit 1
}

wait_until() {
    local timeout_s="$1"
    local description="$2"
    shift 2
    local deadline=$(( $(now_ms) + timeout_s * 1000 ))
    while true; do
        if "$@"; then
            return 0
        fi
        if [ "$(now_ms)" -ge "$deadline" ]; then
            fail "timeout waiting for $description"
        fi
        sleep 0.1
    done
}

has_vip_on() {
    local ns="$1"
    local dev="$2"
    local addr="$3"
    ip netns exec "$ns" ip -4 addr show dev "$dev" 2>/dev/null |
        grep -Fq "inet $addr/"
}

no_vip_on() {
    ! has_vip_on "$@"
}

has_vip_any() {
    ip netns exec "$1" ip -4 addr show 2>/dev/null |
        grep -Fq "inet $2/"
}

no_vip_any() {
    ! has_vip_any "$@"
}

vif_of() {
    local ns="$1"
    local parent="$2"
    ip netns exec "$ns" ip -o link show 2>/dev/null |
        sed -n "s/^[0-9]*: \(tv[^@]*\)@${parent}:.*/\1/p" |
        head -n 1
}

has_vmac_vip() {
    local ns="$1"
    local parent="$2"
    local addr="$3"
    local vif
    vif="$(vif_of "$ns" "$parent")"
    [ -n "$vif" ] && has_vip_on "$ns" "$vif" "$addr"
}

check_ping() {
    ip netns exec "$1" ping -c 1 -W 1 "$VIP_ADDR" >/dev/null 2>&1
}

client_neigh_is_vmac() {
    ip netns exec "$NS_C" ip neigh show "$VIP_ADDR" 2>/dev/null |
        grep -Eq "lladdr $VMAC( |$)"
}

client_neigh_is_mac() {
    ip netns exec "$NS_C" ip neigh show "$VIP_ADDR" 2>/dev/null |
        grep -Eq "lladdr $1( |$)"
}

file_has() {
    [ -f "$2" ] && grep -Fq -- "$1" "$2"
}

last_line_is() {
    [ -f "$1" ] && [ "$(tail -n 1 "$1")" = "$2" ]
}

count_at_least() {
    local count
    count=$(grep -Fc -- "$1" "$2" 2>/dev/null || true)
    [ "${count:-0}" -ge "$3" ]
}

garp_count_at_least() {
    local count
    count=$(grep -F -- "$2 > ff:ff:ff:ff:ff:ff" "$1" 2>/dev/null |
            grep -Fc "Request who-has $VIP_ADDR tell $VIP_ADDR" || true)
    [ "${count:-0}" -ge "$3" ]
}

expect_file_content() {
    local file="$1"
    local description="$2"
    local expected="$3"
    if [ ! -f "$file" ]; then
        fail "$description: missing $file"
    fi
    local actual
    actual=$(cat "$file")
    if [ "$actual" != "$expected" ]; then
        printf 'FAIL: %s\nexpected:\n%s\ngot:\n%s\n' \
            "$description" "$expected" "$actual" >&2
        exit 1
    fi
}

stop_graceful() {
    local pid="$1"
    local description="$2"
    local code
    ( sleep 3; kill -KILL "$pid" 2>/dev/null ) &
    WATCHDOG=$!
    kill -TERM "$pid"
    set +e
    wait "$pid"
    code=$?
    set -e
    if [ -n "$WATCHDOG" ]; then
        kill "$WATCHDOG" 2>/dev/null || true
        wait "$WATCHDOG" 2>/dev/null || true
        WATCHDOG=""
    fi
    if [ "$code" -ne 0 ]; then
        fail "$description: expected exit 0, got $code"
    fi
}

validate_capture() {
    local file="$1"
    local expected_mac="${2:-}"
    if [ ! -f "$file" ]; then
        fail "capture file missing: $file"
    fi
    if grep -Eiq 'bad.*cksum|wrong cksum|cksum.*wrong|\[bad' "$file"; then
        fail "capture $file reports a bad checksum"
    fi
    local vrrp ttl ttl255 mcast sources
    vrrp=$(grep -Fc "proto VRRP (112)" "$file" || true)
    ttl=$(grep -Ec "ttl [0-9]+" "$file" || true)
    ttl255=$(grep -Fc "ttl 255" "$file" || true)
    mcast=$(grep -Fc "> 224.0.0.18" "$file" || true)
    sources=$(grep -Ec "192\.0\.2\.(251|252) > 224\.0\.0\.18" "$file" || true)
    if [ "$vrrp" -le 0 ] || [ "$ttl" -ne "$vrrp" ] ||
       [ "$ttl255" -ne "$vrrp" ] || [ "$mcast" -ne "$vrrp" ] ||
       [ "$sources" -ne "$vrrp" ]; then
        fail "capture $file validation failed: vrrp=$vrrp ttl=$ttl ttl255=$ttl255 mcast=$mcast sources=$sources"
    fi
    if [ -n "$expected_mac" ]; then
        local mac_vrrp
        mac_vrrp=$(grep -F "proto VRRP (112)" "$file" |
                   grep -Fc "$expected_mac > 01:00:5e:00:00:12, ethertype IPv4" || true)
        if [ "$mac_vrrp" -ne "$vrrp" ]; then
            fail "capture $file VRRP source MAC mismatch: vrrp=$vrrp expected_mac=$mac_vrrp"
        fi
    fi
}

check_no_physical_garp() {
    local file="$1"
    local mac
    for mac in "$MAC_A" "$MAC_B"; do
        if grep -F -- "$mac > ff:ff:ff:ff:ff:ff" "$file" 2>/dev/null |
           grep -Fq "Request who-has $VIP_ADDR tell $VIP_ADDR"; then
            fail "physical MAC $mac sent GARP for VIP in $file"
        fi
    done
}

check_no_physical_arp_reply() {
    local file="$1"
    local mac
    for mac in "$MAC_A" "$MAC_B"; do
        if grep -F -- "Reply $VIP_ADDR is-at $mac" "$file" 2>/dev/null |
           grep -Fq .; then
            fail "physical MAC $mac answered ARP for VIP in $file"
        fi
    done
}

check_client_arp_reply() {
    local label="$1"
    local expected_mac="$2"
    local file="$WORK/arp-${label}.txt"
    ip netns exec "$NS_C" tcpdump -n -e -l -i "$IF_C" 'arp' \
        > "$file" 2>&1 &
    local cap_pid=$!
    sleep 0.2
    ip netns exec "$NS_C" ip neigh flush dev "$IF_C"
    ip netns exec "$NS_C" ping -c 1 -W 1 "$VIP_ADDR" >/dev/null 2>&1 || true
    sleep 0.3
    kill "$cap_pid" 2>/dev/null || true
    wait "$cap_pid" 2>/dev/null || true
    if ! grep -Fq "Reply $VIP_ADDR is-at $expected_mac" "$file"; then
        fail "ARP reply for VIP from $expected_mac not captured ($label)"
    fi
    local wrong
    wrong=$(grep -F "Reply $VIP_ADDR is-at" "$file" |
            grep -Fv "is-at $expected_mac" || true)
    if [ -n "$wrong" ]; then
        fail "unexpected ARP reply for VIP ($label): $wrong"
    fi
}

check_no_hairpin() {
    local file="$WORK/hairpin-b.txt"
    ip netns exec "$NS_B" tcpdump -n -e -l -i "$IF_B" \
        "icmp and host $VIP_ADDR and host 192.0.2.250" > "$file" 2>&1 &
    local cap_pid=$!
    sleep 0.2
    if ! ip netns exec "$NS_C" ping -c 1 -W 1 "$VIP_ADDR" >/dev/null 2>&1; then
        kill "$cap_pid" 2>/dev/null || true
        wait "$cap_pid" 2>/dev/null || true
        fail "client ping through VIP failed during hairpin check"
    fi
    sleep 0.3
    kill "$cap_pid" 2>/dev/null || true
    wait "$cap_pid" 2>/dev/null || true
    if grep -Fq "ICMP echo" "$file"; then
        fail "backup saw client VIP traffic (hairpin)"
    fi
}

ip netns add "$NS_A"
ip netns add "$NS_B"
ip netns add "$NS_C"
ip link add "$BR" type bridge
ip link set "$BR" up
ip link add "$IF_A" type veth peer name tv-pa
ip link add "$IF_B" type veth peer name tv-pb
ip link add "$IF_C" type veth peer name tv-pc
for port in tv-pa tv-pb tv-pc; do
    ip link set "$port" master "$BR"
    ip link set "$port" up
done
ip link set "$IF_A" netns "$NS_A"
ip link set "$IF_B" netns "$NS_B"
ip link set "$IF_C" netns "$NS_C"
ip netns exec "$NS_A" ip link set lo up
ip netns exec "$NS_B" ip link set lo up
ip netns exec "$NS_C" ip link set lo up
ip netns exec "$NS_A" ip link set "$IF_A" up
ip netns exec "$NS_B" ip link set "$IF_B" up
ip netns exec "$NS_C" ip link set "$IF_C" up
ip netns exec "$NS_A" ip addr add 192.0.2.251/24 dev "$IF_A"
ip netns exec "$NS_B" ip addr add 192.0.2.252/24 dev "$IF_B"
ip netns exec "$NS_C" ip addr add 192.0.2.250/24 dev "$IF_C"

MAC_A=$(ip netns exec "$NS_A" ip -o link show dev "$IF_A" |
        sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p')
MAC_B=$(ip netns exec "$NS_B" ip -o link show dev "$IF_B" |
        sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p')
MAC_C=$(ip netns exec "$NS_C" ip -o link show dev "$IF_C" |
        sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p')
[ -n "$MAC_A" ] || fail "could not read MAC of $IF_A"
[ -n "$MAC_B" ] || fail "could not read MAC of $IF_B"
[ -n "$MAC_C" ] || fail "could not read MAC of $IF_C"

rm -rf "$WORK"
mkdir -p "$WORK"

cat > "$WORK/notify-a.sh" <<EOF
#!/bin/sh
if ip -4 addr show 2>/dev/null | grep -Fq "inet $VIP_ADDR/"; then
    vip=yes
else
    vip=no
fi
printf '%s vip=%s\n' "\$1" "\$vip" >> "$WORK/notify-a.log"
EOF
chmod +x "$WORK/notify-a.sh"

cat > "$WORK/notify-b.sh" <<EOF
#!/bin/sh
if ip -4 addr show 2>/dev/null | grep -Fq "inet $VIP_ADDR/"; then
    vip=yes
else
    vip=no
fi
printf '%s vip=%s\n' "\$1" "\$vip" >> "$WORK/notify-b.log"
EOF
chmod +x "$WORK/notify-b.sh"

cat > "$WORK/a.conf" <<EOF
interface $IF_A
vrid $VRID
priority 200
advert_int 1
preempt 1
vip $VIP
notify $WORK/notify-a.sh
EOF

cat > "$WORK/b.conf" <<EOF
interface $IF_B
vrid $VRID
priority 100
advert_int 1
preempt 1
vip $VIP
notify $WORK/notify-b.sh
EOF

cat > "$WORK/bad.conf" <<EOF
interface $IF_A
vrid $VRID
priority 254
advert_int 1
preempt 1
vip $VIP
notify $WORK/does-not-exist.sh
EOF

echo "== starting captures and daemons"
ip netns exec "$NS_A" tcpdump -n -e -vvv -l -i "$IF_A" \
    'arp or ip proto 112' > "$WORK/cap-a.txt" 2>&1 &
CAP_A=$!
ip netns exec "$NS_B" tcpdump -n -e -vvv -l -i "$IF_B" \
    'arp or ip proto 112' > "$WORK/cap-b.txt" 2>&1 &
CAP_B=$!
sleep 0.3

ip netns exec "$NS_A" "$BIN" -f -c "$WORK/a.conf" \
    > "$WORK/daemon-a.log" 2>&1 &
PID_A=$!
ip netns exec "$NS_B" "$BIN" -f -c "$WORK/b.conf" \
    > "$WORK/daemon-b.log" 2>&1 &
PID_B=$!

echo "== election: primary becomes MASTER, backup stays BACKUP"
wait_until 6 "primary virtual-MAC VIP" has_vmac_vip "$NS_A" "$IF_A" "$VIP_ADDR"
if has_vip_on "$NS_A" "$IF_A" "$VIP_ADDR"; then
    fail "VIP was added to the physical parent $IF_A"
fi
if has_vip_on "$NS_B" "$IF_B" "$VIP_ADDR"; then
    fail "backup unexpectedly owns VIP on physical interface"
fi
if has_vip_any "$NS_B" "$VIP_ADDR"; then
    fail "backup unexpectedly owns VIP during election"
fi
VIF_A=$(vif_of "$NS_A" "$IF_A")
[ -n "$VIF_A" ] || fail "primary has no virtual-MAC interface"
VIF_A_MAC=$(ip netns exec "$NS_A" ip -o link show dev "$VIF_A" |
            sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p')
[ "$VIF_A_MAC" = "$VMAC" ] || fail "virtual interface MAC is $VIF_A_MAC, expected $VMAC"
VIF_B=$(vif_of "$NS_B" "$IF_B")
[ -n "$VIF_B" ] || fail "backup has no virtual-MAC interface"
if has_vip_on "$NS_B" "$VIF_B" "$VIP_ADDR"; then
    fail "backup virtual interface unexpectedly owns VIP"
fi
wait_until 3 "ping VIP from backup" check_ping "$NS_B"
wait_until 2 "primary MASTER notify" last_line_is "$WORK/notify-a.log" "MASTER vip=yes"
wait_until 2 "backup initial notify" last_line_is "$WORK/notify-b.log" "BACKUP vip=no"
wait_until 3 "primary advert captured" file_has "prio 200, intvl 100cs" "$WORK/cap-b.txt"
wait_until 3 "primary GARP captured" garp_count_at_least "$WORK/cap-b.txt" "$VMAC" 3
if ! file_has "ttl 255" "$WORK/cap-b.txt" ||
   ! file_has "192.0.2.251 > 224.0.0.18" "$WORK/cap-b.txt" ||
   ! file_has "addrs: 192.0.2.254" "$WORK/cap-b.txt"; then
    fail "primary advert capture fields missing"
fi
if ! file_has "$VMAC > 01:00:5e:00:00:12, ethertype IPv4" "$WORK/cap-b.txt"; then
    fail "primary VRRP advert source MAC is not the virtual MAC"
fi

echo "== shared-vMAC client ARP, neighbor and no backup hairpin"
ip netns exec "$NS_C" ip neigh flush dev "$IF_C"
wait_until 3 "client ping VIP" check_ping "$NS_C"
wait_until 3 "client VIP neighbor is virtual MAC" client_neigh_is_vmac
check_client_arp_reply "vmac-primary" "$VMAC"
if ! client_neigh_is_vmac; then
    fail "client VIP neighbor changed away from virtual MAC"
fi
NEIGH_INITIAL=$(ip netns exec "$NS_C" ip neigh show "$VIP_ADDR")
check_no_hairpin

echo "== abrupt primary outage: backup takes over within master-down interval"
fail_start=$(now_ms)
kill -KILL "$PID_A"
set +e
wait "$PID_A" 2>/dev/null
set -e
PID_A=""
wait_until 6 "backup takeover virtual-MAC VIP" \
    has_vmac_vip "$NS_B" "$IF_B" "$VIP_ADDR"
takeover_ms=$(( $(now_ms) - fail_start ))
if [ "$takeover_ms" -gt 5000 ]; then
    fail "backup takeover took ${takeover_ms} ms (expected < 5000 ms)"
fi
if ! has_vip_any "$NS_A" "$VIP_ADDR"; then
    fail "kill -9 should leave stale VIP on primary virtual interface"
fi
# Add a stale entry for the same IP with a different prefix on the parent;
# restart must remove stale VIP state from both interfaces.
ip netns exec "$NS_A" ip addr add "$VIP_ADDR/16" dev "$IF_A"
wait_until 2 "backup MASTER notify" last_line_is "$WORK/notify-b.log" "MASTER vip=yes"
wait_until 3 "backup advert captured" file_has "prio 100, intvl 100cs" "$WORK/cap-a.txt"
wait_until 3 "backup advert source" file_has "192.0.2.252 > 224.0.0.18" "$WORK/cap-a.txt"
wait_until 3 "backup GARP captured" garp_count_at_least "$WORK/cap-a.txt" "$VMAC" 3
wait_until 3 "client ping through backup master" check_ping "$NS_C"
if ! client_neigh_is_vmac; then
    fail "client VIP neighbor changed after takeover"
fi

echo "== primary restart: stale VIP/interface cleanup and preemption handback"
ip netns exec "$NS_A" "$BIN" -f -c "$WORK/a.conf" \
    >> "$WORK/daemon-a.log" 2>&1 &
PID_A=$!
wait_until 2 "stale cleanup notify" last_line_is "$WORK/notify-a.log" "BACKUP vip=no"
if has_vip_any "$NS_A" "$VIP_ADDR"; then
    fail "stale VIP/IPv4 address was not cleaned up on restart"
fi
wait_until 6 "primary handback virtual-MAC VIP" \
    has_vmac_vip "$NS_A" "$IF_A" "$VIP_ADDR"
wait_until 2 "backup VIP release" no_vip_any "$NS_B" "$VIP_ADDR"
wait_until 2 "primary handback notify" last_line_is "$WORK/notify-a.log" "MASTER vip=yes"
wait_until 2 "backup handback notify" last_line_is "$WORK/notify-b.log" "BACKUP vip=yes"
wait_until 3 "handback GARP captured" garp_count_at_least "$WORK/cap-b.txt" "$VMAC" 6
wait_until 3 "client ping after handback" check_ping "$NS_C"
if ! client_neigh_is_vmac; then
    fail "client VIP neighbor changed after handback"
fi
check_no_hairpin
NEIGH_AFTER_HANDBACK=$(ip netns exec "$NS_C" ip neigh show "$VIP_ADDR")
if [ "$(awk '{for (i=1;i<=NF;i++) if ($i=="lladdr") print $(i+1)}' <<<"$NEIGH_INITIAL")" != \
     "$(awk '{for (i=1;i<=NF;i++) if ($i=="lladdr") print $(i+1)}' <<<"$NEIGH_AFTER_HANDBACK")" ]; then
    fail "client neighbor lladdr changed across handback"
fi

echo "== graceful primary shutdown: priority-0 advert and prompt takeover"
shutdown_start=$(now_ms)
stop_graceful "$PID_A" "primary graceful shutdown"
PID_A=""
wait_until 3 "backup takeover after priority 0" \
    has_vmac_vip "$NS_B" "$IF_B" "$VIP_ADDR"
priority0_ms=$(( $(now_ms) - shutdown_start ))
if [ "$priority0_ms" -gt 2000 ]; then
    fail "priority-0 takeover took ${priority0_ms} ms (expected < 2000 ms)"
fi
if has_vip_any "$NS_A" "$VIP_ADDR"; then
    fail "primary still owns VIP after graceful shutdown"
fi
if [ -n "$(vif_of "$NS_A" "$IF_A")" ]; then
    fail "primary virtual interface left behind after graceful shutdown"
fi
wait_until 2 "primary shutdown notify" last_line_is "$WORK/notify-a.log" "BACKUP vip=yes"
wait_until 3 "priority-0 advert captured" file_has "prio 0, intvl 100cs" "$WORK/cap-b.txt"
wait_until 2 "backup notify after priority 0" last_line_is "$WORK/notify-b.log" "MASTER vip=yes"
wait_until 3 "backup GARP after priority 0" garp_count_at_least "$WORK/cap-a.txt" "$VMAC" 6
wait_until 3 "client ping after priority-0 takeover" check_ping "$NS_C"
if ! client_neigh_is_vmac; then
    fail "client VIP neighbor changed after priority-0 takeover"
fi

echo "== failing notify hook is logged but does not stop MASTER"
stop_graceful "$PID_B" "backup graceful shutdown"
PID_B=""
if has_vip_any "$NS_B" "$VIP_ADDR"; then
    fail "backup still owns VIP after graceful shutdown"
fi
if [ -n "$(vif_of "$NS_B" "$IF_B")" ]; then
    fail "backup virtual interface left behind after graceful shutdown"
fi
wait_until 2 "backup shutdown notify" last_line_is "$WORK/notify-b.log" "BACKUP vip=yes"

ip netns exec "$NS_A" "$BIN" -f -c "$WORK/bad.conf" \
    > "$WORK/daemon-bad.log" 2>&1 &
PID_A=$!
wait_until 5 "MASTER despite notify failure" \
    has_vmac_vip "$NS_A" "$IF_A" "$VIP_ADDR"
if ! kill -0 "$PID_A" 2>/dev/null; then
    fail "daemon exited after notify hook failure"
fi
wait_until 2 "notify failure logged" file_has "notify MASTER exited with status 127" \
    "$WORK/daemon-bad.log"
stop_graceful "$PID_A" "bad-notify instance shutdown"
PID_A=""
wait_until 2 "bad-notify VIP removal" no_vip_any "$NS_A" "$VIP_ADDR"

echo "== hung notify hook is killed after timeout and does not block shutdown"
HANG_VIP="$VIP_ADDR/16"
cat > "$WORK/notify-hang.sh" <<'EOF'
#!/bin/sh
if [ "$1" = MASTER ]; then
    exec sleep 30
fi
exit 0
EOF
chmod +x "$WORK/notify-hang.sh"

cat > "$WORK/hang.conf" <<EOF
interface $IF_A
vrid $VRID
priority 254
advert_int 1
preempt 1
vip $HANG_VIP
notify $WORK/notify-hang.sh
EOF

ip netns exec "$NS_A" "$BIN" -f -c "$WORK/hang.conf" \
    > "$WORK/daemon-hang.log" 2>&1 &
PID_A=$!
wait_until 5 "hung-notify instance MASTER VIP" \
    has_vmac_vip "$NS_A" "$IF_A" "$VIP_ADDR"
if ip netns exec "$NS_A" ip route show | grep -Fq "192.0.0.0/16"; then
    fail "noprefixroute should prevent an automatic /16 route"
fi
wait_until 1 "initial advert before hung notify completes" \
    file_has "prio 254, intvl 100cs" "$WORK/cap-b.txt"
terminate_start=$(now_ms)
stop_graceful "$PID_A" "hung-notify instance shutdown"
PID_A=""
hang_shutdown_ms=$(( $(now_ms) - terminate_start ))
if [ "$hang_shutdown_ms" -gt 2800 ]; then
    fail "hung notify delayed shutdown ${hang_shutdown_ms} ms (expected < 2800 ms)"
fi
if has_vip_any "$NS_A" "$VIP_ADDR"; then
    fail "VIP still present after hung-notify shutdown"
fi
wait_until 2 "hung notify timeout logged" \
    file_has "notify MASTER timed out after 2000 ms" "$WORK/daemon-hang.log"

kill "$CAP_A" "$CAP_B" 2>/dev/null || true
set +e
wait "$CAP_A" 2>/dev/null
wait "$CAP_B" 2>/dev/null
set -e
CAP_A=""
CAP_B=""

echo "== final vMAC assertions"
validate_capture "$WORK/cap-a.txt" "$VMAC"
validate_capture "$WORK/cap-b.txt" "$VMAC"
check_no_physical_garp "$WORK/cap-a.txt"
check_no_physical_garp "$WORK/cap-b.txt"
check_no_physical_arp_reply "$WORK/cap-a.txt"
check_no_physical_arp_reply "$WORK/cap-b.txt"
if ! client_neigh_is_vmac; then
    fail "client neighbor did not remain on virtual MAC through handback"
fi

expect_file_content "$WORK/notify-a.log" "primary notify sequence" \
    $'BACKUP vip=no\nMASTER vip=yes\nBACKUP vip=no\nMASTER vip=yes\nBACKUP vip=yes'
expect_file_content "$WORK/notify-b.log" "backup notify sequence" \
    $'BACKUP vip=no\nMASTER vip=yes\nBACKUP vip=yes\nMASTER vip=yes\nBACKUP vip=yes'

echo "== legacy vmac=0 fallback"
cat > "$WORK/a-legacy.conf" <<EOF
interface $IF_A
vrid $VRID
priority 200
advert_int 1
preempt 1
vmac 0
vip $VIP
EOF
cat > "$WORK/b-legacy.conf" <<EOF
interface $IF_B
vrid $VRID
priority 100
advert_int 1
preempt 1
vmac 0
vip $VIP
EOF
ip netns exec "$NS_A" tcpdump -n -e -vvv -l -i "$IF_A" \
    'arp or ip proto 112' > "$WORK/legacy-cap-a.txt" 2>&1 &
CAP_LEGACY_A=$!
ip netns exec "$NS_B" tcpdump -n -e -vvv -l -i "$IF_B" \
    'arp or ip proto 112' > "$WORK/legacy-cap-b.txt" 2>&1 &
CAP_LEGACY_B=$!
sleep 0.3
ip netns exec "$NS_A" "$BIN" -f -c "$WORK/a-legacy.conf" \
    > "$WORK/daemon-a-legacy.log" 2>&1 &
PID_A=$!
ip netns exec "$NS_B" "$BIN" -f -c "$WORK/b-legacy.conf" \
    > "$WORK/daemon-b-legacy.log" 2>&1 &
PID_B=$!
wait_until 6 "legacy primary VIP on parent" \
    has_vip_on "$NS_A" "$IF_A" "$VIP_ADDR"
if [ -n "$(vif_of "$NS_A" "$IF_A")" ] || [ -n "$(vif_of "$NS_B" "$IF_B")" ]; then
    fail "legacy vmac=0 created a virtual-MAC interface"
fi
wait_until 3 "legacy primary advert captured" \
    file_has "$MAC_A > 01:00:5e:00:00:12, ethertype IPv4" "$WORK/legacy-cap-b.txt"
wait_until 3 "legacy primary GARP captured" \
    garp_count_at_least "$WORK/legacy-cap-b.txt" "$MAC_A" 3
ip netns exec "$NS_C" ip neigh flush dev "$IF_C"
wait_until 3 "legacy client ping VIP" check_ping "$NS_C"
check_client_arp_reply "legacy-primary" "$MAC_A"
if ! client_neigh_is_mac "$MAC_A"; then
    fail "legacy client did not resolve VIP to the physical MAC"
fi
stop_graceful "$PID_A" "legacy primary graceful shutdown"
PID_A=""
wait_until 3 "legacy backup takeover VIP" \
    has_vip_on "$NS_B" "$IF_B" "$VIP_ADDR"
if has_vip_any "$NS_A" "$VIP_ADDR"; then
    fail "legacy primary still owns VIP after graceful shutdown"
fi
wait_until 3 "legacy backup advert captured" \
    file_has "$MAC_B > 01:00:5e:00:00:12, ethertype IPv4" "$WORK/legacy-cap-a.txt"
wait_until 3 "legacy backup GARP captured" \
    garp_count_at_least "$WORK/legacy-cap-a.txt" "$MAC_B" 3
stop_graceful "$PID_B" "legacy backup graceful shutdown"
PID_B=""
if has_vip_any "$NS_A" "$VIP_ADDR" || has_vip_any "$NS_B" "$VIP_ADDR"; then
    fail "legacy VIP still present after daemons stopped"
fi
kill "$CAP_LEGACY_A" "$CAP_LEGACY_B" 2>/dev/null || true
set +e
wait "$CAP_LEGACY_A" 2>/dev/null
wait "$CAP_LEGACY_B" 2>/dev/null
set -e
CAP_LEGACY_A=""
CAP_LEGACY_B=""
validate_capture "$WORK/legacy-cap-a.txt"
validate_capture "$WORK/legacy-cap-b.txt"

echo "integration tests passed (abrupt takeover ${takeover_ms} ms, priority-0 takeover ${priority0_ms} ms)"
