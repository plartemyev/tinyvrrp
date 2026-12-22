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
IF_A="tv-va"
IF_B="tv-vb"
VIP="192.0.2.254/24"
VIP_ADDR="192.0.2.254"

PID_A=""
PID_B=""
CAP_A=""
CAP_B=""
WATCHDOG=""

cleanup() {
    set +e
    for pid in $PID_A $PID_B $CAP_A $CAP_B $WATCHDOG; do
        if [ -n "$pid" ]; then
            kill "$pid" 2>/dev/null
        fi
    done
    for pid in $PID_A $PID_B $CAP_A $CAP_B $WATCHDOG; do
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

has_vip() {
    local output
    output=$(ip netns exec "$1" ip -4 addr show dev "$2") || return 1
    grep -Fq "inet $3" <<<"$output"
}

no_vip() {
    ! has_vip "$@"
}

check_ping() {
    ip netns exec "$1" ping -c 1 -W 1 "$VIP_ADDR" >/dev/null 2>&1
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
}

ip netns add "$NS_A"
ip netns add "$NS_B"
ip link add "$IF_A" type veth peer name "$IF_B"
ip link set "$IF_A" netns "$NS_A"
ip link set "$IF_B" netns "$NS_B"
ip netns exec "$NS_A" ip link set lo up
ip netns exec "$NS_B" ip link set lo up
ip netns exec "$NS_A" ip link set "$IF_A" up
ip netns exec "$NS_B" ip link set "$IF_B" up
ip netns exec "$NS_A" ip addr add 192.0.2.251/24 dev "$IF_A"
ip netns exec "$NS_B" ip addr add 192.0.2.252/24 dev "$IF_B"

MAC_A=$(ip netns exec "$NS_A" ip -o link show dev "$IF_A" |
        sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p')
MAC_B=$(ip netns exec "$NS_B" ip -o link show dev "$IF_B" |
        sed -n 's/.*link\/ether \([0-9a-f:]*\).*/\1/p')
[ -n "$MAC_A" ] || fail "could not read MAC of $IF_A"
[ -n "$MAC_B" ] || fail "could not read MAC of $IF_B"

rm -rf "$WORK"
mkdir -p "$WORK"

cat > "$WORK/notify-a.sh" <<EOF
#!/bin/sh
if ip -4 addr show dev $IF_A 2>/dev/null | grep -Fq "inet $VIP"; then
    vip=yes
else
    vip=no
fi
printf '%s vip=%s\n' "\$1" "\$vip" >> "$WORK/notify-a.log"
EOF
chmod +x "$WORK/notify-a.sh"

cat > "$WORK/notify-b.sh" <<EOF
#!/bin/sh
if ip -4 addr show dev $IF_B 2>/dev/null | grep -Fq "inet $VIP"; then
    vip=yes
else
    vip=no
fi
printf '%s vip=%s\n' "\$1" "\$vip" >> "$WORK/notify-b.log"
EOF
chmod +x "$WORK/notify-b.sh"

cat > "$WORK/a.conf" <<EOF
interface $IF_A
vrid 254
priority 200
advert_int 1
preempt 1
vip $VIP
notify $WORK/notify-a.sh
EOF

cat > "$WORK/b.conf" <<EOF
interface $IF_B
vrid 254
priority 100
advert_int 1
preempt 1
vip $VIP
notify $WORK/notify-b.sh
EOF

cat > "$WORK/bad.conf" <<EOF
interface $IF_A
vrid 254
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
sleep 0.2

ip netns exec "$NS_A" "$BIN" -f -c "$WORK/a.conf" \
    > "$WORK/daemon-a.log" 2>&1 &
PID_A=$!
ip netns exec "$NS_B" "$BIN" -f -c "$WORK/b.conf" \
    > "$WORK/daemon-b.log" 2>&1 &
PID_B=$!

echo "== election: primary becomes MASTER, backup stays BACKUP"
wait_until 6 "primary VIP" has_vip "$NS_A" "$IF_A" "$VIP"
if has_vip "$NS_B" "$IF_B" "$VIP"; then
    fail "backup unexpectedly owns VIP during election"
fi
wait_until 3 "ping VIP from backup" check_ping "$NS_B"
wait_until 2 "primary MASTER notify" last_line_is "$WORK/notify-a.log" "MASTER vip=yes"
wait_until 2 "backup initial notify" last_line_is "$WORK/notify-b.log" "BACKUP vip=no"
wait_until 3 "primary advert captured" file_has "prio 200, intvl 100cs" "$WORK/cap-b.txt"
wait_until 3 "primary GARP captured" garp_count_at_least "$WORK/cap-b.txt" "$MAC_A" 3
if ! file_has "ttl 255" "$WORK/cap-b.txt" ||
   ! file_has "192.0.2.251 > 224.0.0.18" "$WORK/cap-b.txt" ||
   ! file_has "addrs: 192.0.2.254" "$WORK/cap-b.txt"; then
    fail "primary advert capture fields missing"
fi

echo "== abrupt primary outage: backup takes over within master-down interval"
fail_start=$(now_ms)
kill -KILL "$PID_A"
set +e
wait "$PID_A" 2>/dev/null
set -e
PID_A=""
wait_until 6 "backup takeover VIP" has_vip "$NS_B" "$IF_B" "$VIP"
takeover_ms=$(( $(now_ms) - fail_start ))
if [ "$takeover_ms" -gt 5000 ]; then
    fail "backup takeover took ${takeover_ms} ms (expected < 5000 ms)"
fi
if ! has_vip "$NS_A" "$IF_A" "$VIP"; then
    fail "kill -9 should leave stale VIP on primary interface"
fi
# Add a stale entry for the same IP with a different prefix; restart must remove both.
ip netns exec "$NS_A" ip addr add "$VIP_ADDR/16" dev "$IF_A"
wait_until 2 "backup MASTER notify" last_line_is "$WORK/notify-b.log" "MASTER vip=yes"
wait_until 3 "backup advert captured" file_has "prio 100, intvl 100cs" "$WORK/cap-a.txt"
wait_until 3 "backup advert source" file_has "192.0.2.252 > 224.0.0.18" "$WORK/cap-a.txt"
wait_until 3 "backup GARP captured" garp_count_at_least "$WORK/cap-a.txt" "$MAC_B" 3

echo "== primary restart: stale VIP cleanup and preemption handback"
ip netns exec "$NS_A" "$BIN" -f -c "$WORK/a.conf" \
    >> "$WORK/daemon-a.log" 2>&1 &
PID_A=$!
wait_until 2 "stale VIP cleanup" no_vip "$NS_A" "$IF_A" "$VIP"
wait_until 2 "stale cleanup notify" last_line_is "$WORK/notify-a.log" "BACKUP vip=no"
wait_until 6 "primary handback VIP" has_vip "$NS_A" "$IF_A" "$VIP"
wait_until 2 "backup VIP release" no_vip "$NS_B" "$IF_B" "$VIP"
wait_until 2 "primary handback notify" last_line_is "$WORK/notify-a.log" "MASTER vip=yes"
wait_until 2 "backup handback notify" last_line_is "$WORK/notify-b.log" "BACKUP vip=yes"
wait_until 3 "handback GARP captured" garp_count_at_least "$WORK/cap-b.txt" "$MAC_A" 6

echo "== graceful primary shutdown: priority-0 advert and prompt takeover"
shutdown_start=$(now_ms)
stop_graceful "$PID_A" "primary graceful shutdown"
PID_A=""
wait_until 3 "backup takeover after priority 0" has_vip "$NS_B" "$IF_B" "$VIP"
priority0_ms=$(( $(now_ms) - shutdown_start ))
if [ "$priority0_ms" -gt 2000 ]; then
    fail "priority-0 takeover took ${priority0_ms} ms (expected < 2000 ms)"
fi
if has_vip "$NS_A" "$IF_A" "$VIP"; then
    fail "primary still owns VIP after graceful shutdown"
fi
wait_until 2 "primary shutdown notify" last_line_is "$WORK/notify-a.log" "BACKUP vip=yes"
wait_until 3 "priority-0 advert captured" file_has "prio 0, intvl 100cs" "$WORK/cap-b.txt"
wait_until 2 "backup notify after priority 0" last_line_is "$WORK/notify-b.log" "MASTER vip=yes"
wait_until 3 "backup GARP after priority 0" garp_count_at_least "$WORK/cap-a.txt" "$MAC_B" 6

echo "== failing notify hook is logged but does not stop MASTER"
stop_graceful "$PID_B" "backup graceful shutdown"
PID_B=""
if has_vip "$NS_B" "$IF_B" "$VIP"; then
    fail "backup still owns VIP after graceful shutdown"
fi
wait_until 2 "backup shutdown notify" last_line_is "$WORK/notify-b.log" "BACKUP vip=yes"

ip netns exec "$NS_A" "$BIN" -f -c "$WORK/bad.conf" \
    > "$WORK/daemon-bad.log" 2>&1 &
PID_A=$!
wait_until 5 "MASTER despite notify failure" has_vip "$NS_A" "$IF_A" "$VIP"
if ! kill -0 "$PID_A" 2>/dev/null; then
    fail "daemon exited after notify hook failure"
fi
wait_until 2 "notify failure logged" file_has "notify MASTER exited with status 127" \
    "$WORK/daemon-bad.log"
stop_graceful "$PID_A" "bad-notify instance shutdown"
PID_A=""
wait_until 2 "bad-notify VIP removal" no_vip "$NS_A" "$IF_A" "$VIP"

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
vrid 254
priority 254
advert_int 1
preempt 1
vip $HANG_VIP
notify $WORK/notify-hang.sh
EOF

ip netns exec "$NS_A" "$BIN" -f -c "$WORK/hang.conf" \
    > "$WORK/daemon-hang.log" 2>&1 &
PID_A=$!
wait_until 5 "hung-notify instance MASTER VIP" has_vip "$NS_A" "$IF_A" "$HANG_VIP"
if ip netns exec "$NS_A" ip route show dev "$IF_A" |
   grep -Fq "192.0.0.0/16"; then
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
if has_vip "$NS_A" "$IF_A" "$HANG_VIP"; then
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

echo "== final assertions"
validate_capture "$WORK/cap-a.txt"
validate_capture "$WORK/cap-b.txt"

expect_file_content "$WORK/notify-a.log" "primary notify sequence" \
    $'BACKUP vip=no\nMASTER vip=yes\nBACKUP vip=no\nMASTER vip=yes\nBACKUP vip=yes'
expect_file_content "$WORK/notify-b.log" "backup notify sequence" \
    $'BACKUP vip=no\nMASTER vip=yes\nBACKUP vip=yes\nMASTER vip=yes\nBACKUP vip=yes'

echo "integration tests passed (abrupt takeover ${takeover_ms} ms, priority-0 takeover ${priority0_ms} ms)"
