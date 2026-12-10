#!/bin/bash
# Try several ways of putting an adapter into monitor mode and report how many
# frames the driver delivers with each. Receive-only; nothing is transmitted.
# Stop dede-sensor first.   Usage: sudo tools/monitor_probe.sh [iface] [freq_mhz]

IFACE="${1:-wlan0}"
FREQ="${2:-2412}"
MON="ddprobe0"
SECS=4

if [ "$(id -u)" -ne 0 ]; then echo "run with sudo"; exit 1; fi
PHY="phy$(iw dev "$IFACE" info 2>/dev/null | awk '/wiphy/{print $2}')"
if [ "$PHY" = "phy" ]; then echo "no such wireless interface: $IFACE"; exit 1; fi

rx() { cat "/sys/class/net/$1/statistics/rx_packets" 2>/dev/null || echo 0; }

measure() { # label, iface
    local before after
    before=$(rx "$2"); sleep "$SECS"; after=$(rx "$2")
    printf '%-46s %6d frames in %ss\n' "$1" "$((after - before))" "$SECS"
}

fresh_monitor() { # reset the interface to plain monitor mode on FREQ
    ip link set "$IFACE" down
    iw dev "$IFACE" set type monitor
    ip link set "$IFACE" up
    iw dev "$IFACE" set freq "$FREQ"
}

echo "adapter $IFACE on $PHY, $FREQ MHz, kernel $(uname -r)"
nmcli device set "$IFACE" managed no 2>/dev/null

otherbss_monitor() { # the sensor's exact setup sequence
    ip link set "$IFACE" down
    iw dev "$IFACE" set type monitor
    iw dev "$IFACE" set monitor otherbss || echo "   (set monitor otherbss FAILED)"
    ip link set "$IFACE" up
}

hop_test() { # label, dwell seconds, freqs...
    local label="$1" dwell="$2"; shift 2
    local before i=0 n=$(awk "BEGIN{print int($SECS / $dwell)}")
    before=$(rx "$IFACE")
    while [ "$i" -lt "$n" ]; do
        for f in "$@"; do iw dev "$IFACE" set freq "$f"; sleep "$dwell"; i=$((i + 1)); done
    done
    printf '%-46s %6d frames in ~%ss\n' "$label" "$(($(rx "$IFACE") - before))" "$SECS"
}

if [ "${3:-}" = "hop" ]; then
    otherbss_monitor
    iw dev "$IFACE" set freq "$FREQ"
    measure "H. otherbss from managed, fixed channel" "$IFACE"
    hop_test "I. otherbss, re-tune same freq every 250ms" 0.25 "$FREQ"
    hop_test "J. otherbss, hop 1/6/11 every 250ms" 0.25 2412 2437 2462
    hop_test "K. otherbss, hop 1/6/11 every 1s" 1 2412 2437 2462
    otherbss_monitor
    iw dev "$IFACE" set channel 1
    measure "L. otherbss, 'set channel' instead of freq" "$IFACE"
    for c in 6 11 1; do iw dev "$IFACE" set channel "$c"; sleep 0.25; done
    measure "M. after hopping with 'set channel', back on 1" "$IFACE"
    ip link set "$IFACE" down; iw dev "$IFACE" set type managed; ip link set "$IFACE" up
    nmcli device set "$IFACE" managed yes 2>/dev/null
    echo "done; $IFACE returned to NetworkManager"
    exit 0
fi

fresh_monitor
measure "A. type monitor, set freq" "$IFACE"

( timeout "$SECS" tcpdump -i "$IFACE" -w /dev/null 2>/dev/null & )
measure "B. A + tcpdump attached (promiscuous)" "$IFACE"

iw dev "$IFACE" set freq "$FREQ" HT20 2>/dev/null
measure "C. set freq with HT20 width" "$IFACE"

fresh_monitor
before=$(rx "$IFACE")
for _ in $(seq 1 $((SECS * 4))); do iw dev "$IFACE" set freq "$FREQ"; sleep 0.25; done
printf '%-46s %6d frames in %ss\n' "D. re-tuning to the same freq every 250ms" "$(($(rx "$IFACE") - before))" "$SECS"

for flags in "otherbss" "control otherbss" "fcsfail otherbss" "active"; do
    ip link set "$IFACE" down
    if iw dev "$IFACE" set monitor $flags 2>/dev/null; then
        ip link set "$IFACE" up
        iw dev "$IFACE" set freq "$FREQ"
        measure "E. monitor flags: $flags" "$IFACE"
    else
        printf '%-46s %s\n' "E. monitor flags: $flags" "not supported"
    fi
done

# Separate monitor interface, original interface down
ip link set "$IFACE" down
iw dev "$IFACE" set type managed
if iw phy "$PHY" interface add "$MON" type monitor 2>/dev/null; then
    ip link set "$MON" up
    iw dev "$MON" set freq "$FREQ"
    measure "F. separate monitor vif, $IFACE down" "$MON"

    ip link set "$IFACE" up
    measure "G. separate monitor vif, $IFACE up (idle)" "$MON"
    iw dev "$MON" del
else
    printf '%-46s %s\n' "F. separate monitor vif" "could not create"
fi

echo "--- kernel messages during the probe ---"
journalctl -k --no-pager --since "-90s" 2>/dev/null | grep -iE "mt79|mt76|$IFACE|$MON" | tail -8

ip link set "$IFACE" down
iw dev "$IFACE" set type managed
ip link set "$IFACE" up
nmcli device set "$IFACE" managed yes 2>/dev/null
echo "done; $IFACE returned to NetworkManager"
