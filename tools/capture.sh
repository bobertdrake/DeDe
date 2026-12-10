#!/bin/bash
# Record what the radio hears to a pcap, for replaying through the detectors:
#
#   sudo tools/capture.sh [SECONDS] [NAME] [IFACE]
#   dede-replay captures/NAME.pcap
#
# Run it WHILE the sensor is running (ideally with --lock MHZ, so the channel
# is known): it listens on the interface the sensor already set up and checked,
# and changes nothing. Replaying the file separates "the radio did not hear it"
# from "the detector missed it".
#
# Receive-only. Management frames only: no data payloads are recorded.
set -u
SECS="${1:-30}"
NAME="${2:-capture-$(date +%Y%m%d-%H%M%S)}"
IFACE="${3:-}"

if [ "$(id -u)" -ne 0 ]; then echo "run with sudo" >&2; exit 2; fi
if [ -z "$IFACE" ]; then
    IFACE=$(iw dev | awk '$1=="Interface"{i=$2} $1=="type"&&$2=="monitor"{print i; exit}')
fi
if [ -z "$IFACE" ]; then
    echo "no monitor-mode interface found; start the sensor first" >&2; exit 2
fi

DIR="$(cd "$(dirname "$0")/.." && pwd)/captures"
OUT="$DIR/$NAME.pcap"
mkdir -p "$DIR"
echo "recording management frames on $IFACE for ${SECS}s ($(iw dev "$IFACE" info | awk '/channel/{print "channel", $2, $3, $4}'))"
timeout "$SECS" tcpdump -i "$IFACE" -s 0 -w "$OUT" 'type mgt' 2>&1 | grep -E "captured|dropped"
[ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER": "$DIR"
echo "wrote $OUT"
