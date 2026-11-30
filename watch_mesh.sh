#!/bin/bash

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
HOSTNAME="$(hostname)"

# Find this host's current monitor CSV symlink
FILE=$(find "$SCRIPT_DIR" -maxdepth 1 -type l \
    -name "monitor_mesh_${HOSTNAME}_*.csv" \
    | head -n 1)

if [ -z "$FILE" ]; then
    echo "No active monitor CSV found for ${HOSTNAME}"
    echo
    echo "Expected something like:"
    echo "  monitor_mesh_${HOSTNAME}_wlan0.csv"
    echo "  monitor_mesh_${HOSTNAME}_eth0.csv"
    exit 1
fi

echo "Watching: $FILE"
sleep 1

watch -n 1 "
tail -n 15 \"$FILE\" |
grep -v '^Date,' |
awk -F, '
BEGIN {
    printf \"%-8s %-5s %4s %-4s %7s %-4s %-4s | %-4s %4s | %-4s %4s | %-4s %4s\n\",
           \"Time\",\"Int\",\"Sig\",\"Link\",\"Lat(ms)\",\"IPv4\",\"IPv6\",
           \"0460\",\"Loss\",\"08B0\",\"Loss\",\"85D0\",\"Loss\"
}
{
    split(\$1,d,\" \")

    printf \"%-8s %-5s %4s %-4s %7s %-4s %-4s | %-4s %3s%% | %-4s %3s%% | %-4s %3s%%\n\",
           d[2],\$6,\$5,\$7,\$8,\$11,\$12,
           \$13,\$14,\$15,\$16,\$17,\$18
}'
"
