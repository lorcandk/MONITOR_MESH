#!/bin/bash

cd ~/MONITOR_MESH || exit 1

watch -n 1 '
f=monitor_mesh_pi-zero.csv

tail -n 15 "$f" |
awk -F, '"'"'
BEGIN {
    printf "%-8s %4s %-4s %4s %-4s %-4s | %-4s %4s | %-4s %4s | %-4s %4s\n",
           "Time","Sig","WiFi","Lat","IPv4","IPv6",
           "0460","Loss","08B0","Loss","85D0","Loss"
}
NR > 1 {
    split($1,d," ")

    printf "%-8s %4s %-4s %4s %-4s %-4s | %-4s %3s%% | %-4s %3s%% | %-4s %3s%%\n",
           d[2],$5,$6,$7,$10,$11,
           $12,$13,$14,$15,$16,$17
}'"'"'
'
