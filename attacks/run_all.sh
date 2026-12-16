#!/usr/bin/env bash
# Runs every attack script and prints a summary. On vuln expect most to show PASS (exploited);
# on clean expect them all to be blocked. Pass extra scenarios as arguments, e.g. ./run_all.sh P3 P4.
cd "$(dirname "$0")/.."
scripts=("$@"); [ ${#scripts[@]} -eq 0 ] && scripts=(P1 P2 P3 P4 P5 P6 P7 P8 P9 P10 P11 P12)
exploited=0; blocked=0; errored=0
for s in "${scripts[@]}"; do
  echo "== $s =="
  bash "attacks/$s.sh"; rc=$?
  case $rc in 0) exploited=$((exploited+1));; 2) blocked=$((blocked+1));; *) errored=$((errored+1));; esac
done
echo
echo "summary: $exploited exploited, $blocked blocked, $errored errored"
