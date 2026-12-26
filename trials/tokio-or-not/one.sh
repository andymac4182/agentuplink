#!/bin/bash
# one.sh LANE LOAD: one lane with one load for four seconds, and its system calls a call.
here=$(dirname "$0"); certs=${CERTS:-/home/claude/certs}
name=${1%%=*}; binary=$here/target/release/tokio-or-not; [[ $1 == *=* ]] && binary=${1#*=}
exec 3< <(exec taskset -c 0,1 "$binary" "$name" 2 "$certs")
relay=$!; read -r a b <&3
taskset -c 2,3 "$here/target/release/load" "$a" "$b" $relay "$certs" 3 8 any "$2" > /tmp/one.$$ & load=$!
sleep 1.6; python3 "$here/syscalls.py" 0.5 $relay 1 > /tmp/sys.$$
wait $load; python3 - "$1" /tmp/one.$$ /tmp/sys.$$ <<'P'
import json, re, sys
row = json.loads(open(sys.argv[2]).readline()); rate = row["calls_s"]
line = re.sub(r"[0-9]+\.[0-9]+", lambda it: f"{float(it[0]) / rate:.2f}", open(sys.argv[3]).read().strip())
print(f"{sys.argv[1].split('/')[0]:16} {row['load']:22} {rate:>8.0f} calls/s | {line}")
P
kill $relay; rm -f /tmp/one.$$ /tmp/sys.$$
