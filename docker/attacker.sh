#!/bin/sh
set -eu

proxy() {
    smp attacker --host 0.0.0.0 --target-host bob --target-port 9000 "$@" &
}

run() {
    echo "[attacker] ==============================================================="
    echo "[attacker] man-in-the-middle proxies in front of bob:9000"
    echo "[attacker]   :9101 passive  (read only)"
    echo "[attacker]   :9102 tamper   (flip one ciphertext bit)"
    echo "[attacker]   :9103 forge    (flip one bit and fix the hash or tag without keys)"
    echo "[attacker]   :9104 replay   (forward every message twice)"
    echo "[attacker]   :9105 record   (record everything, then try a leaked key)"
    echo "[attacker] ==============================================================="
    proxy --mode passive --listen-port 9101
    proxy --mode tamper --listen-port 9102
    proxy --mode tamper --recompute-hash --listen-port 9103
    proxy --mode replay --listen-port 9104
    proxy --mode record --listen-port 9105 --leak-dir /leak
    wait
}

run 2>&1 | python -m smp.logtee attacker /logs
