#!/bin/sh
set -eu

run() {
    echo "[attacker] ==============================================================="
    echo "[attacker] man-in-the-middle proxies in front of bob:9000"
    echo "[attacker]   :9101 passive  (read only)"
    echo "[attacker]   :9102 tamper   (flip one ciphertext bit)"
    echo "[attacker]   :9103 tamper   (flip one bit and recompute the hash)"
    echo "[attacker]   :9104 replay   (forward every message twice)"
    echo "[attacker] ==============================================================="
    smp attacker --mode passive --host 0.0.0.0 --listen-port 9101 --target-host bob --target-port 9000 &
    smp attacker --mode tamper --host 0.0.0.0 --listen-port 9102 --target-host bob --target-port 9000 &
    smp attacker --mode tamper --recompute-hash --host 0.0.0.0 --listen-port 9103 --target-host bob --target-port 9000 &
    smp attacker --mode replay --host 0.0.0.0 --listen-port 9104 --target-host bob --target-port 9000 &
    wait
}

run 2>&1 | python -m smp.logtee attacker /logs
