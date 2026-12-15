#!/bin/sh
set -eu

banner() {
    echo ""
    echo "[demo] ##################################################################"
    echo "[demo] ## $1"
    echo "[demo] ##################################################################"
}

expect() {
    echo "[demo] route:  $1"
    echo "[demo] expect: $2"
}

stage() {
    host=$1
    port=$2
    label=$3
    smp alice --host "$host" --port "$port" --keys-dir /keys \
        -m "[$label] hello bob" \
        -m "[$label] transfer 10 coins to carol"
    sleep "${SMP_STAGE_PAUSE:-3}"
}

run() {
    sleep "${SMP_START_DELAY:-3}"

    banner "STAGE 1/4  NORMAL EXCHANGE"
    expect "alice -> bob:9000 (no attacker)" "bob ACCEPTED seq=1 and seq=2"
    stage bob 9000 "stage 1 normal"

    banner "STAGE 2/4  PASSIVE EAVESDROPPER"
    expect "alice -> attacker:9101 -> bob:9000" "bob ACCEPTED both; attacker log shows only ciphertext"
    stage attacker 9101 "stage 2 passive"

    banner "STAGE 3a/4 TAMPER: FLIP ONE CIPHERTEXT BIT"
    expect "alice -> attacker:9102 -> bob:9000" "bob REJECTED HashMismatchError for both messages"
    stage attacker 9102 "stage 3a tamper"

    banner "STAGE 3b/4 TAMPER: FLIP ONE BIT AND RECOMPUTE THE HASH"
    expect "alice -> attacker:9103 -> bob:9000" "bob REJECTED BadSignatureError for both messages"
    stage attacker 9103 "stage 3b tamper"

    banner "STAGE 4/4  REPLAY"
    expect "alice -> attacker:9104 -> bob:9000" "bob ACCEPTED seq=1, REJECTED ReplayError, ACCEPTED seq=2, REJECTED ReplayError"
    stage attacker 9104 "stage 4 replay"

    banner "DEMO COMPLETE"
    echo "[demo] check the bob and attacker logs (or the viewer page) for the matching ACCEPTED / REJECTED lines"
    echo "[demo] containers stay up idle; redeploy to run the demo again with fresh keys"
}

run 2>&1 | python -m smp.logtee alice /logs
exec sleep infinity
