#!/bin/sh
set -eu

run() {
    echo "[keygen] ================================================================"
    echo "[keygen] generating fresh RSA-2048 identity keys for this deployment"
    echo "[keygen] ================================================================"
    rm -f /keygen/alice/*.json /keygen/bob/*.json
    smp keygen --name alice --keys-dir /keygen/alice
    smp keygen --name bob --keys-dir /keygen/bob
    cp /keygen/alice/alice.pub.json /keygen/bob/alice.pub.json
    cp /keygen/bob/bob.pub.json /keygen/alice/bob.pub.json
    echo "[keygen] alice volume: alice private key + bob public key"
    echo "[keygen] bob volume:   bob private key + alice public key"
    echo "[keygen] the attacker gets no keys at all"
    echo "[keygen] done"
}

rm -f /logs/runner.json /requests/*.json /leak/*.json
run 2>&1 | python -m smp.logtee keygen /logs
