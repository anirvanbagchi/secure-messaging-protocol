#!/bin/sh
set -eu

run() {
    echo "[bob] ===================================================================="
    echo "[bob] receiver starting; every connection = one handshake + messages"
    echo "[bob] look for: ACCEPTED (delivered) and REJECTED <Error> (blocked)"
    echo "[bob] ===================================================================="
    smp bob --host 0.0.0.0 --port 9000 --keys-dir /keys
}

run 2>&1 | python -m smp.logtee bob /logs
