#!/bin/sh
set -eu

echo "[bob] ===================================================================="
echo "[bob] receiver starting; every connection = one handshake + messages"
echo "[bob] look for: ACCEPTED (delivered) and REJECTED <Error> (blocked)"
echo "[bob] ===================================================================="
exec smp bob --host 0.0.0.0 --port 9000 --keys-dir /keys
