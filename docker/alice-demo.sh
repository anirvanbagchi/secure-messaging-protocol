#!/bin/sh
set -eu

python -m smp.demo \
    --keys-dir /keys \
    --logs-dir /logs \
    --requests-dir /requests \
    --leak-dir /leak \
    --bob-host bob \
    --attacker-host attacker \
    2>&1 | python -m smp.logtee alice /logs
