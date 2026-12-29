#!/bin/sh
# Повний прогін стенда: образ (vuln|fixed) і режим safetyMode (auto|disabled).
# Піднімає target, чекає healthy, запускає атаки (attacks.py), DOM XSS (xss.mjs)
# і поведінкові регресійні тести (behavioral.test.mjs). Сирі результати — ../reports/live/<tag>-<mode>/
# Використання: sh run_all.sh vuln auto   |   sh run_all.sh fixed disabled
set -eu
TAG=${1:?vuln|fixed}
MODE=${2:?auto|disabled}
cd "$(dirname "$0")"
export TARGET_IMAGE=juice-shop:v20.5.0-$TAG
FILES="-f docker-compose.yml"
[ "$MODE" = disabled ] && FILES="$FILES -f docker-compose.disabled.yml"
OUT=/reports/live/$TAG-$MODE
HOSTOUT=../reports/live/$TAG-$MODE
mkdir -p "$HOSTOUT"
docker compose $FILES up -d --force-recreate target
until [ "$(docker inspect -f '{{.State.Health.Status}}' rgr-v7-target-1)" = healthy ]; do sleep 3; done
docker compose $FILES exec -T tester python3 /tests/attacks.py "$OUT" | tee "$HOSTOUT/attacks-summary.txt"
docker compose $FILES exec -T tester sh -c "cd /tests && node xss.mjs $OUT" | tee -a "$HOSTOUT/attacks-summary.txt"
docker compose $FILES exec -T tester sh -c "cd /tests && TARGET=http://target:3000 node --test behavioral.test.mjs" > "$HOSTOUT/behavioral.txt" 2>&1 || true
grep -E "^ℹ (pass|fail) " "$HOSTOUT/behavioral.txt" | tee -a "$HOSTOUT/attacks-summary.txt"
