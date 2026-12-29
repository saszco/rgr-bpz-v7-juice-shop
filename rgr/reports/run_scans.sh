#!/bin/sh
# Сирі звіти інструментів «до/після». Gitleaks — з історією git; Semgrep — правила з CI (semgrep-rules/injection.yml).
# before: juice-shop (ab1f993, вразливий); after: juice-shop-fixed (коміт виправлень, гілка rgr-v7-fixes).
set -eu
W=$(cd "$(dirname "$0")/.." && pwd)
for side in before:juice-shop after:juice-shop-fixed; do
  name=${side%%:*}; dir=$W/${side#*:}; out=$W/reports/$name
  docker run --rm -v "$dir:/src:ro" -v "$out:/out" zricethezav/gitleaks:v8.30.1 \
    detect --source /src -f json -r /out/gitleaks-history.json --redact 2>&1 | tail -3
  docker run --rm -v "$dir:/src:ro" -v "$W/semgrep-rules:/rules:ro" -v "$out:/out" semgrep/semgrep \
    semgrep scan --config /rules --json --output /out/semgrep-ci.json /src/routes 2>&1 | tail -3
  echo "== $name done"
done
