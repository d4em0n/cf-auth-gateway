#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
export MEDIA_TEST_ORIGIN=http://127.0.0.1:18083
if curl --silent --max-time 2 -o /dev/null "$MEDIA_TEST_ORIGIN/api/server/ping"; then echo 'Refusing to use existing listener'; exit 1; fi
project="gateway-immich-fixture-$(date +%s)-$$"
compose=(docker compose --project-name "$project" --file test/media/immich-compose.yml)
trap '"${compose[@]}" down --volumes --remove-orphans' EXIT
"${compose[@]}" up -d
for i in $(seq 1 150); do
  if curl -fsS --max-time 3 "$MEDIA_TEST_ORIGIN/api/server/config" >/dev/null 2>&1; then break; fi
  sleep 2
done
curl -fsS --max-time 3 "$MEDIA_TEST_ORIGIN/api/server/config" >/dev/null
node test/media/real.js immich
