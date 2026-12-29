#!/usr/bin/env bash
set -euo pipefail
# A disposable loopback-only Nextcloud with SQLite. Never mount user data.
name="cf-nextcloud-fixture-$$"
cleanup() { docker rm -f -v "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker run -d --name "$name" -p 127.0.0.1:18085:80 \
  -e SQLITE_DATABASE=nextcloud -e NEXTCLOUD_ADMIN_USER=fixture \
  -e NEXTCLOUD_ADMIN_PASSWORD='Fixture-test-only-12345!' \
  -e NEXTCLOUD_TRUSTED_DOMAINS='cloud.example.com origin.fixture.test 127.0.0.1' \
  -e OVERWRITEHOST=cloud.example.com -e OVERWRITEPROTOCOL=https \
  nextcloud:35.0.4-apache >/dev/null
for i in $(seq 1 100); do
  if curl -fsS http://127.0.0.1:18085/status.php | grep -q '"installed":true'; then break; fi
  sleep 3
done
curl -fsS http://127.0.0.1:18085/status.php | grep -q '"installed":true'
instance="$(docker exec -u www-data "$name" php occ config:system:get instanceid)"
NEXTCLOUD_TEST_INSTANCE="$instance" node test/nextcloud/real.js
