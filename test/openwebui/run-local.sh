#!/usr/bin/env bash
# Disposable loopback-only fixture. Run with the pinned Open WebUI wheel installed.
set -euo pipefail
cd "$(dirname "$0")/../.."
fixture=$(mktemp -d "${TMPDIR:-/tmp}/cf-gateway-owui.XXXXXX")
mkdir -p "$fixture/data" "$fixture/cache"
export DATA_DIR="$fixture/data" HOME="$fixture/cache" XDG_CACHE_HOME="$fixture/cache"
export WEBUI_SECRET_KEY="$(node -e 'console.log(require("node:crypto").randomBytes(48).toString("hex"))')"
export WEBUI_URL=https://chat.example.com CORS_ALLOW_ORIGIN=https://chat.example.com
export OFFLINE_MODE=true HF_HUB_OFFLINE=1 RAG_EMBEDDING_ENGINE=openai RAG_EMBEDDING_MODEL_AUTO_UPDATE=false
export ENABLE_OLLAMA_API=false ENABLE_OPENAI_API=false ENABLE_VERSION_UPDATE_CHECK=false
export WEBUI_AUTH=true ENABLE_SIGNUP=false ENABLE_BROWSER_SESSION_BINDING=true
export WEBUI_ADMIN_EMAIL=fixture@example.test WEBUI_ADMIN_PASSWORD='Fixture-test-only-12345!' WEBUI_ADMIN_NAME=Fixture
export OWUI_TEST_EMAIL="$WEBUI_ADMIN_EMAIL" OWUI_TEST_PASSWORD="$WEBUI_ADMIN_PASSWORD"
export ENABLE_MFA="${OWUI_TEST_MFA:-false}"
port="${OWUI_TEST_PORT:-18081}"
export OWUI_TEST_ORIGIN="http://127.0.0.1:$port"
if curl --silent --max-time 2 -o /dev/null "$OWUI_TEST_ORIGIN/health"; then
  echo 'Refusing to run against a pre-existing server.' >&2; exit 1
fi
"${OWUI_BIN:-open-webui}" serve --host 127.0.0.1 --port "$port" > "$fixture/server.log" 2>&1 &
app=$!
cleanup() { kill "$app" 2>/dev/null || true; wait "$app" 2>/dev/null || true; }
trap cleanup EXIT
for i in $(seq 1 60); do
  if curl -fsS --max-time 2 "$OWUI_TEST_ORIGIN/health" >/dev/null 2>&1; then break; fi
  if ! kill -0 "$app" 2>/dev/null; then echo "Fixture startup failed: $fixture/server.log" >&2; exit 1; fi
  sleep 1
done
curl -fsS --max-time 3 "$OWUI_TEST_ORIGIN/health" >/dev/null
node test/openwebui/run.js
echo "Fixture log: $fixture/server.log"
