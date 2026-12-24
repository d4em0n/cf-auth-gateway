#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${JELLYFIN_BIN:?Set JELLYFIN_BIN to the extracted official Jellyfin 12.4 binary}"
fixture=$(mktemp -d "${TMPDIR:-/tmp}/cf-gateway-jellyfin.XXXXXX")
mkdir -p "$fixture"/{data,cache,config,log,media}
export MEDIA_TEST_ORIGIN=http://127.0.0.1:18082
export JELLYFIN_MEDIA_DIR="$fixture/media"
# Stop any accidental exposure: loopback listener, no remote access or discovery.
cat > "$fixture/config/network.xml" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<NetworkConfiguration><InternalHttpPort>18082</InternalHttpPort><EnableIPv4>true</EnableIPv4><EnableIPv6>false</EnableIPv6><EnableRemoteAccess>false</EnableRemoteAccess><AutoDiscovery>false</AutoDiscovery><LocalNetworkAddresses><string>127.0.0.1</string></LocalNetworkAddresses><KnownProxies><string>127.0.0.1</string></KnownProxies></NetworkConfiguration>
XML
if curl --silent --max-time 2 -o /dev/null "$MEDIA_TEST_ORIGIN/System/Info/Public"; then echo 'Refusing to use existing listener'; exit 1; fi
ffmpeg -hide_banner -loglevel error -f lavfi -i color=c=blue:s=64x64:r=10 -t 1 -c:v libx264 -pix_fmt yuv420p -an "$fixture/media/Fixture.mp4"
"$JELLYFIN_BIN" --datadir "$fixture/data" --configdir "$fixture/config" --cachedir "$fixture/cache" --logdir "$fixture/log" --webdir "${JELLYFIN_WEBDIR:-$(dirname "$JELLYFIN_BIN")/jellyfin-web}" --ffmpeg "$(command -v ffmpeg)" --nonetchange > "$fixture/server.log" 2>&1 &
pid=$!
cleanup() { kill "$pid" 2>/dev/null || true; for i in $(seq 1 8); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done; kill -KILL "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; }
trap cleanup EXIT
for i in $(seq 1 90); do
  if curl -fsS --max-time 2 "$MEDIA_TEST_ORIGIN/Startup/User" >/dev/null 2>&1; then break; fi
  if ! kill -0 "$pid" 2>/dev/null; then tail -30 "$fixture/server.log"; exit 1; fi
  sleep 1
done
curl -fsS --max-time 3 "$MEDIA_TEST_ORIGIN/Startup/User" >/dev/null
node test/media/real.js jellyfin
echo "Fixture log: $fixture/server.log"
