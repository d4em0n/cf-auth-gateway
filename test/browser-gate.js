import assert from 'node:assert/strict';
import { chromium } from '@playwright/test';
import { runtimeGateway } from './runtime/harness.js';
import { loadProfile } from '../scripts/load-profile.js';
import { mintGateToken, GATE_COOKIE } from '../src/edge-auth.js';

const profile = await loadProfile(new URL('../profiles/private-header.yaml', import.meta.url));
const key = 'local-chromium-gate-signing-fixture-secret-0123456789';
const worker = await runtimeGateway(
  'export default {fetch(r){return Response.json({path:new URL(r.url).pathname,cookie:r.headers.get("Cookie")})}}',
  { profile, bindings: { BROWSER_GATE_SECRET: key } },
);
let browser;
try {
  const u = new URL(await worker.ready);
  u.hostname = profile.hostname;
  browser = await chromium.launch({
    ...(process.env.CHROMIUM_BIN ? { executablePath: process.env.CHROMIUM_BIN } : {}),
    headless: true,
    args: [
      '--no-sandbox',
      '--no-proxy-server',
      '--host-resolver-rules=MAP private.example.com 127.0.0.1',
    ],
  });
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    extraHTTPHeaders: { 'CF-Connecting-IP': '192.0.2.10' },
  });
  const page = await context.newPage();
  await page.goto(
    u.origin + '/__gate#__gate=' + (await mintGateToken(profile, key, 'ticket', 300)),
    { waitUntil: 'commit' },
  );
  await page.waitForURL(u.origin + '/', { timeout: 10000 });
  assert.deepEqual(JSON.parse(await page.locator('body').innerText()), { path: '/', cookie: null });
  const session = (await context.cookies()).find((c) => c.name === GATE_COOKIE);
  assert.ok(session?.httpOnly && session.secure && session.sameSite === 'Lax');
  console.log(
    'Real Chromium fragment -> POST -> clean URL and Secure HttpOnly cookie; upstream sees no gate cookie.',
  );
} finally {
  await browser?.close();
  await worker.dispose();
}
