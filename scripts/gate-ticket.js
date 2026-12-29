import { loadProfile } from './load-profile.js';
import { validateProfile } from '../src/profile.js';
import { mintGateToken } from '../src/edge-auth.js';
import { resolve } from 'node:path';

const profile = await loadProfile(resolve(process.argv[2] ?? 'profiles/private-header.yaml'));
if (process.env.GATEWAY_HOSTNAME) profile.hostname = process.env.GATEWAY_HOSTNAME;
validateProfile(profile);
if (!profile.edgeAuth?.browser) throw new Error('Browser admission must be enabled');
const secret = process.env.BROWSER_GATE_SECRET;
if (!secret) throw new Error('Supply BROWSER_GATE_SECRET via environment (not argv)');
const ticket = await mintGateToken(profile, secret, 'ticket', 300);
console.log(`https://${profile.hostname}/__gate#__gate=${ticket}`);
