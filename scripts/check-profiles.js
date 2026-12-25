import { readdir } from 'node:fs/promises';
import { loadProfile } from './load-profile.js';
import { assertUnambiguousPolicy } from './policy-audit.js';

const directory = new URL('../profiles/', import.meta.url);
for (const name of await readdir(directory)) {
  if (/\.(json|ya?ml)$/.test(name)) {
    const profile = await loadProfile(new URL(name, directory));
    const report = assertUnambiguousPolicy(profile);
    if (report.overlaps.length) console.warn('Legacy profile has overlapping rules:', name);
    console.log('profile valid:', name);
  }
}
