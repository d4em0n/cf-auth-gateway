import { readdir } from 'node:fs/promises';
import { resolve } from 'node:path';
import { loadProfile } from './load-profile.js';
import { auditPolicy, comparePolicies } from './policy-audit.js';

const args = process.argv.slice(2);
if (args[0] === '--compare') {
  if (args.length !== 3) throw new Error('Usage: npm run audit -- --compare OLD NEW');
  const [before, after] = await Promise.all(
    args.slice(1).map((path) => loadProfile(resolve(path))),
  );
  console.log(JSON.stringify(comparePolicies(auditPolicy(before), auditPolicy(after)), null, 2));
} else {
  if (args.some((arg) => arg.startsWith('--'))) throw new Error('Unknown audit option');
  const directory = new URL('../profiles/', import.meta.url);
  const paths = args.length
    ? args.map((path) => resolve(path))
    : (await readdir(directory))
        .filter((name) => /\.(json|ya?ml)$/.test(name))
        .sort()
        .map((name) => new URL(name, directory));
  const reports = await Promise.all(
    paths.map(async (path) => auditPolicy(await loadProfile(path))),
  );
  console.log(JSON.stringify(reports, null, 2));
}
