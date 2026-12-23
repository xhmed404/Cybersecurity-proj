// Tiny .env reader shared by the scripts. It never prints values.
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';

export const NAMES = ['VT_KEY', 'GSB_KEY', 'INVITE_CODE'];   // uploaded to the server as secrets
export const LEAK_NAMES = [...NAMES, 'ADMIN_PASSWORD'];     // must never appear in published or bundled files

export function readEnv(file = '.env') {
  if (!fs.existsSync(file)) return null;
  const out = {};
  for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    if (line.trim().startsWith('#')) continue;
    const m = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (!m) continue;
    let v = m[2];
    if ((v.startsWith('"') && v.endsWith('"') && v.length > 1) || (v.startsWith("'") && v.endsWith("'") && v.length > 1)) v = v.slice(1, -1);
    else v = v.replace(/\s+#.*$/, '');
    out[m[1]] = v;
  }
  return out;
}

// Template placeholders and empty values do not count as real.
export const isReal = (v) => !!v && !/^(paste-|your-|choose-)/i.test(v);

export const npx = (args, input) =>
  spawnSync('npx', args, {
    input,
    stdio: [input ? 'pipe' : 'inherit', 'inherit', 'inherit'],
    shell: process.platform === 'win32'
  });
