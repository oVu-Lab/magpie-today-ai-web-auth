import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';

const BROWSERS = [
  { name: 'Chrome', service: 'Chrome Safe Storage', account: 'Chrome', dir: 'Google/Chrome' },
  { name: 'Arc', service: 'Arc Safe Storage', account: 'Arc', dir: 'Arc/User Data' },
  { name: 'Brave', service: 'Brave Safe Storage', account: 'Brave', dir: 'BraveSoftware/Brave-Browser' },
  { name: 'Edge', service: 'Microsoft Edge Safe Storage', account: 'Microsoft Edge', dir: 'Microsoft Edge' },
  { name: 'Chromium', service: 'Chromium Safe Storage', account: 'Chromium', dir: 'Chromium' },
];

function getMacDerivedKey(service, account) {
  try {
    const pass = execFileSync(
      'security',
      ['find-generic-password', '-w', '-s', service, '-a', account],
      { stdio: ['ignore', 'pipe', 'ignore'] }
    ).toString().trim();
    if (!pass) return null;
    return crypto.pbkdf2Sync(pass, 'saltysalt', 1003, 16, 'sha1');
  } catch {
    return null;
  }
}

function decryptChromiumCookie(encryptedHex, derivedKey) {
  if (!encryptedHex) return '';
  const buf = Buffer.from(encryptedHex, 'hex');
  const prefix = buf.subarray(0, 3).toString('utf8');
  if (prefix !== 'v10' && prefix !== 'v11') {
    return buf.toString('utf8');
  }
  if (!derivedKey) return '';
  const iv = Buffer.alloc(16, 0x20);
  const decipher = crypto.createDecipheriv('aes-128-cbc', derivedKey, iv);
  decipher.setAutoPadding(true);
  const decrypted = Buffer.concat([decipher.update(buf.subarray(3)), decipher.final()]);
  const text = decrypted.toString('utf8');
  const idx = text.search(/[A-Za-z0-9_-]{16,}\.[A-Za-z0-9%+/=-]{16,}/);
  return idx >= 0 ? text.slice(idx) : decrypted.subarray(32).toString('utf8');
}

export async function findTodayAiBrowserSession() {
  if (process.platform !== 'darwin') return null;
  const appSupport = path.join(os.homedir(), 'Library', 'Application Support');

  for (const b of BROWSERS) {
    const baseDir = path.join(appSupport, b.dir);
    if (!fs.existsSync(baseDir)) continue;

    const profiles = fs.readdirSync(baseDir).filter(
      (f) => f === 'Default' || f.startsWith('Profile ')
    );
    const derivedKey = getMacDerivedKey(b.service, b.account);

    for (const profile of profiles) {
      const cookieDb = path.join(baseDir, profile, 'Cookies');
      if (!fs.existsSync(cookieDb)) continue;

      const tmpDb = path.join(os.tmpdir(), `magpie-today-cookies-${crypto.randomUUID()}.db`);
      try {
        fs.copyFileSync(cookieDb, tmpDb);
        const hexOut = execFileSync(
          'sqlite3',
          [
            tmpDb,
            "SELECT hex(encrypted_value) FROM cookies WHERE host_key LIKE '%today.ai' AND name = '__Secure-better-auth.session_token' ORDER BY last_access_utc DESC LIMIT 1;"
          ],
          { stdio: ['ignore', 'pipe', 'ignore'] }
        ).toString().trim();

        if (hexOut) {
          const token = decryptChromiumCookie(hexOut, derivedKey);
          if (token && token.includes('.')) {
            return {
              sessionToken: token,
              browser: `${b.name} (${profile})`
            };
          }
        }
      } catch {
      } finally {
        try { fs.unlinkSync(tmpDb); } catch {}
      }
    }
  }
  return null;
}
