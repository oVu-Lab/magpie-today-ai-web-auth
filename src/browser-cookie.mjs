import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const COOKIE_NAME = '__Secure-better-auth.session_token';

function getBrowserTargets() {
  const home = os.homedir();
  if (process.platform === 'darwin') {
    return [
      {
        label: 'Google Chrome',
        service: 'Chrome Safe Storage',
        cookieDb: path.join(home, 'Library/Application Support/Google/Chrome/Default/Cookies'),
      },
      {
        label: 'Arc',
        service: 'Arc Safe Storage',
        cookieDb: path.join(home, 'Library/Application Support/Arc/User Data/Default/Cookies'),
      },
      {
        label: 'Brave',
        service: 'Brave Safe Storage',
        cookieDb: path.join(home, 'Library/Application Support/BraveSoftware/Brave-Browser/Default/Cookies'),
      },
      {
        label: 'Microsoft Edge',
        service: 'Microsoft Edge Safe Storage',
        cookieDb: path.join(home, 'Library/Application Support/Microsoft Edge/Default/Cookies'),
      },
    ];
  }
  return [];
}

function readKeychainPassword(service) {
  try {
    return execFileSync('security', ['find-generic-password', '-w', '-s', service], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
  } catch {
    return '';
  }
}

function decryptChromiumCookie(encryptedValue, password) {
  if (!encryptedValue || !Buffer.isBuffer(encryptedValue) || encryptedValue.length === 0) {
    return '';
  }
  const prefix = encryptedValue.subarray(0, 3).toString('utf8');
  if (prefix === 'v10' || prefix === 'v11') {
    if (!password) return '';
    const key = crypto.pbkdf2Sync(password, 'saltysalt', 1003, 16, 'sha1');
    const iv = Buffer.alloc(16, 0x20);
    const decipher = crypto.createDecipheriv('aes-128-cbc', key, iv);
    const decrypted = Buffer.concat([
      decipher.update(encryptedValue.subarray(3)),
      decipher.final(),
    ]);
    const str = decrypted.toString('utf8');
    const cleaned = str.replace(/[^\x20-\x7E]/g, '').trim();
    return cleaned || str.trim();
  }
  return encryptedValue.toString('utf8').trim();
}

function extractSessionCookieFromDb(dbPath, password) {
  if (!fs.existsSync(dbPath)) return '';
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'today-cookie-'));
  const tmpDb = path.join(tmpDir, 'Cookies');
  try {
    fs.copyFileSync(dbPath, tmpDb);
    for (const suffix of ['-wal', '-journal', '-shm']) {
      if (fs.existsSync(dbPath + suffix)) {
        fs.copyFileSync(dbPath + suffix, tmpDb + suffix);
      }
    }
    const sql = `
      SELECT value, encrypted_value, host_key
      FROM cookies
      WHERE name = '${COOKIE_NAME}'
        AND (host_key IN ('today.ai', '.today.ai') OR host_key LIKE '%.today.ai')
      ORDER BY last_access_utc DESC
      LIMIT 5;
    `;
    const raw = execFileSync('sqlite3', ['-readonly', '-json', tmpDb, sql], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (!raw) return '';
    const rows = JSON.parse(raw);
    for (const row of rows) {
      if (typeof row.value === 'string' && row.value.trim()) {
        return row.value.trim();
      }
      if (row.encrypted_value) {
        const buf = Buffer.isBuffer(row.encrypted_value)
          ? row.encrypted_value
          : Array.isArray(row.encrypted_value)
            ? Buffer.from(row.encrypted_value)
            : Buffer.from(String(row.encrypted_value), 'base64');
        const dec = decryptChromiumCookie(buf, password);
        if (dec) return dec;
      }
    }
    return '';
  } catch {
    return '';
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

export async function findTodayAiBrowserSession() {
  for (const target of getBrowserTargets()) {
    if (!fs.existsSync(target.cookieDb)) continue;
    const password = readKeychainPassword(target.service);
    if (!password) continue;
    const sessionToken = extractSessionCookieFromDb(target.cookieDb, password);
    if (sessionToken) {
      return {
        browser: target.label,
        sessionToken,
      };
    }
  }
  return null;
}
