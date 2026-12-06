import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const COOKIE_NAME = '__Secure-better-auth.session_token';

const BROWSER_TARGETS = {
  chrome: {
    id: 'chrome',
    label: 'Google Chrome',
    service: 'Chrome Safe Storage',
    cookieDb: (home) => path.join(home, 'Library/Application Support/Google/Chrome/Default/Cookies'),
  },
  arc: {
    id: 'arc',
    label: 'Arc',
    service: 'Arc Safe Storage',
    cookieDb: (home) => path.join(home, 'Library/Application Support/Arc/User Data/Default/Cookies'),
  },
  brave: {
    id: 'brave',
    label: 'Brave',
    service: 'Brave Safe Storage',
    cookieDb: (home) => path.join(home, 'Library/Application Support/BraveSoftware/Brave-Browser/Default/Cookies'),
  },
  edge: {
    id: 'edge',
    label: 'Microsoft Edge',
    service: 'Microsoft Edge Safe Storage',
    cookieDb: (home) => path.join(home, 'Library/Application Support/Microsoft Edge/Default/Cookies'),
  },
};

export function resolveSelectedBrowser(selection) {
  const normalized = String(selection ?? '').trim().toLowerCase();
  if (!normalized) return null;
  if (normalized === 'google chrome' || normalized === 'chrome') return BROWSER_TARGETS.chrome;
  if (normalized === 'arc') return BROWSER_TARGETS.arc;
  if (normalized === 'brave' || normalized === 'brave browser') return BROWSER_TARGETS.brave;
  if (normalized === 'microsoft edge' || normalized === 'edge') return BROWSER_TARGETS.edge;
  return null;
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

function sanitizeToken(value) {
  if (typeof value !== 'string') return '';
  return value.replace(/[\u0000-\u001F\u007F-\u009F\uFFFD]/g, '').trim();
}

function extractTokenCandidate(rawBytes) {
  if (!rawBytes || rawBytes.length === 0) return '';
  const utf8 = rawBytes.toString('utf8').trim();
  if (/^[\x21-\x7E]{16,}$/.test(utf8)) {
    return utf8;
  }

  const latin1 = rawBytes.toString('latin1');
  for (const text of [utf8, latin1]) {
    const jwtMatch = text.match(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/);
    if (jwtMatch?.[0]) {
      const cleaned = sanitizeToken(jwtMatch[0]);
      if (cleaned.length >= 16) return cleaned;
    }
  }

  for (const text of [utf8, latin1]) {
    const matches = text.match(/[\x21-\x7E]{16,}/g);
    if (matches && matches.length > 0) {
      matches.sort((a, b) => b.length - a.length);
      const cleaned = sanitizeToken(matches[0]);
      if (cleaned.length >= 16) return cleaned;
    }
  }

  return '';
}

export function decryptChromiumCookie(encryptedValue, password, hostKey = '') {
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

    // Chromium DB v24+ prepends sha256(host_key) (32 bytes) before the cookie value.
    // Only strip the prefix when it actually matches sha256(host_key) so pre-v24 rows stay intact.
    let payload = decrypted;
    if (hostKey && decrypted.length >= 32) {
      const expectedDigest = crypto.createHash('sha256').update(String(hostKey), 'utf8').digest();
      if (decrypted.subarray(0, 32).equals(expectedDigest)) {
        payload = decrypted.subarray(32);
      }
    }

    return extractTokenCandidate(payload);
  }
  return extractTokenCandidate(encryptedValue);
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
      SELECT value, hex(encrypted_value) AS encrypted_value_hex, host_key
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
        const cleanVal = extractTokenCandidate(Buffer.from(row.value, 'utf8'));
        if (cleanVal) return cleanVal;
      }
      if (typeof row.encrypted_value_hex === 'string' && row.encrypted_value_hex.length > 0) {
        const buf = Buffer.from(row.encrypted_value_hex, 'hex');
        const dec = decryptChromiumCookie(buf, password, row.host_key || '');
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

export async function findTodayAiBrowserSession(browserSelection) {
  if (process.platform !== 'darwin') return null;
  const target = resolveSelectedBrowser(browserSelection);
  if (!target) {
    return null;
  }
  const dbPath = target.cookieDb(os.homedir());
  if (!fs.existsSync(dbPath)) return null;
  const password = readKeychainPassword(target.service);
  if (!password) return null;
  const sessionToken = extractSessionCookieFromDb(dbPath, password);
  if (!sessionToken) return null;
  return {
    browser: target.label,
    sessionToken,
  };
}
