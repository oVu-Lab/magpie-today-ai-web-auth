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
  const latin1 = rawBytes.toString('latin1');
  const utf8 = rawBytes.toString('utf8');

  for (const text of [utf8, latin1]) {
    const jwtMatch = text.match(/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/);
    if (jwtMatch?.[0]) {
      const cleaned = sanitizeToken(jwtMatch[0]);
      if (cleaned.length >= 16) return cleaned;
    }
  }

  // Prefer the trimmed slice directly after Chromium's 32-byte digest prefix when present
  const trimmedLatin1 = sanitizeToken(latin1);
  if (trimmedLatin1.length >= 16) {
    return trimmedLatin1;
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

    // Chromium v10/v11 prepends a 32-byte domain digest before the cookie value
    if (decrypted.length > 32) {
      const afterDigest = extractTokenCandidate(decrypted.subarray(32));
      if (afterDigest) return afterDigest;
    }

    const padLen = decrypted[decrypted.length - 1];
    const unpadded =
      padLen > 0 && padLen <= 16 && decrypted.length >= padLen
        ? decrypted.subarray(0, decrypted.length - padLen)
        : decrypted;

    return (
      extractTokenCandidate(unpadded) ||
      (unpadded.length > 32 ? extractTokenCandidate(unpadded.subarray(32)) : '')
    );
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
      SELECT value, encrypted_value, host_key
      FROM cookies
      WHERE name = '${COOKIE_NAME}'
        AND (host_key IN ('today.ai', '.today.ai') OR host_key LIKE '%.today.ai')
      ORDER BY last_access_utc DESC
      LIMIT 5;
    `;
    const raw = execFileSync('sqlite3', ['-readonly', '-json', tmpDb, sql], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    if (!raw) return '';
    const rows = JSON.parse(raw);
    for (const row of rows) {
      if (typeof row.value === 'string' && row.value.trim()) {
        const cleanVal = extractTokenCandidate(Buffer.from(row.value, 'utf8'));
        if (cleanVal) return cleanVal;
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
