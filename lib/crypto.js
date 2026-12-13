import {
  createCipheriv, createDecipheriv, createHash, randomBytes, scryptSync, timingSafeEqual,
} from 'node:crypto';

export function sha256hex(input) {
  return createHash('sha256').update(String(input)).digest('hex');
}

export function newId(prefix) {
  return prefix + randomBytes(11).toString('hex');
}

export function randomToken() {
  const raw = randomBytes(32).toString('base64url');
  return { raw, hash: sha256hex(raw) };
}

// key_fp / cred_fp / fingerprint：不可逆，只用于对账"是不是同一把 key"。
export function keyFp(plaintext) {
  return sha256hex(plaintext).slice(0, 16);
}

const SCRYPT = { N: 32768, r: 8, p: 1, keylen: 32 };
// 128*N*r = 32 MB，Node 默认 maxmem 也是 32 MB，必须显式放宽。
const SCRYPT_MAXMEM = 64 * 1024 * 1024;

export function hashPassword(password) {
  const salt = randomBytes(16);
  const hash = scryptSync(String(password), salt, SCRYPT.keylen, {
    N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p, maxmem: SCRYPT_MAXMEM,
  });
  return [
    'scrypt', SCRYPT.N, SCRYPT.r, SCRYPT.p, salt.toString('base64'), hash.toString('base64'),
  ].join('$');
}

export function verifyPassword(password, stored) {
  const parts = String(stored).split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const [, N, r, p, saltB64, hashB64] = parts;
  const salt = Buffer.from(saltB64, 'base64');
  const expected = Buffer.from(hashB64, 'base64');
  let actual;
  try {
    actual = scryptSync(String(password), salt, expected.length, {
      N: Number(N), r: Number(r), p: Number(p), maxmem: SCRYPT_MAXMEM,
    });
  } catch {
    return false;
  }
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

// 账号不存在时也跑一次 scrypt，否则响应时间差可直接枚举用户名。
let fakeHash = null;
export function fakeVerify(password) {
  if (!fakeHash) fakeHash = hashPassword('fake-password-for-timing');
  verifyPassword(password, fakeHash);
  return false;
}

function keyIdOf(masterKey) {
  return sha256hex(masterKey.toString('base64')).slice(0, 8);
}

// AES-256-GCM，密文 v1.<keyid>.<iv>.<tag>.<ct>，AAD = app|vendor|keyid。
export function encryptSecret(plaintext, { app, vendor, masterKey }) {
  const keyid = keyIdOf(masterKey);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', masterKey, iv);
  cipher.setAAD(Buffer.from(app + '|' + vendor + '|' + keyid));
  const ct = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  return ['v1', keyid, iv.toString('base64url'), cipher.getAuthTag().toString('base64url'),
    ct.toString('base64url')].join('.');
}

export function decryptSecret(cipherText, { app, vendor, masterKey }) {
  const parts = String(cipherText).split('.');
  if (parts.length !== 5 || parts[0] !== 'v1') throw new Error('bad cipher format');
  const [, keyid, iv, tag, ct] = parts;
  if (keyid !== keyIdOf(masterKey)) throw new Error('master key id mismatch');
  const decipher = createDecipheriv('aes-256-gcm', masterKey, Buffer.from(iv, 'base64url'));
  decipher.setAAD(Buffer.from(app + '|' + vendor + '|' + keyid));
  decipher.setAuthTag(Buffer.from(tag, 'base64url'));
  return Buffer.concat([decipher.update(Buffer.from(ct, 'base64url')), decipher.final()]).toString('utf8');
}

// 带每日盐：能算"同 IP 一天多少次"，跨天不能反查具体 IP。
export function hashIp(ip, masterKey, day) {
  const secret = masterKey ? masterKey.toString('base64') : 'no-master-key';
  return sha256hex(secret + '|' + day + '|' + ip).slice(0, 16);
}
