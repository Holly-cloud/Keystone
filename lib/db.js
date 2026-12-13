import { DatabaseSync } from 'node:sqlite';
import { mkdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { decryptSecret, encryptSecret, keyFp, newId } from './crypto.js';

export function openDb(cfg) {
  mkdirSync(dirname(cfg.dbPath), { recursive: true });
  const db = new DatabaseSync(cfg.dbPath);
  // PRAGMA 是连接级的：schema.sql 里那几行只在建库时生效，每次启动都要重设。
  db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; ' +
          'PRAGMA busy_timeout = 10000; PRAGMA foreign_keys = OFF;');
  db.exec(readFileSync(join(cfg.codeDir, 'sql', 'schema.sql'), 'utf8'));
  return db;
}

export function audit(db, { actorKind, actorId = null, app = null, action, target = null,
  ipHash = null, detail = null, at = Date.now() }) {
  db.prepare('INSERT INTO audit_log(at,actor_kind,actor_id,app,action,target,ip_hash,detail) ' +
             'VALUES(?,?,?,?,?,?,?,?)')
    .run(at, actorKind, actorId, app, action, target, ipHash,
      detail ? JSON.stringify(detail).slice(0, 2048) : null);
}

// 写入/轮换厂商 key：旧 active 降为 retiring（30 天宽限），审计里只留指纹。
export function setVendorKey(db, cfg, masterKey, { app, vendor, plaintext, label = null, now = Date.now() }) {
  if (!masterKey) throw new Error('master key required');
  if (!plaintext) throw new Error('vendor key required');
  const cipher = encryptSecret(plaintext, { app, vendor, masterKey });
  const fp = keyFp(plaintext);
  db.exec('BEGIN');
  try {
    db.prepare("UPDATE vendor_keys SET status='retiring', retire_at=? " +
               "WHERE app=? AND vendor=? AND status='active'")
      .run(now + cfg.credentialTtlSec * 1000, app, vendor);
    const id = newId('vk_');
    db.prepare('INSERT INTO vendor_keys(id,app,vendor,key_cipher,key_fp,label,status,created_at,activated_at) ' +
               'VALUES(?,?,?,?,?,?,?,?,?)')
      .run(id, app, vendor, cipher, fp, label, 'active', now, now);
    audit(db, { actorKind: 'system', app, action: 'vendor_key.set', target: id, detail: { fp } });
    db.exec('COMMIT');
    return { id, fp };
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

// 停用/启用账号：只动 status。已发出的模型密钥不撤销，按 credentialTtlSec 自然到期。
export function setAccountStatus(db, { app, username, status, now = Date.now() }) {
  const row = db.prepare('SELECT id, status FROM accounts WHERE app=? AND username_lower=?')
    .get(app, String(username).toLowerCase());
  if (!row) return null;
  // 注销是终端状态，用停用/启用把它拉回来等于复活一个已删账号。
  if (row.status === 'deleted') return { id: row.id, status: row.status, changed: false, refused: 'deleted' };
  if (row.status === status) return { id: row.id, status, changed: false };
  db.prepare('UPDATE accounts SET status=?, updated_at=? WHERE id=?').run(status, now, row.id);
  audit(db, { actorKind: 'system', app, action: status === 'disabled' ? 'account.disable' : 'account.enable',
    target: row.id, at: now });
  return { id: row.id, status, changed: true };
}

export function activeVendorKey(db, { app, vendor }) {
  return db.prepare("SELECT * FROM vendor_keys WHERE app=? AND vendor=? AND status='active'").get(app, vendor);
}

export function decryptVendorKey(row, masterKey) {
  return decryptSecret(row.key_cipher, { app: row.app, vendor: row.vendor, masterKey });
}

// 30 天清理：生成记录与审计按 received_at/at 删，令牌按过期删，凭证按撤销时间删。
export function prune(db, { now = Date.now(), retentionMs = 30 * 86400000 } = {}) {
  const cut = now - retentionMs;
  const generations = db.prepare('DELETE FROM generations WHERE received_at < ?').run(cut);
  const credentials = db.prepare('DELETE FROM issued_credentials WHERE revoked_at IS NOT NULL AND revoked_at < ?').run(cut);
  const tokens = db.prepare('DELETE FROM auth_tokens WHERE expires_at < ?').run(now);
  const auditRows = db.prepare('DELETE FROM audit_log WHERE at < ?').run(cut);
  db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
  return {
    cut,
    generations: Number(generations.changes),
    credentials: Number(credentials.changes),
    tokens: Number(tokens.changes),
    audit: Number(auditRows.changes),
  };
}
