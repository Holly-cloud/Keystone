import { ApiError } from './http.js';
import { newId, randomToken, sha256hex } from './crypto.js';

const REFRESH_GRACE_MS = 60000;

function insertToken(db, { id, subjectKind, subjectId, app, kind, hash, familyId, expiresAt, now }) {
  db.prepare('INSERT INTO auth_tokens(id,subject_kind,subject_id,app,kind,token_hash,family_id,expires_at,created_at) ' +
             'VALUES(?,?,?,?,?,?,?,?,?)')
    .run(id, subjectKind, subjectId, app, kind, hash, familyId, expiresAt, now);
}

export function issuePair(db, cfg, { app, subjectKind, subjectId, familyId = newId('fam_'), now = Date.now() }) {
  const access = randomToken();
  const refresh = randomToken();
  const accessId = newId('tok_');
  const refreshId = newId('tok_');
  const accessExpiresAt = now + cfg.accessTtlSec * 1000;
  const refreshExpiresAt = now + cfg.refreshTtlSec * 1000;

  db.exec('BEGIN');
  try {
    insertToken(db, { id: accessId, subjectKind, subjectId, app, kind: 'access',
      hash: access.hash, familyId, expiresAt: accessExpiresAt, now });
    insertToken(db, { id: refreshId, subjectKind, subjectId, app, kind: 'refresh',
      hash: refresh.hash, familyId, expiresAt: refreshExpiresAt, now });
    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }

  return {
    accessToken: access.raw,
    refreshToken: refresh.raw,
    accessTokenId: accessId,
    refreshTokenId: refreshId,
    familyId,
    accessExpiresAt,
    refreshExpiresAt,
  };
}

// 匿名设备令牌：180 天，滑动；同设备重新注册时旧令牌全撤。
export function issueDeviceToken(db, cfg, { app, deviceId, now = Date.now() }) {
  const token = randomToken();
  const expiresAt = now + cfg.deviceTtlSec * 1000;
  db.prepare('INSERT INTO auth_tokens(id,subject_kind,subject_id,app,kind,token_hash,family_id,expires_at,created_at) ' +
             'VALUES(?,?,?,?,?,?,?,?,?)')
    .run(newId('tok_'), 'device', deviceId, app, 'access', token.hash, newId('fam_'), expiresAt, now);
  return { token: token.raw, expiresAt };
}

export function bearerOf(req) {
  const header = String(req.headers.authorization || '');
  const m = /^Bearer\s+(.+)$/i.exec(header);
  if (!m) throw new ApiError(401, 'unauthorized', 'missing bearer token');
  return m[1].trim();
}

export function verifyAccessToken(db, raw) {
  const row = db.prepare('SELECT * FROM auth_tokens WHERE token_hash = ?').get(sha256hex(raw));
  if (!row || row.kind !== 'access' || row.revoked_at) {
    throw new ApiError(401, 'unauthorized', 'invalid token');
  }
  const now = Date.now();
  if (row.expires_at <= now) throw new ApiError(401, 'token_expired', 'token expired');
  // last_used_at 最多每 5 分钟写一次，避免每个请求一次写。
  if (!row.last_used_at || now - row.last_used_at > 300000) {
    db.prepare('UPDATE auth_tokens SET last_used_at=? WHERE id=?').run(now, row.id);
  }
  return row;
}

export function revokeFamily(db, familyId, now = Date.now()) {
  db.prepare('UPDATE auth_tokens SET revoked_at=? WHERE family_id=? AND revoked_at IS NULL')
    .run(now, familyId);
}

export function revokeSubject(db, subjectKind, subjectId, now = Date.now()) {
  db.prepare('UPDATE auth_tokens SET revoked_at=? WHERE subject_kind=? AND subject_id=? AND revoked_at IS NULL')
    .run(now, subjectKind, subjectId);
}

// 轮换 refresh：
// - 未撤销 → 发新一对，旧的 revoked_at=now，replaced_by 指向新 refresh。
// - 已撤销但在 60 秒宽限内 → 同一 family 再发一对（客户端崩溃后重试，不踢人）。
// - 宽限外重放 → 视为泄漏，整族撤销，401 token_reuse。
export function rotateRefresh(db, cfg, raw, { now = Date.now() } = {}) {
  const row = db.prepare("SELECT * FROM auth_tokens WHERE token_hash=? AND kind='refresh'")
    .get(sha256hex(raw));
  if (!row) throw new ApiError(401, 'unauthorized', 'invalid refresh token');

  if (row.revoked_at) {
    if (row.replaced_by && now - row.revoked_at <= REFRESH_GRACE_MS) {
      const pair = issuePair(db, cfg, { app: row.app, subjectKind: row.subject_kind,
        subjectId: row.subject_id, familyId: row.family_id, now });
      return { pair, graced: true };
    }
    revokeFamily(db, row.family_id, now);
    return { reuse: true, familyId: row.family_id, app: row.app, subjectKind: row.subject_kind,
      subjectId: row.subject_id, now };
  }

  if (row.expires_at <= now) throw new ApiError(401, 'token_expired', 'refresh token expired');

  const pair = issuePair(db, cfg, { app: row.app, subjectKind: row.subject_kind,
    subjectId: row.subject_id, familyId: row.family_id, now });
  db.prepare('UPDATE auth_tokens SET revoked_at=?, replaced_by=? WHERE id=?')
    .run(now, pair.refreshTokenId, row.id);
  return { pair, graced: false };
}

export function accountBySubject(db, subjectKind, subjectId) {
  if (subjectKind !== 'account') throw new ApiError(403, 'forbidden', 'account token required');
  const row = db.prepare('SELECT * FROM accounts WHERE id=?').get(subjectId);
  if (!row) throw new ApiError(401, 'unauthorized', 'account not found');
  return row;
}
