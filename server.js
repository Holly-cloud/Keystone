#!/usr/bin/env node
// 纸间 Inkstone / 织星 Starmix 共用云服务端。零第三方依赖：node:http + node:sqlite + node:crypto。
// 路由与契约见《服务端架构与部署规划.md》§5 / §7 / §8 与附录 B。
import { createReadStream, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import { dirname, join, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

import { loadConfig, loadMasterKey } from './lib/config.js';
import { activeVendorKey, audit, decryptVendorKey, openDb, prune, setAccountStatus, setVendorKey } from './lib/db.js';
import {
  fakeVerify, hashIp, hashPassword, keyFp, newId, sha256hex, verifyPassword,
} from './lib/crypto.js';
import {
  ApiError, iso, rateLimited, readJson, requireOnly, sendError, sendJson,
} from './lib/http.js';
import {
  bearerOf, issueDeviceToken, issuePair, revokeFamily, revokeSubject, rotateRefresh, verifyAccessToken,
} from './lib/auth.js';

export const APPS = ['inkstone', 'starmix'];
const CHANNELS = ['stable', 'beta'];
const SCHEMA_VERSION = 1;

// 生成记录只收这些键（§8.1）。任何对象/数组值在这里都不可能通过：全部是标量规则。
const GENERATION_FIELDS = {
  generationId: { type: 'string', min: 8, max: 64, pattern: /^[A-Za-z0-9_-]+$/, required: true },
  service: { type: 'string', min: 1, max: 32, required: true },
  model: { type: 'string', min: 1, max: 64, required: true },
  status: { type: 'string', enum: ['succeeded', 'failed', 'canceled', 'running'], required: true },
  errorCode: { type: 'string', max: 64, nullable: true },
  vendorTaskId: { type: 'string', max: 128, nullable: true },
  width: { type: 'int', min: 1, max: 16384 },
  height: { type: 'int', min: 1, max: 16384 },
  bytes: { type: 'int', min: 0, max: 1099511627776 },
  durationMs: { type: 'int', min: 0, max: 86400000 },
  elapsedMs: { type: 'int', min: 0, max: 86400000 },
  clientVersion: { type: 'string', max: 64 },
  createdAt: { type: 'iso' },
};

function accountPayload(row) {
  return { id: row.id, app: row.app, username: row.username, status: row.status, createdAt: iso(row.created_at) };
}

function tokenPayload(pair, extra) {
  return {
    accessToken: pair.accessToken,
    refreshToken: pair.refreshToken,
    accessExpiresAt: iso(pair.accessExpiresAt),
    refreshExpiresAt: iso(pair.refreshExpiresAt),
    ...(extra || {}),
  };
}

function clientIp(req) {
  const remote = req.socket.remoteAddress || '';
  const xff = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  const loopback = remote === '::1' || remote === '127.0.0.1' || remote === '::ffff:127.0.0.1';
  return loopback && xff ? xff : remote;
}

export function createApp({ codeDir = import.meta.dirname, env = process.env } = {}) {
  const cfg = loadConfig({ codeDir, env });
  const db = openDb(cfg);
  const masterKey = loadMasterKey(cfg, env);

  function log(entry) {
    if (cfg.logLevel === 'silent') return;
    process.stdout.write(JSON.stringify({ at: new Date().toISOString(), ...entry }) + '\n');
  }

  // 进程内滑动窗口；重启清零可接受（重启本身是维护动作）。
  const buckets = new Map();
  function hit(zone, key, max, windowMs, now = Date.now()) {
    const bucketKey = zone + '|' + key;
    let bucket = buckets.get(bucketKey);
    if (!bucket || now - bucket.start >= windowMs) {
      bucket = { start: now, count: 0 };
      buckets.set(bucketKey, bucket);
    }
    bucket.count += 1;
    return bucket.count <= max;
  }
  const sweeper = setInterval(() => {
    const now = Date.now();
    for (const [key, bucket] of buckets) if (now - bucket.start > 3600000) buckets.delete(key);
  }, 300000);
  sweeper.unref();

  function ipHashOf(ip) {
    return hashIp(ip, masterKey, new Date().toISOString().slice(0, 10));
  }

  function requireAdmin(req) {
    if (!cfg.adminTokenSha256) throw new ApiError(404, 'not_found', 'no route');
    const token = String(req.headers['x-admin-token'] || '');
    if (!token || sha256hex(token) !== cfg.adminTokenSha256) {
      throw new ApiError(401, 'unauthorized', 'admin token required');
    }
  }

  // ───────── 健康检查 / 发布 ─────────
  function healthz({ res }) {
    let dbOk = true;
    try {
      db.prepare('SELECT count(*) AS n FROM sqlite_master').get();
    } catch {
      dbOk = false;
    }
    sendJson(res, dbOk ? 200 : 503, {
      ok: dbOk, dbOk, service: 'inkstone-api', schema: SCHEMA_VERSION,
      now: iso(Date.now()), uptimeSec: Math.round(process.uptime()),
    });
  }

  function releases({ req, res, url, params }) {
    const app = url.searchParams.get('app') || req.headers['x-app'];
    if (!APPS.includes(app)) throw new ApiError(400, 'invalid_argument', 'unknown app');
    const channel = params[0];
    if (!CHANNELS.includes(channel)) throw new ApiError(404, 'not_found', 'unknown channel');
    const file = join(cfg.packagesRoot, app, channel, 'manifest.json');
    if (!existsSync(file)) throw new ApiError(404, 'not_found', 'no manifest');
    const stat = statSync(file);
    const etag = '"' + stat.size + '-' + Math.floor(stat.mtimeMs) + '"';
    if (req.headers['if-none-match'] === etag) {
      res.writeHead(304, { ETag: etag });
      res.end();
      return;
    }
    let manifest;
    try {
      manifest = JSON.parse(readFileSync(file, 'utf8'));
    } catch {
      throw new ApiError(500, 'internal', 'manifest unreadable');
    }
    const list = Array.isArray(manifest.releases) ? manifest.releases : [];
    const rel = list.find((item) => item.version === manifest.latest) || list[0];
    if (!rel) throw new ApiError(404, 'not_found', 'no release');
    sendJson(res, 200, {
      app, channel,
      version: rel.version,
      url: cfg.publicBaseUrl + '/dl/' + app + '/' + channel + '/' + rel.file,
      size: rel.size,
      sha256: rel.sha256,
      publishedAt: rel.publishedAt || manifest.publishedAt || null,
      minVersion: rel.minVersion === undefined ? null : rel.minVersion,
      notes: rel.notes === undefined ? null : rel.notes,
    }, { ETag: etag, 'Cache-Control': 'public, max-age=60' });
  }

  function models({ res }) {
    const list = (cfg.models || []).filter((m) => m && m.enabled !== false);
    sendJson(res, 200, { models: list });
  }

  // ───────── 匿名设备 ─────────
  async function deviceRegister({ req, res, ip }) {
    const body = await readJson(req, { limit: 8192 });
    const v = requireOnly(body, {
      app: { type: 'string', enum: APPS, required: true },
      deviceSecret: { type: 'string', min: 20, max: 512, required: true },
      label: { type: 'string', max: 64 },
    });
    const deviceKey = sha256hex(v.deviceSecret);
    const now = Date.now();
    let device = db.prepare('SELECT * FROM devices WHERE device_key=?').get(deviceKey);
    if (device && device.app !== v.app) {
      throw new ApiError(409, 'conflict', 'device already registered for another app');
    }
    if (device && device.status === 'blocked') throw new ApiError(403, 'forbidden', 'device blocked');
    if (!device) {
      const id = newId('dev_');
      db.prepare('INSERT INTO devices(id,app,device_key,label,status,created_at,last_seen_at) VALUES(?,?,?,?,?,?,?)')
        .run(id, v.app, deviceKey, v.label || null, 'active', now, now);
      device = { id, app: v.app };
      audit(db, { actorKind: 'device', actorId: id, app: v.app, action: 'device.register', ipHash: ipHashOf(ip) });
    } else {
      db.prepare('UPDATE devices SET last_seen_at=?, label=coalesce(?,label) WHERE id=?')
        .run(now, v.label || null, device.id);
      revokeSubject(db, 'device', device.id, now);
    }
    const token = issueDeviceToken(db, cfg, { app: device.app, deviceId: device.id, now });
    sendJson(res, 200, { deviceId: device.id, deviceToken: token.token, expiresAt: iso(token.expiresAt) });
  }

  // ───────── 账号 ─────────
  async function authRegister({ req, res, ip }) {
    const body = await readJson(req, { limit: 8192 });
    const v = requireOnly(body, {
      app: { type: 'string', enum: APPS, required: true },
      username: { type: 'string', min: 3, max: 32, pattern: /^[A-Za-z0-9_.-]+$/, required: true },
      password: { type: 'string', min: 10, max: 200, required: true },
    });
    const lower = v.username.toLowerCase();
    if (db.prepare('SELECT 1 AS x FROM accounts WHERE app=? AND username_lower=?').get(v.app, lower)) {
      throw new ApiError(409, 'conflict', 'username taken');
    }
    const now = Date.now();
    const id = newId('acc_');
    db.prepare('INSERT INTO accounts(id,app,username,username_lower,password_hash,status,created_at,updated_at) ' +
               'VALUES(?,?,?,?,?,?,?,?)')
      .run(id, v.app, v.username, lower, hashPassword(v.password), 'active', now, now);
    audit(db, { actorKind: 'account', actorId: id, app: v.app, action: 'auth.register', ipHash: ipHashOf(ip) });
    sendJson(res, 201, { account: { id, app: v.app, username: v.username, status: 'active', createdAt: iso(now) } });
  }

  async function authLogin({ req, res, ip }) {
    const body = await readJson(req, { limit: 8192 });
    const v = requireOnly(body, {
      app: { type: 'string', enum: APPS, required: true },
      username: { type: 'string', min: 3, max: 32, required: true },
      password: { type: 'string', min: 1, max: 200, required: true },
    });
    const lower = v.username.toLowerCase();
    if (!hit('login-sub', v.app + '|' + lower, 10, 3600000)) throw rateLimited();

    const row = db.prepare('SELECT * FROM accounts WHERE app=? AND username_lower=?').get(v.app, lower);
    // 账号不存在也跑一次假 scrypt：响应时间差不能用来枚举用户名。
    const ok = row ? verifyPassword(v.password, row.password_hash) : fakeVerify(v.password);
    if (!row || !ok) {
      audit(db, { actorKind: 'account', actorId: row ? row.id : null, app: v.app,
        action: 'auth.login.failed', ipHash: ipHashOf(ip),
        detail: { userHash: sha256hex(lower).slice(0, 16) } });
      throw new ApiError(401, 'unauthorized', 'invalid credentials');
    }
    if (row.status !== 'active') {
      throw new ApiError(403, 'account_inactive',
        row.status === 'deleted' ? '账号已注销。' : '账号已停用，请联系作者。');
    }
    const pair = issuePair(db, cfg, { app: row.app, subjectKind: 'account', subjectId: row.id });
    audit(db, { actorKind: 'account', actorId: row.id, app: row.app, action: 'auth.login', ipHash: ipHashOf(ip) });
    sendJson(res, 200, tokenPayload(pair, { account: accountPayload(row) }));
  }

  async function authRefresh({ req, res, ip }) {
    const body = await readJson(req, { limit: 8192 });
    const v = requireOnly(body, {
      refreshToken: { type: 'string', min: 20, max: 200, required: true },
    });
    const out = rotateRefresh(db, cfg, v.refreshToken);
    if (out.reuse) {
      audit(db, { actorKind: out.subjectKind, actorId: out.subjectId, app: out.app,
        action: 'auth.refresh.reuse', ipHash: ipHashOf(ip) });
      throw new ApiError(401, 'token_reuse', 'refresh token reuse');
    }
    sendJson(res, 200, tokenPayload(out.pair, out.graced ? { graced: true } : null));
  }

  function authLogout({ res, ctx, ip }) {
    revokeFamily(db, ctx.familyId);
    audit(db, { actorKind: ctx.kind, actorId: ctx.id, app: ctx.app, action: 'auth.logout',
      ipHash: ipHashOf(ip) });
    sendJson(res, 200, { ok: true });
  }

  function meGet({ res, ctx }) {
    const account = db.prepare('SELECT * FROM accounts WHERE id=?').get(ctx.id);
    if (!account) throw new ApiError(401, 'unauthorized', 'account not found');
    const since = Date.now() - 30 * 86400000;
    const gens = db.prepare('SELECT count(*) AS n, max(received_at) AS last FROM generations ' +
      'WHERE subject_kind=? AND subject_id=? AND received_at>=?')
      .get('account', ctx.id, since);
    const creds = db.prepare('SELECT count(*) AS n, max(issued_at) AS last FROM issued_credentials ' +
      'WHERE subject_kind=? AND subject_id=? AND revoked_at IS NULL')
      .get('account', ctx.id);
    sendJson(res, 200, {
      account: accountPayload(account),
      usage: {
        generations30d: Number(gens.n),
        lastGenerationAt: gens.last ? iso(gens.last) : null,
        credentialsActive: Number(creds.n),
        lastCredentialIssuedAt: creds.last ? iso(creds.last) : null,
      },
    });
  }

  function meDelete({ res, ctx, ip }) {
    const now = Date.now();
    db.exec('BEGIN');
    try {
      db.prepare("UPDATE accounts SET status='deleted', deleted_at=?, updated_at=? WHERE id=?")
        .run(now, now, ctx.id);
      // 注销后生成记录与账号脱钩：只保留计数价值，不留身份。
      db.prepare("UPDATE generations SET subject_id='deleted' WHERE subject_kind='account' AND subject_id=?")
        .run(ctx.id);
      db.prepare("UPDATE issued_credentials SET revoked_at=? WHERE subject_kind='account' AND subject_id=? AND revoked_at IS NULL")
        .run(now, ctx.id);
      revokeSubject(db, 'account', ctx.id, now);
      audit(db, { actorKind: 'account', actorId: ctx.id, app: ctx.app, action: 'account.delete',
        ipHash: ipHashOf(ip) });
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
    sendJson(res, 200, { ok: true });
  }

  // ───────── 凭据签发 ─────────
  async function issueCredential({ req, res, ctx, ip }) {
    {
      const body = await readJson(req, { limit: 4096 });
      const v = requireOnly(body, {
        vendor: { type: 'string', min: 1, max: 32, required: true },
        machineHint: { type: 'string', max: 64 },
      });
      if (!Object.hasOwn(cfg.vendors, v.vendor)) throw new ApiError(400, 'invalid_argument', 'unknown vendor');
      if (!hit('issue-sub', ctx.kind + ':' + ctx.id, 10, 3600000)) throw rateLimited();
      if (!masterKey) throw new ApiError(409, 'no_credential', 'vendor key not configured');

      const key = activeVendorKey(db, { app: ctx.app, vendor: v.vendor });
      if (!key) throw new ApiError(409, 'no_credential', 'vendor key not configured');

      const now = Date.now();
      const recent = db.prepare('SELECT * FROM issued_credentials WHERE app=? AND subject_kind=? ' +
        'AND subject_id=? AND vendor=? AND revoked_at IS NULL AND expires_at>? AND issued_at>? ' +
        'ORDER BY issued_at DESC LIMIT 1')
        .get(ctx.app, ctx.kind, ctx.id, v.vendor, now, now - cfg.credentialReuseSec * 1000);

      let record = recent;
      let apiKey;
      if (record) {
        const used = db.prepare('SELECT * FROM vendor_keys WHERE id=?').get(record.vendor_key_id);
        apiKey = decryptVendorKey(used, masterKey);
        db.prepare('UPDATE issued_credentials SET last_seen_at=? WHERE id=?').run(now, record.id);
      } else {
        apiKey = decryptVendorKey(key, masterKey);
        const id = newId('cred_');
        const expiresAt = now + cfg.credentialTtlSec * 1000;
        db.prepare('INSERT INTO issued_credentials(id,app,subject_kind,subject_id,vendor,vendor_key_id,' +
          'cred_fp,machine_hint,issued_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)')
          .run(id, ctx.app, ctx.kind, ctx.id, v.vendor, key.id, keyFp(apiKey),
            v.machineHint || null, now, expiresAt);
        record = { id, cred_fp: keyFp(apiKey), issued_at: now, expires_at: expiresAt };
        audit(db, { actorKind: ctx.kind, actorId: ctx.id, app: ctx.app, action: 'credential.issue',
          target: v.vendor, ipHash: ipHashOf(ip), detail: { fp: record.cred_fp } });
      }

      sendJson(res, 200, {
        vendor: v.vendor,
        apiKey,
        baseUrl: cfg.vendors[v.vendor].baseUrl,
        issuedAt: iso(record.issued_at),
        expiresAt: iso(record.expires_at),
        fingerprint: record.cred_fp,
      });
    }
  }

  // ───────── 生成记录 ─────────
  async function reportGeneration({ req, res, ctx, ip }) {
    const body = await readJson(req, { limit: 16384 });
    if (!hit('gen-sub', ctx.kind + ':' + ctx.id, 120, 60000)) throw rateLimited();
    const v = requireOnly(body, GENERATION_FIELDS);
    if (cfg.services.length && !cfg.services.includes(v.service)) {
      throw new ApiError(400, 'invalid_argument', 'unknown service', 'service');
    }
    const now = Date.now();
    const id = newId('gen_');
    const inserted = db.prepare('INSERT INTO generations(id,app,generation_id,subject_kind,subject_id,' +
      'service,model,status,error_code,vendor_task_id,width,height,bytes,duration_ms,elapsed_ms,' +
      'client_version,created_at,received_at,ip_hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ' +
      'ON CONFLICT(app, generation_id) DO NOTHING')
      .run(id, ctx.app, v.generationId, ctx.kind, ctx.id, v.service, v.model, v.status,
        v.errorCode === undefined ? null : v.errorCode,
        v.vendorTaskId === undefined ? null : v.vendorTaskId,
        v.width === undefined ? null : v.width,
        v.height === undefined ? null : v.height,
        v.bytes === undefined ? null : v.bytes,
        v.durationMs === undefined ? null : v.durationMs,
        v.elapsedMs === undefined ? null : v.elapsedMs,
        v.clientVersion === undefined ? null : v.clientVersion,
        v.createdAt === undefined ? now : v.createdAt,
        now, ipHashOf(ip));

    if (Number(inserted.changes) === 0) {
      const existing = db.prepare('SELECT id, received_at FROM generations WHERE app=? AND generation_id=?')
        .get(ctx.app, v.generationId);
      // 重放是成功：200 + duplicate:true，不新增记录（客户端据此把队列标 sent）。
      sendJson(res, 200, { id: existing.id, receivedAt: iso(existing.received_at), duplicate: true });
      return;
    }
    sendJson(res, 201, { id, receivedAt: iso(now), duplicate: false });
  }

  function listGenerations({ res, ctx, url }) {
    const status = url.searchParams.get('status');
    if (status && !['succeeded', 'failed', 'canceled', 'running'].includes(status)) {
      throw new ApiError(400, 'invalid_argument', 'unknown status');
    }
    const model = url.searchParams.get('model');
    const from = toMs(url.searchParams.get('from'));
    const to = toMs(url.searchParams.get('to'));
    const limit = Math.min(Math.max(Number(url.searchParams.get('limit')) || 50, 1), 200);
    const where = ['subject_kind=?', 'subject_id=?'];
    const args = [ctx.kind, ctx.id];
    if (status) { where.push('status=?'); args.push(status); }
    if (model) { where.push('model=?'); args.push(model); }
    if (from !== null) { where.push('received_at>=?'); args.push(from); }
    if (to !== null) { where.push('received_at<=?'); args.push(to); }
    const rows = db.prepare('SELECT id, app, generation_id, service, model, status, error_code, ' +
      'vendor_task_id, width, height, bytes, duration_ms, elapsed_ms, client_version, created_at, ' +
      'received_at FROM generations WHERE ' + where.join(' AND ') + ' ORDER BY received_at DESC LIMIT ?')
      .all(...args, limit);
    sendJson(res, 200, {
      count: rows.length,
      generations: rows.map((r) => ({
        id: r.id,
        generationId: r.generation_id,
        app: r.app,
        service: r.service,
        model: r.model,
        status: r.status,
        errorCode: r.error_code,
        vendorTaskId: r.vendor_task_id,
        width: r.width,
        height: r.height,
        bytes: r.bytes,
        durationMs: r.duration_ms,
        elapsedMs: r.elapsed_ms,
        clientVersion: r.client_version,
        createdAt: iso(r.created_at),
        receivedAt: iso(r.received_at),
      })),
    });
  }

  function toMs(value) {
    if (!value) return null;
    if (/^\d+$/.test(value)) return Number(value);
    const ms = Date.parse(value);
    return Number.isFinite(ms) ? ms : null;
  }

  // ───────── 只读运维接口（ADMIN_TOKEN_SHA256 为空则整组 404） ─────────
  function adminStats({ res, url }) {
    const days = Math.min(Math.max(Number(url.searchParams.get('days')) || 7, 1), 90);
    const since = Date.now() - days * 86400000;
    const rows = db.prepare("SELECT strftime('%Y-%m-%d', received_at/1000, 'unixepoch') AS d, app, " +
      "count(*) AS n, sum(status='failed') AS failed, " +
      'round(avg(coalesce(duration_ms,0))/1000.0,1) AS avg_sec, ' +
      'count(DISTINCT subject_id) AS subjects FROM generations WHERE received_at>=? ' +
      'GROUP BY d, app ORDER BY d DESC').all(since);
    sendJson(res, 200, {
      days,
      rows: rows.map((r) => ({ date: r.d, app: r.app, total: Number(r.n), failed: Number(r.failed),
        avgDurationSec: Number(r.avg_sec), subjects: Number(r.subjects) })),
    });
  }

  function adminGenerations({ res, url }) {
    const app = url.searchParams.get('app');
    if (app && !APPS.includes(app)) throw new ApiError(400, 'invalid_argument', 'unknown app');
    const limit = Math.min(Math.max(Number(url.searchParams.get('limit')) || 50, 1), 200);
    const before = toMs(url.searchParams.get('before'));
    const where = [];
    const args = [];
    if (app) { where.push('app=?'); args.push(app); }
    if (before !== null) { where.push('received_at<?'); args.push(before); }
    const sql = 'SELECT id, app, service, model, status, error_code, vendor_task_id, width, height, ' +
      'bytes, duration_ms, elapsed_ms, client_version, received_at FROM generations' +
      (where.length ? ' WHERE ' + where.join(' AND ') : '') + ' ORDER BY received_at DESC LIMIT ?';
    const rows = db.prepare(sql).all(...args, limit);
    sendJson(res, 200, {
      count: rows.length,
      generations: rows.map((r) => ({
        id: r.id, app: r.app, service: r.service, model: r.model, status: r.status,
        errorCode: r.error_code, vendorTaskId: r.vendor_task_id, width: r.width, height: r.height,
        bytes: r.bytes, durationMs: r.duration_ms, elapsedMs: r.elapsed_ms,
        clientVersion: r.client_version, receivedAt: iso(r.received_at),
      })),
    });
  }

  // ───────── 安装包下载（线上由 nginx /dl/ 直发，这里是本机联调与兜底） ─────────
  function download({ req, res, params }) {
    const [app, channel, file] = params;
    if (!APPS.includes(app) || !CHANNELS.includes(channel) || file.includes('..')) {
      throw new ApiError(404, 'not_found', 'no file');
    }
    const full = resolve(cfg.packagesRoot, app, channel, file);
    if (!full.startsWith(resolve(cfg.packagesRoot) + sep) || !existsSync(full)) {
      throw new ApiError(404, 'not_found', 'no file');
    }
    const stat = statSync(full);
    if (!stat.isFile()) throw new ApiError(404, 'not_found', 'no file');
    let start = 0;
    let end = stat.size - 1;
    let status = 200;
    const range = /^bytes=(\d*)-(\d*)$/.exec(String(req.headers.range || ''));
    if (range) {
      if (range[1]) start = Number(range[1]);
      if (range[2]) end = Number(range[2]);
      if (start > end || start >= stat.size) {
        res.writeHead(416, { 'Content-Range': 'bytes */' + stat.size });
        res.end();
        return;
      }
      end = Math.min(end, stat.size - 1);
      status = 206;
    }
    const headers = {
      'Content-Type': 'application/octet-stream',
      'Content-Length': end - start + 1,
      'Accept-Ranges': 'bytes',
      'Cache-Control': 'public, max-age=300',
    };
    if (status === 206) headers['Content-Range'] = 'bytes ' + start + '-' + end + '/' + stat.size;
    res.writeHead(status, headers);
    createReadStream(full, { start, end }).pipe(res);
  }

  const routes = [
    { m: 'GET', re: /^\/healthz$/, zone: 'health', ip: [600, 60000], h: healthz },
    { m: 'GET', re: /^\/v1\/releases\/([a-z]+)\/latest$/, zone: 'release', ip: [120, 60000], h: releases },
    { m: 'GET', re: /^\/v1\/models$/, zone: 'models', ip: [120, 60000], h: models },
    { m: 'POST', re: /^\/v1\/devices\/register$/, zone: 'device', ip: [10, 60000], h: deviceRegister },
    { m: 'POST', re: /^\/v1\/auth\/register$/, zone: 'register', ip: [5, 3600000], h: authRegister },
    { m: 'POST', re: /^\/v1\/auth\/login$/, zone: 'login', ip: [20, 60000], h: authLogin },
    { m: 'POST', re: /^\/v1\/auth\/refresh$/, zone: 'refresh', ip: [60, 60000], h: authRefresh },
    { m: 'POST', re: /^\/v1\/auth\/logout$/, zone: 'logout', auth: 'any', h: authLogout },
    { m: 'GET', re: /^\/v1\/accounts\/me$/, zone: 'me', auth: 'account', h: meGet },
    { m: 'DELETE', re: /^\/v1\/accounts\/me$/, zone: 'me', auth: 'account', h: meDelete },
    { m: 'POST', re: /^\/v1\/credentials\/issue$/, zone: 'issue', auth: 'any', h: issueCredential },
    { m: 'POST', re: /^\/v1\/generations$/, zone: 'gen', auth: 'any', h: reportGeneration },
    { m: 'GET', re: /^\/v1\/generations$/, zone: 'gen', auth: 'any', h: listGenerations },
    { m: 'GET', re: /^\/v1\/admin\/stats$/, zone: 'admin', auth: 'admin', h: adminStats },
    { m: 'GET', re: /^\/v1\/admin\/generations$/, zone: 'admin', auth: 'admin', h: adminGenerations },
    { m: 'GET', re: /^\/dl\/([a-z0-9]+)\/([a-z0-9]+)\/([A-Za-z0-9._-]+)$/, zone: 'dl', ip: [600, 60000], h: download },
  ];

  async function handle(req, res) {
    const started = Date.now();
    const requestId = 'req_' + randomBytes(8).toString('hex');
    res.setHeader('X-Request-Id', requestId);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    const url = new URL(req.url, 'http://internal');
    const ip = clientIp(req);
    let ctx = null;
    try {
      if (!hit('global', ip, 600, 60000)) throw rateLimited();
      let matched = null;
      for (const route of routes) {
        if (route.m !== req.method) continue;
        const m = route.re.exec(url.pathname);
        if (m) { matched = { route, params: m.slice(1) }; break; }
      }
      if (!matched) throw new ApiError(404, 'not_found', 'no route');
      const { route, params } = matched;
      if (route.ip && !hit(route.zone, ip, route.ip[0], route.ip[1])) throw rateLimited();
      if (req.method !== 'POST' && Number(req.headers['content-length'] || 0) > 0) {
        throw new ApiError(400, 'invalid_argument', 'body not allowed');
      }
      if (route.auth === 'any' || route.auth === 'account') {
        const row = verifyAccessToken(db, bearerOf(req));
        ctx = { kind: row.subject_kind, id: row.subject_id, app: row.app, familyId: row.family_id };
        if (route.auth === 'account' && ctx.kind !== 'account') {
          throw new ApiError(403, 'forbidden', 'account token required');
        }
        if (ctx.kind === 'account') {
          const account = db.prepare('SELECT status FROM accounts WHERE id=?').get(ctx.id);
          if (!account || account.status !== 'active') {
            throw new ApiError(403, 'account_inactive', '账号已停用，不能签发凭据或访问账号接口。');
          }
        }
      } else if (route.auth === 'admin') {
        requireAdmin(req);
      }
      await route.h({ req, res, url, params, ctx, ip, requestId });
    } catch (err) {
      sendError(res, requestId, err);
    }
    const entry = {
      level: 'info', requestId, method: req.method, path: url.pathname,
      status: res.statusCode, bytes: Number(res.getHeader('content-length') || 0),
      ms: Date.now() - started,
    };
    if (ctx) { entry.app = ctx.app; entry.subjectKind = ctx.kind; entry.subjectId = ctx.id; }
    // 只打元数据：请求体永远不进日志（提示词进 journald 就是泄漏）。
    log(entry);
  }

  const server = createServer((req, res) => { void handle(req, res); });
  return {
    cfg,
    db,
    masterKey,
    server,
    close() {
      sweeper[Symbol.dispose] ? sweeper[Symbol.dispose]() : clearInterval(sweeper);
      server.closeAllConnections?.();
      server.close();
      db.close();
    },
  };
}

// ───────── CLI ─────────
const USAGE = [
  '用法：',
  '  node server.js                          启动服务',
  '  node server.js init                     建库（跑 sql/schema.sql）',
  '  node server.js keygen [--force]         生成主密钥文件（32 字节 base64）',
  '  node server.js vendor-key set --app inkstone --vendor cfgateway [--label main]   从 stdin 读厂商 key',
  '  node server.js vendor-key list --app inkstone',
  '  node server.js account add --app inkstone --username holly        从 stdin 读密码',
  '  node server.js account reset-password --app inkstone --username holly',
  '  node server.js account disable --app inkstone --username holly    停用（不再签发、已有令牌被拒）',
  '  node server.js account enable --app inkstone --username holly     启用',
  '  node server.js admin-token              从 stdin 读 token，输出 sha256（填 ADMIN_TOKEN_SHA256）',
  '  node server.js prune [--days 30]        跑一次 30 天清理',
].join('\n');

function parseFlags(args) {
  const flags = { _: [] };
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = args[i + 1];
      if (next === undefined || next.startsWith('--')) flags[key] = true;
      else { flags[key] = next; i += 1; }
    } else {
      flags._.push(arg);
    }
  }
  return flags;
}

function readStdin() {
  try {
    return readFileSync(0, 'utf8').trim();
  } catch {
    return '';
  }
}

function main(argv) {
  const [cmd, ...rest] = argv;
  const flags = parseFlags(rest);
  const codeDir = import.meta.dirname;
  const cfg = loadConfig({ codeDir });

  if (!cmd) {
    const app = createApp({ codeDir });
    app.server.listen(cfg.port, cfg.bind, () => {
      process.stdout.write(JSON.stringify({
        at: new Date().toISOString(), level: 'info', msg: 'listening',
        bind: cfg.bind, port: cfg.port, db: cfg.dbPath,
        masterKey: app.masterKey ? 'loaded' : 'missing',
        packages: cfg.packagesRoot,
      }) + '\n');
    });
    const shutdown = () => {
      app.server.close(() => {
        app.db.close();
        process.exit(0);
      });
    };
    process.on('SIGTERM', shutdown);
    process.on('SIGINT', shutdown);
    return;
  }

  if (cmd === 'keygen') {
    mkdirSync(dirname(cfg.masterKeyFile), { recursive: true });
    if (existsSync(cfg.masterKeyFile) && !flags.force) {
      process.stderr.write('master key already exists: ' + cfg.masterKeyFile + '（加 --force 覆盖，会让已入库的厂商 key 全部解不开）\n');
      process.exitCode = 1;
      return;
    }
    writeFileSync(cfg.masterKeyFile, randomBytes(32).toString('base64') + '\n', { mode: 0o600 });
    process.stdout.write('master key written: ' + cfg.masterKeyFile + '\n立刻抄进密码管理器；丢了厂商 key 全解不开。\n');
    return;
  }

  if (cmd === 'init') {
    const db = openDb(cfg);
    const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all();
    process.stdout.write('db ready: ' + cfg.dbPath + '\ntables: ' + tables.map((t) => t.name).join(', ') + '\n');
    db.close();
    return;
  }

  if (cmd === 'vendor-key') {
    const db = openDb(cfg);
    const sub = flags._[0];
    const app = flags.app;
    const vendor = flags.vendor;
    if (!APPS.includes(app) || !vendor) {
      process.stderr.write('需要 --app inkstone|starmix 与 --vendor <name>\n');
      process.exitCode = 1;
      return;
    }
    if (sub === 'set') {
      const masterKey = loadMasterKey(cfg);
      if (!masterKey) {
        process.stderr.write('缺主密钥：先跑 node server.js keygen 或设 MASTER_KEY_FILE\n');
        process.exitCode = 1;
        return;
      }
      const plaintext = readStdin();
      if (!plaintext) {
        process.stderr.write('从 stdin 读厂商 key，例：Get-Content key.txt | node server.js vendor-key set ...\n');
        process.exitCode = 1;
        return;
      }
      const out = setVendorKey(db, cfg, masterKey, { app, vendor, plaintext, label: flags.label || null });
      process.stdout.write('vendor key active: ' + out.id + ' fp=' + out.fp + '\n');
      return;
    }
    if (sub === 'list') {
      const rows = db.prepare('SELECT id, vendor, key_fp, status, retire_at, created_at FROM vendor_keys ' +
        'WHERE app=? ORDER BY created_at DESC').all(app);
      process.stdout.write(rows.length ? rows.map((r) => [r.id, r.vendor, r.key_fp, r.status,
        new Date(Number(r.created_at)).toISOString()].join('\t')).join('\n') + '\n' : 'no vendor keys\n');
      db.close();
      return;
    }
    process.stderr.write('未知子命令：vendor-key ' + (sub || '') + '\n');
    process.exitCode = 1;
    return;
  }

  if (cmd === 'account') {
    const db = openDb(cfg);
    const sub = flags._[0];
    const app = flags.app;
    const username = flags.username;
    if (!APPS.includes(app) || !username) {
      process.stderr.write('需要 --app inkstone|starmix 与 --username <name>\n');
      process.exitCode = 1;
      return;
    }
    const lower = String(username).toLowerCase();
    if (sub === 'add') {
      const password = readStdin();
      if (password.length < 10) {
        process.stderr.write('密码至少 10 字符，从 stdin 读\n');
        process.exitCode = 1;
        return;
      }
      const now = Date.now();
      const id = newId('acc_');
      db.prepare('INSERT INTO accounts(id,app,username,username_lower,password_hash,status,created_at,updated_at) ' +
        'VALUES(?,?,?,?,?,?,?,?)')
        .run(id, app, username, lower, hashPassword(password), 'active', now, now);
      process.stdout.write('account created: ' + id + '\n');
      db.close();
      return;
    }
    if (sub === 'disable' || sub === 'enable') {
      const out = setAccountStatus(db, { app, username, status: sub === 'disable' ? 'disabled' : 'active' });
      if (!out) {
        process.stderr.write('账号不存在\n');
        process.exitCode = 1;
        return;
      }
      if (out.refused) {
        process.stderr.write('账号已注销，不能改状态\n');
        process.exitCode = 1;
        return;
      }
      process.stdout.write('account ' + (sub === 'disable' ? 'disabled' : 'enabled') + ': ' + out.id +
        (out.changed && sub === 'disable' ? '（已发出的模型密钥不撤销，按有效期自然到期）'
          : out.changed ? '' : '（本来就是该状态）') + '\n');
      db.close();
      return;
    }
    if (sub === 'reset-password') {
      const password = readStdin();
      if (password.length < 10) {
        process.stderr.write('密码至少 10 字符，从 stdin 读\n');
        process.exitCode = 1;
        return;
      }
      const row = db.prepare('SELECT id FROM accounts WHERE app=? AND username_lower=?').get(app, lower);
      if (!row) {
        process.stderr.write('账号不存在\n');
        process.exitCode = 1;
        return;
      }
      db.prepare('UPDATE accounts SET password_hash=?, updated_at=? WHERE id=?')
        .run(hashPassword(password), Date.now(), row.id);
      revokeSubject(db, 'account', row.id);
      audit(db, { actorKind: 'system', app, action: 'account.reset_password', target: row.id });
      process.stdout.write('password reset: ' + row.id + '（该账号所有令牌已撤销）\n');
      db.close();
      return;
    }
    process.stderr.write('未知子命令：account ' + (sub || '') + '\n');
    process.exitCode = 1;
    return;
  }

  if (cmd === 'admin-token') {
    const token = readStdin();
    if (!token) {
      process.stderr.write('从 stdin 读 token\n');
      process.exitCode = 1;
      return;
    }
    process.stdout.write(sha256hex(token) + '\n');
    return;
  }

  if (cmd === 'prune') {
    const db = openDb(cfg);
    const days = Number(flags.days) || Math.round(cfg.generationRetentionSec / 86400);
    const out = prune(db, { retentionMs: days * 86400000 });
    process.stdout.write(JSON.stringify({ at: new Date().toISOString(), days, cut: out.cut,
      deleted: { generations: out.generations, credentials: out.credentials,
        tokens: out.tokens, audit: out.audit } }) + '\n');
    db.close();
    return;
  }

  process.stderr.write('未知命令：' + cmd + '\n' + USAGE + '\n');
  process.exitCode = 2;
}

const entry = process.argv[1] ? resolve(process.argv[1]) : '';
if (entry === fileURLToPath(import.meta.url)) main(process.argv.slice(2));
