// node --test —— 覆盖：注册/登录/刷新、幂等重放、非白名单字段拒收、凭据签发、30 天清理。
import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { createApp } from '../server.js';
import { prune, setAccountStatus, setVendorKey } from '../lib/db.js';
import { sha256hex } from '../lib/crypto.js';

const codeDir = resolve(import.meta.dirname, '..');
const dataDir = mkdtempSync(join(tmpdir(), 'inkstone-api-test-'));
const masterKeyFile = join(dataDir, 'master.key');
writeFileSync(masterKeyFile, randomBytes(32).toString('base64') + '\n', { mode: 0o600 });

// 独立的 config.json：不吃用户自己的配置，同时把 channels/vendors/models 走一遍真实加载。
const configFile = join(dataDir, 'config.json');
writeFileSync(configFile, JSON.stringify({
  dataDir,
  dbPath: join(dataDir, 'app.db'),
  masterKeyFile,
  vendors: { cfgateway: { baseUrl: 'https://cf.api.fan' } },
  services: ['cfgateway', 'minimax'],
  models: [
    { id: 'gpt-6.2-sol', service: 'cfgateway', displayName: 'GPT', vendorModel: 'gpt-6.2-sol', enabled: true },
    { id: 'gemini-4-neon', service: 'cfgateway', displayName: 'Gemini', vendorModel: 'gemini-4-neon', enabled: true },
    { id: 'deepseek-flash', service: 'cfgateway', displayName: 'DeepSeek', vendorModel: 'deepseek-flash', enabled: true },
  ],
}));

let app;
let base;

before(async () => {
  app = createApp({
    codeDir,
    env: {
      ...process.env,
      CONFIG_FILE: configFile,
      DATA_DIR: dataDir,
      MASTER_KEY_FILE: masterKeyFile,
      BIND: '127.0.0.1',
      PORT: '0',
      LOG_LEVEL: 'silent',
    },
  });
  await new Promise((done) => app.server.listen(0, '127.0.0.1', done));
  base = 'http://127.0.0.1:' + app.server.address().port;
  app.cfg.publicBaseUrl = base; // 端口是 0 随机分配的，清单里的绝对地址按实际端口拼
});

after(() => {
  app.close();
  rmSync(dataDir, { recursive: true, force: true });
});

async function api(path, { method = 'GET', body, token, headers = {} } = {}) {
  const res = await fetch(base + path, {
    method,
    headers: {
      ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
      ...(token ? { authorization: 'Bearer ' + token } : {}),
      ...headers,
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
  return { status: res.status, body: json, headers: res.headers };
}

const PASSWORD = 'correct-horse-1';

async function loginUser(username = 'alice', password = PASSWORD, appId = 'inkstone') {
  const res = await api('/v1/auth/login', { method: 'POST', body: { app: appId, username, password } });
  assert.equal(res.status, 200, 'login failed: ' + JSON.stringify(res.body));
  return res.body;
}

test('空库启动：健康检查、releases 清单、安装包下载、模型清单', async () => {
  const health = await api('/healthz');
  assert.equal(health.status, 200);
  assert.equal(health.body.dbOk, true);

  const rel = await api('/v1/releases/stable/latest?app=inkstone');
  assert.equal(rel.status, 200);
  assert.equal(rel.body.version, '0.3.4');
  assert.match(rel.body.url, /\/dl\/inkstone\/stable\/Inkstone-Setup-0\.3\.4\.exe$/);

  const manifest = JSON.parse(readFileSync(join(codeDir, 'releases', 'inkstone', 'stable', 'manifest.json'), 'utf8'));
  assert.equal(rel.body.sha256, manifest.releases[0].sha256);
  assert.equal(rel.body.size, manifest.releases[0].size);

  const dl = await fetch(rel.body.url);
  assert.equal(dl.status, 200);
  assert.equal(Number(dl.headers.get('content-length')), manifest.releases[0].size);
  const busted = await dl.arrayBuffer();
  assert.equal(busted.byteLength, manifest.releases[0].size);

  const ranged = await fetch(rel.body.url, { headers: { Range: 'bytes=0-9' } });
  assert.equal(ranged.status, 206);
  assert.equal(ranged.headers.get('content-range'), 'bytes 0-9/' + manifest.releases[0].size);

  const etag = rel.headers.get('etag');
  const notModified = await fetch(base + '/v1/releases/stable/latest?app=inkstone', { headers: { 'if-none-match': etag } });
  assert.equal(notModified.status, 304);

  const models = await api('/v1/models');
  assert.equal(models.status, 200);
  assert.ok(models.body.models.length >= 3);

  assert.equal((await api('/v1/releases/stable/latest?app=nope')).status, 400);
  assert.equal((await api('/v1/releases/stable/latest?app=starmix')).status, 200);
});

test('注册 → 登录 → 刷新；宽限期内重放不踢人，宽限外重放整族撤销', async () => {
  const reg = await api('/v1/auth/register', {
    method: 'POST', body: { app: 'inkstone', username: 'alice', password: PASSWORD },
  });
  assert.equal(reg.status, 201);
  assert.equal(reg.body.account.username, 'alice');

  const dup = await api('/v1/auth/register', {
    method: 'POST', body: { app: 'inkstone', username: 'ALICE', password: PASSWORD },
  });
  assert.equal(dup.status, 409);
  assert.equal(dup.body.error.code, 'conflict');

  const shortPw = await api('/v1/auth/register', {
    method: 'POST', body: { app: 'inkstone', username: 'bobby', password: 'short' },
  });
  assert.equal(shortPw.status, 400);

  const first = await loginUser();
  assert.ok(first.accessToken && first.refreshToken);

  const me = await api('/v1/accounts/me', { token: first.accessToken });
  assert.equal(me.status, 200);
  assert.equal(me.body.account.username, 'alice');

  const wrong = await api('/v1/auth/login', {
    method: 'POST', body: { app: 'inkstone', username: 'alice', password: 'wrong-password-1' },
  });
  assert.equal(wrong.status, 401);
  assert.equal(wrong.body.error.code, 'unauthorized');

  const second = await api('/v1/auth/refresh', { method: 'POST', body: { refreshToken: first.refreshToken } });
  assert.equal(second.status, 200);
  assert.notEqual(second.body.refreshToken, first.refreshToken);

  // 60 秒宽限：旧 refresh 再用一次 → 200，不撤族
  const graced = await api('/v1/auth/refresh', { method: 'POST', body: { refreshToken: first.refreshToken } });
  assert.equal(graced.status, 200);
  assert.equal(graced.body.graced, true);
  assert.equal((await api('/v1/accounts/me', { token: graced.body.accessToken })).status, 200);

  // 把已轮换的 refresh 的撤销时间推到 2 分钟前，重放 → token_reuse 且整族失效
  const third = await api('/v1/auth/refresh', { method: 'POST', body: { refreshToken: graced.body.refreshToken } });
  assert.equal(third.status, 200);
  app.db.prepare('UPDATE auth_tokens SET revoked_at=? WHERE token_hash=?')
    .run(Date.now() - 120000, sha256hex(graced.body.refreshToken));

  const reused = await api('/v1/auth/refresh', { method: 'POST', body: { refreshToken: graced.body.refreshToken } });
  assert.equal(reused.status, 401);
  assert.equal(reused.body.error.code, 'token_reuse');
  assert.equal((await api('/v1/accounts/me', { token: third.body.accessToken })).status, 401);

  const fresh = await loginUser();
  const out = await api('/v1/auth/logout', { method: 'POST', token: fresh.accessToken });
  assert.equal(out.status, 200);
  assert.equal((await api('/v1/accounts/me', { token: fresh.accessToken })).status, 401);
});

test('生成记录：白名单以外的字段 400，同一幂等键重放 200 duplicate:true', async () => {
  const { accessToken } = await loginUser();
  const gen = {
    generationId: 'job_7f3c1a2b9d',
    service: 'cfgateway',
    model: 'gpt-4o',
    status: 'succeeded',
    vendorTaskId: 'task_9',
    width: 1280,
    height: 720,
    bytes: 5242880,
    durationMs: 41000,
    elapsedMs: 58000,
    clientVersion: '0.3.4',
    createdAt: new Date().toISOString(),
  };

  const first = await api('/v1/generations', { method: 'POST', token: accessToken, body: gen });
  assert.equal(first.status, 201);
  assert.equal(first.body.duplicate, false);

  const replay = await api('/v1/generations', { method: 'POST', token: accessToken, body: gen });
  assert.equal(replay.status, 200);
  assert.equal(replay.body.duplicate, true);
  assert.equal(replay.body.id, first.body.id);
  assert.equal(Number(app.db.prepare('SELECT count(*) AS n FROM generations').get().n), 1);

  for (const forbidden of [{ prompt: '画一只猫' }, { title: '第一章' }, { text: '正文片段' }, { params: {} }]) {
    const res = await api('/v1/generations', {
      method: 'POST', token: accessToken,
      body: { ...gen, generationId: 'job_' + randomBytes(4).toString('hex'), ...forbidden },
    });
    assert.equal(res.status, 400);
    assert.equal(res.body.error.code, 'forbidden_field');
    assert.ok(Object.keys(res.body.error).includes('field'));
  }

  const unknown = await api('/v1/generations', {
    method: 'POST', token: accessToken,
    body: { ...gen, generationId: 'job_unknown1', surface: 'compose_segment' },
  });
  assert.equal(unknown.status, 400);
  assert.equal(unknown.body.error.code, 'unknown_field');

  // 想用嵌套对象藏字段：深度闸先拒（readJson 允许 2 层，这里到 3 层）
  const deep = await api('/v1/generations', {
    method: 'POST', token: accessToken,
    body: { ...gen, generationId: 'job_deep0001', meta: { a: 1 } },
  });
  assert.equal(deep.status, 400);
  assert.equal(deep.body.error.code, 'invalid_argument');

  const nested = await api('/v1/generations', {
    method: 'POST', token: accessToken,
    body: { ...gen, generationId: 'job_nested01', model: { a: 1 } },
  });
  assert.equal(nested.status, 400);
  assert.equal(nested.body.error.code, 'invalid_argument');

  const badStatus = await api('/v1/generations', {
    method: 'POST', token: accessToken, body: { ...gen, generationId: 'job_badstatus', status: 'done' },
  });
  assert.equal(badStatus.status, 400);

  const badService = await api('/v1/generations', {
    method: 'POST', token: accessToken, body: { ...gen, generationId: 'job_badservice', service: 'nope' },
  });
  assert.equal(badService.status, 400);

  const list = await api('/v1/generations?model=gpt-4o', { token: accessToken });
  assert.equal(list.status, 200);
  assert.equal(list.body.count, 1);
  assert.equal(list.body.generations[0].generationId, 'job_7f3c1a2b9d');
  assert.equal(list.body.generations[0].ipHash, undefined);

  const empty = await api('/v1/generations?model=unknown-model', { token: accessToken });
  assert.equal(empty.body.count, 0);

  const noAuth = await api('/v1/generations', { method: 'POST', body: gen });
  assert.equal(noAuth.status, 401);
});

test('凭据签发：同一主体复用在 24 小时窗口内只留一条，设备主体也能签发', async () => {
  const { accessToken } = await loginUser();
  const plaintext = 'sk-test-' + randomBytes(8).toString('hex');
  setVendorKey(app.db, app.cfg, app.masterKey, { app: 'inkstone', vendor: 'cfgateway', plaintext });

  const first = await api('/v1/credentials/issue', {
    method: 'POST', token: accessToken, body: { vendor: 'cfgateway', machineHint: 'a1b2c3d4e5f60718' },
  });
  assert.equal(first.status, 200);
  assert.equal(first.body.apiKey, plaintext);
  assert.equal(first.body.baseUrl, 'https://cf.api.fan');
  assert.equal(first.body.fingerprint.length, 16);

  const again = await api('/v1/credentials/issue', {
    method: 'POST', token: accessToken, body: { vendor: 'cfgateway' },
  });
  assert.equal(again.status, 200);
  assert.equal(again.body.issuedAt, first.body.issuedAt);
  assert.equal(again.body.fingerprint, first.body.fingerprint);
  assert.equal(Number(app.db.prepare('SELECT count(*) AS n FROM issued_credentials').get().n), 1);

  const badVendor = await api('/v1/credentials/issue', {
    method: 'POST', token: accessToken, body: { vendor: 'not-a-vendor' },
  });
  assert.equal(badVendor.status, 400);

  const noAuth = await api('/v1/credentials/issue', { method: 'POST', body: { vendor: 'cfgateway' } });
  assert.equal(noAuth.status, 401);

  const secret = randomBytes(32).toString('base64url');
  const dev = await api('/v1/devices/register', {
    method: 'POST', body: { app: 'inkstone', deviceSecret: secret, label: 'Windows 11 x64' },
  });
  assert.equal(dev.status, 200);
  assert.ok(dev.body.deviceId.startsWith('dev_'));

  const devAgain = await api('/v1/devices/register', {
    method: 'POST', body: { app: 'inkstone', deviceSecret: secret },
  });
  assert.equal(devAgain.body.deviceId, dev.body.deviceId, '同 deviceSecret 必须返回同一 deviceId');
  assert.notEqual(devAgain.body.deviceToken, dev.body.deviceToken);

  const deviceIssue = await api('/v1/credentials/issue', {
    method: 'POST', token: devAgain.body.deviceToken, body: { vendor: 'cfgateway' },
  });
  assert.equal(deviceIssue.status, 200);
  assert.equal(deviceIssue.body.apiKey, plaintext);

  // 匿名设备不能碰账号接口
  assert.equal((await api('/v1/accounts/me', { token: devAgain.body.deviceToken })).status, 403);

  const rows = app.db.prepare('SELECT count(*) AS n FROM issued_credentials').get();
  assert.equal(Number(rows.n), 2, '账号与设备各一条');
});

test('30 天清理：窗口外的生成记录与审计删除，窗口内保留', async () => {
  const now = Date.now();
  const old = now - 31 * 86400000;
  app.db.prepare('INSERT INTO generations(id,app,generation_id,subject_kind,subject_id,service,model,status,created_at,received_at) ' +
    'VALUES(?,?,?,?,?,?,?,?,?,?)')
    .run('gen_old_row', 'inkstone', 'job_old_record', 'account', 'acc_gone', 'cfgateway', 'gpt-4o', 'succeeded', old, old);
  app.db.prepare('INSERT INTO audit_log(at,actor_kind,action) VALUES(?,?,?)')
    .run(old, 'system', 'old.audit');

  const out = prune(app.db, { now, retentionMs: 30 * 86400000 });
  assert.ok(out.generations >= 1);
  assert.ok(out.audit >= 1);
  assert.equal(Number(app.db.prepare("SELECT count(*) AS n FROM generations WHERE id='gen_old_row'").get().n), 0);
  assert.equal(Number(app.db.prepare("SELECT count(*) AS n FROM audit_log WHERE action='old.audit'").get().n), 0);
  assert.equal(Number(app.db.prepare("SELECT count(*) AS n FROM generations WHERE generation_id='job_7f3c1a2b9d'").get().n), 1);
  assert.equal(app.db.prepare("SELECT status FROM accounts WHERE username_lower='alice'").get().status, 'active');
});

test('/v1/models 返回的三条与客户端三条线路、config.json 一致', async () => {
  const res = await api('/v1/models');
  assert.equal(res.status, 200);
  const served = res.body.models.map((m) => m.id);
  assert.deepEqual(served, ['gpt-6.2-sol', 'gemini-4-neon', 'deepseek-flash']);
  for (const m of res.body.models) {
    assert.equal(m.service, 'cfgateway');
    assert.equal(m.vendorModel, m.id, '网关直接吃这个名字');
    assert.ok(['GPT', 'Gemini', 'DeepSeek'].includes(m.displayName));
  }
  // 线上真正吃的是 config.json，接口与它必须一致（不然设置页两套并列又对不上）
  const onDisk = JSON.parse(readFileSync(join(codeDir, 'config.json'), 'utf8'));
  assert.deepEqual(onDisk.models.map((m) => m.id), served);
  assert.deepEqual(app.cfg.models.map((m) => m.id), served);
});

test('停用 / 启用账号：停用后签发与账号接口都被拒，启用后恢复', async () => {
  setVendorKey(app.db, app.cfg, app.masterKey,
    { app: 'inkstone', vendor: 'cfgateway', plaintext: 'sk-disable-' + randomBytes(8).toString('hex') });
  await api('/v1/auth/register', {
    method: 'POST', body: { app: 'inkstone', username: 'carol', password: PASSWORD },
  });
  const { accessToken } = await loginUser('carol');
  const ok = await api('/v1/credentials/issue', { method: 'POST', token: accessToken, body: { vendor: 'cfgateway' } });
  assert.equal(ok.status, 200);

  const off = setAccountStatus(app.db, { app: 'inkstone', username: 'CAROL', status: 'disabled' });
  assert.equal(off.changed, true);
  assert.equal(setAccountStatus(app.db, { app: 'inkstone', username: 'carol', status: 'disabled' }).changed, false);

  const denied = await api('/v1/credentials/issue', { method: 'POST', token: accessToken, body: { vendor: 'cfgateway' } });
  assert.equal(denied.status, 403);
  assert.equal(denied.body.error.code, 'account_inactive');
  assert.match(denied.body.error.message, /停用/);
  assert.ok(denied.body.error.requestId, '错误体形状不变');
  assert.equal((await api('/v1/accounts/me', { token: accessToken })).status, 403);

  const login = await api('/v1/auth/login', { method: 'POST', body: { app: 'inkstone', username: 'carol', password: PASSWORD } });
  assert.equal(login.status, 403);
  assert.equal(login.body.error.code, 'account_inactive');

  // 取舍：停用不撤销已发出的模型密钥，按有效期自然到期
  const live = app.db.prepare('SELECT count(*) AS n FROM issued_credentials WHERE subject_id=? AND revoked_at IS NULL').get(off.id);
  assert.ok(Number(live.n) >= 1);

  assert.equal(setAccountStatus(app.db, { app: 'inkstone', username: 'carol', status: 'active' }).changed, true);
  const back = await api('/v1/credentials/issue', { method: 'POST', token: accessToken, body: { vendor: 'cfgateway' } });
  assert.equal(back.status, 200);
  assert.equal((await api('/v1/auth/login', { method: 'POST', body: { app: 'inkstone', username: 'carol', password: PASSWORD } })).status, 200);

  assert.equal(setAccountStatus(app.db, { app: 'inkstone', username: 'nobody', status: 'disabled' }), null);
  app.db.prepare("UPDATE accounts SET status='deleted' WHERE id=?").run(off.id);
  assert.equal(setAccountStatus(app.db, { app: 'inkstone', username: 'carol', status: 'active' }).refused, 'deleted');
});
