-- sql/schema.sql —— 建库：sqlite3 data/app.db < sql/schema.sql
-- 服务端也会在启动时执行本文件（CREATE IF NOT EXISTS，可重复跑）。
-- 时间统一 INTEGER 毫秒（UTC）。账号识别用 username + password（不绑邮箱）。
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 10000;

CREATE TABLE IF NOT EXISTS schema_meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
INSERT OR IGNORE INTO schema_meta(key, value) VALUES ('schema_version', '1');

-- ───────────── 账号 ─────────────
CREATE TABLE IF NOT EXISTS accounts (
  id            TEXT PRIMARY KEY,            -- 'acc_' + 22 位 hex
  app           TEXT NOT NULL CHECK (app IN ('inkstone','starmix')),
  username      TEXT NOT NULL,               -- 原样保存（展示用）
  username_lower TEXT NOT NULL,              -- 小写归一（唯一约束用）
  password_hash TEXT NOT NULL,               -- scrypt$N$r$p$<salt_b64>$<hash_b64>
  status        TEXT NOT NULL DEFAULT 'active'
                CHECK (status IN ('active','disabled','deleted')),
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL,
  deleted_at    INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_accounts_app_username ON accounts(app, username_lower);
CREATE INDEX IF NOT EXISTS ix_accounts_status ON accounts(status, created_at);

-- ───────────── 令牌（access / refresh / 匿名设备令牌 同表） ─────────────
CREATE TABLE IF NOT EXISTS auth_tokens (
  id           TEXT PRIMARY KEY,
  subject_kind TEXT NOT NULL CHECK (subject_kind IN ('account','device')),
  subject_id   TEXT NOT NULL,
  app          TEXT NOT NULL CHECK (app IN ('inkstone','starmix')),
  kind         TEXT NOT NULL CHECK (kind IN ('access','refresh')),
  token_hash   TEXT NOT NULL,                -- sha256(明文) hex；明文只下发一次
  family_id    TEXT NOT NULL,
  expires_at   INTEGER NOT NULL,
  revoked_at   INTEGER,
  replaced_by  TEXT,
  created_at   INTEGER NOT NULL,
  last_used_at INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_tokens_hash    ON auth_tokens(token_hash);
CREATE INDEX IF NOT EXISTS ix_tokens_subject ON auth_tokens(subject_kind, subject_id, kind, revoked_at);
CREATE INDEX IF NOT EXISTS ix_tokens_family  ON auth_tokens(family_id);
CREATE INDEX IF NOT EXISTS ix_tokens_expiry  ON auth_tokens(expires_at);

-- ───────────── 匿名设备 ─────────────
CREATE TABLE IF NOT EXISTS devices (
  id           TEXT PRIMARY KEY,
  app          TEXT NOT NULL CHECK (app IN ('inkstone','starmix')),
  device_key   TEXT NOT NULL,                -- sha256(客户端 32 字节随机秘密)
  label        TEXT,
  status       TEXT NOT NULL DEFAULT 'active'
               CHECK (status IN ('active','blocked','deleted')),
  created_at   INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_devices_key ON devices(device_key);
CREATE INDEX IF NOT EXISTS ix_devices_seen ON devices(app, last_seen_at);

-- ───────────── 厂商密钥（只存密文） ─────────────
CREATE TABLE IF NOT EXISTS vendor_keys (
  id           TEXT PRIMARY KEY,
  app          TEXT NOT NULL CHECK (app IN ('inkstone','starmix')),
  vendor       TEXT NOT NULL,
  key_cipher   TEXT NOT NULL,                -- v1.<keyid>.<iv>.<tag>.<ct>
  key_fp       TEXT NOT NULL,                -- sha256(明文) 前 16 hex
  label        TEXT,
  status       TEXT NOT NULL DEFAULT 'active'
               CHECK (status IN ('active','retiring','revoked')),
  created_at   INTEGER NOT NULL,
  activated_at INTEGER,
  retire_at    INTEGER,
  revoked_at   INTEGER,
  note         TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_vendor_keys_active
  ON vendor_keys(app, vendor) WHERE status = 'active';
CREATE INDEX IF NOT EXISTS ix_vendor_keys_lookup ON vendor_keys(app, vendor, status);

-- ───────────── 签发记录 ─────────────
CREATE TABLE IF NOT EXISTS issued_credentials (
  id            TEXT PRIMARY KEY,
  app           TEXT NOT NULL CHECK (app IN ('inkstone','starmix')),
  subject_kind  TEXT NOT NULL CHECK (subject_kind IN ('account','device')),
  subject_id    TEXT NOT NULL,
  vendor        TEXT NOT NULL,
  vendor_key_id TEXT NOT NULL,
  cred_fp       TEXT NOT NULL,
  machine_hint  TEXT,
  issued_at     INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL,
  revoked_at    INTEGER,
  last_seen_at  INTEGER
);
CREATE INDEX IF NOT EXISTS ix_cred_subject ON issued_credentials(subject_kind, subject_id, revoked_at);
CREATE INDEX IF NOT EXISTS ix_cred_expiry  ON issued_credentials(expires_at);
CREATE INDEX IF NOT EXISTS ix_cred_vendor  ON issued_credentials(vendor_key_id, revoked_at);

-- ───────────── 生成记录（只元数据，30 天全删） ─────────────
CREATE TABLE IF NOT EXISTS generations (
  id             TEXT PRIMARY KEY,
  app            TEXT NOT NULL CHECK (app IN ('inkstone','starmix')),
  generation_id  TEXT NOT NULL,              -- 客户端幂等键
  subject_kind   TEXT NOT NULL CHECK (subject_kind IN ('account','device')),
  subject_id     TEXT NOT NULL,
  service        TEXT NOT NULL,
  model          TEXT NOT NULL,
  status         TEXT NOT NULL CHECK (status IN ('succeeded','failed','canceled','running')),
  error_code     TEXT,
  vendor_task_id TEXT,
  width          INTEGER,
  height         INTEGER,
  bytes          INTEGER,
  duration_ms    INTEGER,
  elapsed_ms     INTEGER,
  client_version TEXT,
  created_at     INTEGER NOT NULL,
  received_at    INTEGER NOT NULL,           -- 清理依据（可信）
  ip_hash        TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_gen_idem    ON generations(app, generation_id);
CREATE INDEX IF NOT EXISTS ix_gen_received ON generations(received_at);
CREATE INDEX IF NOT EXISTS ix_gen_subject  ON generations(subject_kind, subject_id, received_at);
CREATE INDEX IF NOT EXISTS ix_gen_app_time ON generations(app, received_at);
CREATE INDEX IF NOT EXISTS ix_gen_status   ON generations(status, received_at);

-- ───────────── 审计 ─────────────
CREATE TABLE IF NOT EXISTS audit_log (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  at         INTEGER NOT NULL,
  actor_kind TEXT NOT NULL CHECK (actor_kind IN ('account','device','admin','system')),
  actor_id   TEXT,
  app        TEXT,
  action     TEXT NOT NULL,
  target     TEXT,
  ip_hash    TEXT,
  detail     TEXT
);
CREATE INDEX IF NOT EXISTS ix_audit_at     ON audit_log(at);
CREATE INDEX IF NOT EXISTS ix_audit_action ON audit_log(action, at);
