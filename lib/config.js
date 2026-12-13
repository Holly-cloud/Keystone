import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';

// 结构化配置跟代码走（config.json 进仓库，只放非机密项）；
// 机密与线上路径走环境变量，见 README 与 deploy/api.env.example。
const DEFAULTS = {
  bind: '127.0.0.1',
  port: 8080,
  publicBaseUrl: 'http://127.0.0.1:8080',
  dataDir: 'data',
  dbPath: null,
  masterKeyFile: null,
  packagesRoot: 'releases',
  logLevel: 'info',
  accessTtlSec: 7200,
  refreshTtlSec: 2592000,
  deviceTtlSec: 15552000,
  credentialTtlSec: 2592000,
  credentialReuseSec: 86400,
  generationRetentionSec: 2592000,
  adminTokenSha256: '',
  vendors: {},
  services: [],
  models: [],
};

const NUMBER_KEYS = ['port', 'accessTtlSec', 'refreshTtlSec', 'deviceTtlSec',
  'credentialTtlSec', 'credentialReuseSec', 'generationRetentionSec'];
const STRING_ENV = {
  BIND: 'bind',
  PORT: 'port',
  PUBLIC_BASE_URL: 'publicBaseUrl',
  LOG_LEVEL: 'logLevel',
  ACCESS_TTL_SEC: 'accessTtlSec',
  REFRESH_TTL_SEC: 'refreshTtlSec',
  ADMIN_TOKEN_SHA256: 'adminTokenSha256',
};

function abs(codeDir, p) {
  return resolve(codeDir, p);
}

export function loadConfig({ codeDir = process.cwd(), env = process.env } = {}) {
  const configPath = abs(codeDir, env.CONFIG_FILE || 'config.json');
  const file = existsSync(configPath) ? JSON.parse(readFileSync(configPath, 'utf8')) : {};
  const cfg = { ...DEFAULTS, ...file };

  for (const [envKey, key] of Object.entries(STRING_ENV)) {
    if (env[envKey] !== undefined && env[envKey] !== '') cfg[key] = env[envKey];
  }
  for (const key of NUMBER_KEYS) cfg[key] = Number(cfg[key]);

  cfg.codeDir = resolve(codeDir);
  cfg.configPath = configPath;
  cfg.dataDir = abs(codeDir, env.DATA_DIR || cfg.dataDir);
  cfg.dbPath = abs(codeDir, env.DB_PATH || cfg.dbPath || join(cfg.dataDir, 'app.db'));
  cfg.masterKeyFile = abs(codeDir, env.MASTER_KEY_FILE || cfg.masterKeyFile || join(cfg.dataDir, 'master.key'));
  cfg.packagesRoot = abs(codeDir, env.PACKAGES_ROOT || cfg.packagesRoot);
  cfg.publicBaseUrl = String(cfg.publicBaseUrl).replace(/\/+$/, '');
  cfg.adminTokenSha256 = String(env.ADMIN_TOKEN_SHA256 || cfg.adminTokenSha256 || '').toLowerCase();
  cfg.vendors = cfg.vendors && typeof cfg.vendors === 'object' ? cfg.vendors : {};
  return cfg;
}

// 主密钥只从环境变量或文件读，永不进仓库/示例配置。
export function loadMasterKey(cfg, env = process.env) {
  if (env.MASTER_KEY) {
    const buf = Buffer.from(env.MASTER_KEY, 'base64');
    if (buf.length !== 32) throw new Error('MASTER_KEY must be base64 of 32 bytes');
    return buf;
  }
  if (env.MASTER_KEY_FILE) {
    return readKeyFile(abs(cfg.codeDir, env.MASTER_KEY_FILE));
  }
  return readKeyFile(cfg.masterKeyFile);
}

function readKeyFile(path) {
  if (!existsSync(path)) return null;
  const text = readFileSync(path, 'utf8').trim();
  const buf = Buffer.from(text, 'base64');
  if (buf.length !== 32) throw new Error('master key file must hold base64 of 32 bytes: ' + path);
  return buf;
}
