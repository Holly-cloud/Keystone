export class ApiError extends Error {
  constructor(status, code, message, field) {
    super(message || code);
    this.status = status;
    this.code = code;
    if (field) this.field = field;
  }
}

export function rateLimited() {
  return new ApiError(429, 'rate_limited', 'too many requests');
}

export function sendJson(res, status, body, headers = {}) {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(text),
    'Cache-Control': 'no-store',
    ...headers,
  });
  res.end(text);
}

export function sendError(res, requestId, err) {
  const status = err instanceof ApiError ? err.status : 500;
  const code = err instanceof ApiError ? err.code : 'internal';
  if (status >= 500) {
    // 只进日志，不回给客户端；错误原文可能含路径或 SQL。
    process.stderr.write(JSON.stringify({ at: new Date().toISOString(), level: 'error',
      msg: 'unhandled', code, detail: String(err && err.message || err) }) + '\n');
  }
  const payload = {
    error: {
      code,
      message: status >= 500 ? 'internal error' : err.message,
      requestId,
    },
  };
  if (err.field) payload.error.field = err.field;
  sendJson(res, status, payload);
}

function depthOf(value) {
  if (value === null || typeof value !== 'object') return 1;
  if (Array.isArray(value)) return 1 + Math.max(0, ...value.map(depthOf));
  return 1 + Math.max(0, ...Object.values(value).map(depthOf));
}

export async function readJson(req, { limit = 65536, maxDepth = 2, maxKeys = 64 } = {}) {
  const ct = String(req.headers['content-type'] || '').toLowerCase();
  if (!ct.startsWith('application/json')) {
    throw new ApiError(415, 'unsupported_media_type', 'Content-Type must be application/json');
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) {
      req.destroy();
      throw new ApiError(413, 'payload_too_large', 'body too large');
    }
    chunks.push(chunk);
  }
  if (size === 0) throw new ApiError(400, 'invalid_argument', 'empty body');
  let body;
  try {
    body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new ApiError(400, 'invalid_argument', 'invalid json');
  }
  if (body === null || typeof body !== 'object' || Array.isArray(body)) {
    throw new ApiError(400, 'invalid_argument', 'body must be a json object');
  }
  if (Object.keys(body).length > maxKeys) throw new ApiError(400, 'invalid_argument', 'too many keys');
  if (depthOf(body) > maxDepth) throw new ApiError(400, 'invalid_argument', 'nesting too deep');
  return body;
}

// 深拒名单：键名命中就拒，防止客户端把提示词塞进任何一层。
export const FORBIDDEN_KEYS = new Set([
  'prompt', 'prompttext', 'negativeprompt', 'text', 'content', 'title', 'message',
  'messages', 'input', 'image', 'imagebase64', 'b64', 'data', 'params', 'parameters', 'raw',
]);

function bad(key) {
  return new ApiError(400, 'invalid_argument', 'invalid value: ' + key, key);
}

function checkValue(key, value, rule) {
  if (value === null) {
    if (rule.nullable) return null;
    throw bad(key);
  }
  if (rule.type === 'string') {
    if (typeof value !== 'string') throw bad(key);
    if (rule.min !== undefined && value.length < rule.min) throw bad(key);
    if (rule.max !== undefined && value.length > rule.max) throw bad(key);
    if (rule.pattern && !rule.pattern.test(value)) throw bad(key);
    if (rule.enum && !rule.enum.includes(value)) throw bad(key);
    return value;
  }
  if (rule.type === 'int') {
    if (typeof value !== 'number' || !Number.isInteger(value)) throw bad(key);
    if (rule.min !== undefined && value < rule.min) throw bad(key);
    if (rule.max !== undefined && value > rule.max) throw bad(key);
    return value;
  }
  if (rule.type === 'iso') {
    const ms = Date.parse(String(value));
    if (typeof value !== 'string' || !Number.isFinite(ms)) throw bad(key);
    return ms;
  }
  throw bad(key);
}

// 只有白名单里的键能进，其余一律 400；错误里不回显值。
export function requireOnly(body, spec) {
  const out = {};
  for (const key of Object.keys(body)) {
    const lower = key.toLowerCase();
    if (FORBIDDEN_KEYS.has(lower)) {
      throw new ApiError(400, 'forbidden_field', 'field not allowed: ' + key, key);
    }
    if (!Object.hasOwn(spec, key)) {
      throw new ApiError(400, 'unknown_field', 'unknown field: ' + key, key);
    }
  }
  for (const [key, rule] of Object.entries(spec)) {
    const value = body[key];
    if (value === undefined) {
      if (rule.required) {
        throw new ApiError(400, 'invalid_argument', 'missing field: ' + key, key);
      }
      continue;
    }
    out[key] = checkValue(key, value, rule);
  }
  return out;
}

export function iso(ms) {
  return new Date(ms).toISOString();
}
