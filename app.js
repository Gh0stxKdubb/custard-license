'use strict';
// CustardClient license API.
// Pure Node (no framework). Storage is Postgres through a pg-style pool.
// Routes:
//   GET  /api/health
//   GET  /api/config
//   POST /api/redeem      { key, hwid, deviceLabel }
//   POST /api/validate    { key, token, hwid }
//   GET  /api/payload     ?hwid=..&token=..
//   GET  /api/admin/keys          (admin)
//   POST /api/admin/keys          (admin) { count, prefix, plan }
//   POST /api/admin/keys/revoke   (admin) { code, revoked }
//   POST /api/admin/keys/unbind   (admin) { code }
//   GET  /api/admin/payload       (admin)
//   POST /api/admin/payload?version=..&filename=..  (admin, raw zip body)

const crypto = require('node:crypto');

const API_VERSION = 'custard-1';
const WORKER_VERSION = 'custard-license-1.1';
const DEFAULT_PREFIX = 'CUST';
const DEFAULT_PAYLOAD_VERSION = '6.67-wvr-515899';
const KEY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // no 0/O/1/I
const TOKEN_TTL_SECONDS = 3650 * 24 * 3600;
const MAX_JSON_BODY = 64 * 1024;
const MAX_PAYLOAD_BODY = 300 * 1024 * 1024;
const PAYLOAD_CHUNK_BYTES = 3 * 1024 * 1024; // multiple of 3 so each base64 chunk decodes on its own

const SCHEMA = `
CREATE TABLE IF NOT EXISTS license_keys (
  id             BIGSERIAL PRIMARY KEY,
  code           TEXT NOT NULL UNIQUE,
  code_norm      TEXT NOT NULL UNIQUE,
  prefix         TEXT NOT NULL DEFAULT 'CUST',
  plan           TEXT NOT NULL DEFAULT 'lifetime',
  max_devices    INTEGER NOT NULL DEFAULT 1,
  redeem_count   INTEGER NOT NULL DEFAULT 0,
  hwid           TEXT,
  revoked        BOOLEAN NOT NULL DEFAULT FALSE,
  expires_at     TIMESTAMPTZ,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_redeem_at TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS payloads (
  id         INTEGER PRIMARY KEY,
  version    TEXT NOT NULL,
  sha256     TEXT NOT NULL,
  size       BIGINT NOT NULL,
  filename   TEXT NOT NULL DEFAULT 'payload.zip',
  data       TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS payload_chunks (
  payload_id INTEGER NOT NULL,
  idx        INTEGER NOT NULL,
  data       TEXT NOT NULL,
  PRIMARY KEY (payload_id, idx)
);`;

// ---------- helpers ----------

function normalizeKey(input) {
  if (typeof input !== 'string') return '';
  return input.toUpperCase().replace(/[^A-Z0-9]/g, '');
}

function randomGroup(n) {
  const bytes = crypto.randomBytes(n);
  let out = '';
  for (let i = 0; i < n; i++) out += KEY_ALPHABET[bytes[i] & 31];
  return out;
}

function generateKey(prefix) {
  const p = String(prefix || DEFAULT_PREFIX).toUpperCase().replace(/[^A-Z0-9]/g, '') || DEFAULT_PREFIX;
  const groups = [randomGroup(4), randomGroup(4), randomGroup(4), randomGroup(4)];
  return p + '-' + groups.join('-');
}

function b64url(buf) {
  return Buffer.from(buf).toString('base64url');
}

function signToken(secret, payload) {
  const body = b64url(JSON.stringify(payload));
  const sig = crypto.createHmac('sha256', secret).update('custard-token-v1.' + body).digest('base64url');
  return 'v1.' + body + '.' + sig;
}

function verifyToken(secret, token) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') return null;
  const expect = crypto.createHmac('sha256', secret).update('custard-token-v1.' + parts[1]).digest();
  const got = Buffer.from(parts[2], 'base64url');
  if (got.length !== expect.length || !crypto.timingSafeEqual(got, expect)) return null;
  let payload;
  try {
    payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (!payload || typeof payload !== 'object') return null;
  if (payload.exp && Date.now() / 1000 > Number(payload.exp)) return null;
  return payload;
}

function safeEqual(a, b) {
  const ba = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function send(res, status, obj, headers) {
  const body = Buffer.from(JSON.stringify(obj));
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length,
    'Cache-Control': 'no-store',
    ...(headers || {}),
  });
  res.end(body);
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let done = false;
    req.on('data', (c) => {
      if (done) return;
      total += c.length;
      if (total > limit) {
        done = true;
        reject(Object.assign(new Error('body too large'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!done) resolve(Buffer.concat(chunks));
    });
    req.on('error', (e) => {
      if (!done) reject(e);
    });
  });
}

// Stream the raw request body into payload_chunks (3 MiB pieces) inside one transaction.
// Keeps memory low on small instances so a ~36 MB zip can be stored safely.
async function storePayloadStream(req, pool, opts) {
  const chunkBytes = Number(opts.chunkBytes) || PAYLOAD_CHUNK_BYTES;
  const hash = crypto.createHash('sha256');
  let size = 0;
  let index = 0;
  let pending = Buffer.alloc(0);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query('DELETE FROM payload_chunks WHERE payload_id = 1');
    for await (const c of req) {
      size += c.length;
      if (size > MAX_PAYLOAD_BODY) {
        throw Object.assign(new Error('body too large'), { status: 413 });
      }
      hash.update(c);
      pending = pending.length ? Buffer.concat([pending, c]) : c;
      while (pending.length >= chunkBytes) {
        const all = pending;
        const chunk = all.subarray(0, chunkBytes);
        pending = Buffer.from(all.subarray(chunkBytes));
        await client.query(
          'INSERT INTO payload_chunks (payload_id, idx, data) VALUES (1, $1, $2)',
          [index++, chunk.toString('base64')]
        );
      }
    }
    if (pending.length > 0) {
      await client.query(
        'INSERT INTO payload_chunks (payload_id, idx, data) VALUES (1, $1, $2)',
        [index++, pending.toString('base64')]
      );
      pending = Buffer.alloc(0);
    }
    if (size === 0) {
      throw Object.assign(new Error('empty payload'), { status: 400 });
    }
    const sha256 = hash.digest('hex');
    await client.query(
      `INSERT INTO payloads (id, version, sha256, size, filename, data, updated_at)
       VALUES (1, $1, $2, $3, $4, '', now())
       ON CONFLICT (id) DO UPDATE
         SET version = EXCLUDED.version, sha256 = EXCLUDED.sha256, size = EXCLUDED.size,
             filename = EXCLUDED.filename, data = '', updated_at = now()`,
      [String(opts.version), sha256, size, String(opts.filename)]
    );
    await client.query('COMMIT');
  } catch (e) {
    try {
      await client.query('ROLLBACK');
    } catch {}
    throw e;
  } finally {
    client.release();
  }
}

async function readJson(req) {
  const buf = await readBody(req, MAX_JSON_BODY);
  if (!buf.length) return {};
  try {
    const v = JSON.parse(buf.toString('utf8'));
    return v && typeof v === 'object' ? v : {};
  } catch {
    throw Object.assign(new Error('invalid JSON body'), { status: 400 });
  }
}

function baseUrl(req, env) {
  if (env.PUBLIC_BASE_URL) return String(env.PUBLIC_BASE_URL).replace(/\/+$/, '');
  const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() || 'https';
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  return proto + '://' + host;
}

function iso(v) {
  if (!v) return null;
  const d = v instanceof Date ? v : new Date(v);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

// ---------- app ----------

function createApp(options) {
  const pool = options.pool;
  const env = options.env || process.env;
  const adminToken = String(options.adminToken || env.ADMIN_TOKEN || '');
  const payloadChunkBytes = Number(options.payloadChunkBytes) || PAYLOAD_CHUNK_BYTES;
  const licenseSecret = String(options.licenseSecret || env.LICENSE_SECRET || adminToken || 'custard-dev-secret');
  let schemaReady = null;

  function ensureSchema() {
    if (!schemaReady) schemaReady = pool.query(SCHEMA);
    return schemaReady;
  }

  async function getPayloadMeta() {
    const r = await pool.query(
      'SELECT version, sha256, size, filename, updated_at FROM payloads WHERE id = 1'
    );
    return r.rows[0] || null;
  }

  function payloadOut(meta, base) {
    if (!meta) return { version: '', sha256: '', size: 0, url: '' };
    return {
      version: String(meta.version),
      sha256: String(meta.sha256),
      size: Number(meta.size),
      url: base + '/api/payload',
    };
  }

  function tokenExpiry() {
    return Math.floor(Date.now() / 1000) + TOKEN_TTL_SECONDS;
  }

  function licenseOut(row, meta, base, token, tokenExpiresAt) {
    const payload = payloadOut(meta, base);
    const key = {
      code: row.code,
      plan: row.plan || 'lifetime',
      expiresAt: iso(row.expires_at),
      redeemCount: Number(row.redeem_count),
      maxDevices: Number(row.max_devices),
    };
    return {
      ok: true,
      token,
      tokenExpiresAt,
      token_expires_at: tokenExpiresAt,
      key,
      key_code: key.code,
      plan: key.plan,
      key_expires_at: key.expiresAt,
      redeem_count: key.redeemCount,
      max_devices: key.maxDevices,
      payload,
      payload_url: payload.url,
      apiVersion: API_VERSION,
      workerVersion: WORKER_VERSION,
    };
  }

  function isAdmin(req) {
    if (!adminToken) return false;
    const h = String(req.headers['authorization'] || '');
    if (!h.toLowerCase().startsWith('bearer ')) return false;
    return safeEqual(h.slice(7).trim(), adminToken);
  }

  async function classifyKeyFailure(row) {
    if (!row) return { status: 404, error: 'invalid key' };
    if (row.revoked) return { status: 403, error: 'key has been revoked' };
    if (row.expires_at && new Date(row.expires_at).getTime() <= Date.now()) {
      return { status: 403, error: 'key has expired' };
    }
    return null;
  }

  // Atomic bind/check: succeeds only when the key is valid, unbound or bound to this hwid.
  async function bindKey(codeNorm, hwid, opts) {
    const bump = opts && opts.bumpRedeem ? ', redeem_count = redeem_count + 1, last_redeem_at = now()' : '';
    const r = await pool.query(
      `UPDATE license_keys
          SET hwid = COALESCE(hwid, $2)${bump}
        WHERE code_norm = $1
          AND revoked = FALSE
          AND (expires_at IS NULL OR expires_at > now())
          AND (hwid IS NULL OR hwid = $2)
        RETURNING *`,
      [codeNorm, hwid]
    );
    if (r.rows[0]) return { row: r.rows[0] };
    const cur = await pool.query('SELECT * FROM license_keys WHERE code_norm = $1', [codeNorm]);
    const row = cur.rows[0];
    const cls = await classifyKeyFailure(row);
    if (cls) return { fail: cls };
    return { fail: { status: 403, error: 'key is already bound to another device' } };
  }

  async function handle(req, res) {
    await ensureSchema();
    const url = new URL(req.url, 'http://localhost');
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const method = (req.method || 'GET').toUpperCase();
    const base = baseUrl(req, env);

    // ---- public ----
    if (path === '/' && method === 'GET') {
      return send(res, 200, { ok: true, service: 'custard-license', apiVersion: API_VERSION });
    }
    if (path === '/api/health' && method === 'GET') {
      return send(res, 200, { ok: true, service: 'custard-license', apiVersion: API_VERSION, workerVersion: WORKER_VERSION });
    }

    if (path === '/api/config' && method === 'GET') {
      const meta = await getPayloadMeta();
      return send(res, 200, {
        ok: true,
        apiVersion: API_VERSION,
        workerVersion: WORKER_VERSION,
        ready: !!meta,
        payload: payloadOut(meta, base),
      });
    }

    if (path === '/api/redeem' && method === 'POST') {
      const body = await readJson(req);
      const codeNorm = normalizeKey(body.key);
      const hwid = String(body.hwid || '').trim();
      if (!codeNorm) return send(res, 400, { ok: false, error: 'missing key', reason: 'missing key' });
      if (!hwid) return send(res, 400, { ok: false, error: 'missing hwid', reason: 'missing hwid' });
      if (hwid.length > 256) return send(res, 400, { ok: false, error: 'invalid hwid', reason: 'invalid hwid' });
      const r = await bindKey(codeNorm, hwid, { bumpRedeem: true });
      if (r.fail) return send(res, r.fail.status, { ok: false, error: r.fail.error, reason: r.fail.error });
      const meta = await getPayloadMeta();
      if (!meta) return send(res, 503, { ok: false, error: 'payload not uploaded yet', reason: 'payload not uploaded yet' });
      const exp = tokenExpiry();
      const token = signToken(licenseSecret, { k: codeNorm, h: hwid, exp, iat: Math.floor(Date.now() / 1000) });
      return send(res, 200, licenseOut(r.row, meta, base, token, exp));
    }

    if (path === '/api/validate' && method === 'POST') {
      const body = await readJson(req);
      const codeNorm = normalizeKey(body.key);
      const hwid = String(body.hwid || '').trim();
      if (!codeNorm) return send(res, 400, { ok: false, error: 'missing key', reason: 'missing key' });
      if (!hwid) return send(res, 400, { ok: false, error: 'missing hwid', reason: 'missing hwid' });
      const r = await bindKey(codeNorm, hwid, { bumpRedeem: false });
      if (r.fail) return send(res, r.fail.status, { ok: false, error: r.fail.error, reason: r.fail.error });
      const meta = await getPayloadMeta();
      if (!meta) return send(res, 503, { ok: false, error: 'payload not uploaded yet', reason: 'payload not uploaded yet' });
      const exp = tokenExpiry();
      const token = signToken(licenseSecret, { k: codeNorm, h: hwid, exp, iat: Math.floor(Date.now() / 1000) });
      return send(res, 200, licenseOut(r.row, meta, base, token, exp));
    }

    if (path === '/api/payload' && method === 'GET') {
      const token = url.searchParams.get('token') || '';
      const hwid = String(url.searchParams.get('hwid') || '').trim();
      const claims = verifyToken(licenseSecret, token);
      if (!claims || claims.h !== hwid) {
        return send(res, 403, { ok: false, error: 'download token is invalid or expired', reason: 'invalid token' });
      }
      const cur = await pool.query('SELECT * FROM license_keys WHERE code_norm = $1', [String(claims.k || '')]);
      const row = cur.rows[0];
      const cls = await classifyKeyFailure(row) || (!row ? { status: 404, error: 'invalid key' } : null);
      if (cls) return send(res, cls.status, { ok: false, error: cls.error, reason: cls.error });
      if (!row.hwid || row.hwid !== hwid) {
        return send(res, 403, { ok: false, error: 'key is already bound to another device', reason: 'hwid mismatch' });
      }
      const meta = await getPayloadMeta();
      if (!meta) return send(res, 503, { ok: false, error: 'payload not uploaded yet', reason: 'payload not uploaded yet' });
      const total = Number(meta.size);
      res.writeHead(200, {
        'Content-Type': 'application/zip',
        'Content-Length': total,
        'Content-Disposition': 'attachment; filename="' + String(meta.filename || 'payload.zip').replace(/[^A-Za-z0-9._-]/g, '_') + '"',
        'X-WVR-Payload-Sha256': String(meta.sha256),
        'X-WVR-Payload-Version': String(meta.version),
        'Cache-Control': 'no-store',
      });
      const chunkCount = Math.max(1, Math.ceil(total / payloadChunkBytes));
      const client = await pool.connect();
      try {
        for (let i = 0; i < chunkCount; i++) {
          const r = await client.query(
            'SELECT data FROM payload_chunks WHERE payload_id = 1 AND idx = $1',
            [i]
          );
          const raw = r.rows[0] && r.rows[0].data;
          if (raw === undefined || raw === null) break;
          const body = Buffer.isBuffer(raw) ? raw : Buffer.from(String(raw), 'base64');
          const ok = res.write(body);
          if (res.destroyed) break;
          if (!ok) {
            await Promise.race([
              new Promise((r2) => res.once('drain', r2)),
              new Promise((r2) => res.once('close', r2)),
            ]);
          }
          if (res.destroyed) break;
        }
      } finally {
        client.release();
      }
      return res.end();
    }

    // ---- admin ----
    if (path.startsWith('/api/admin/')) {
      if (!isAdmin(req)) {
        return send(res, 401, { ok: false, error: 'unauthorized', reason: 'unauthorized' });
      }

      if (path === '/api/admin/keys' && method === 'GET') {
        const limit = Math.max(1, Math.min(1000, Number(url.searchParams.get('limit') || 200)));
        const r = await pool.query(
          `SELECT code, prefix, plan, max_devices, redeem_count, hwid, revoked, expires_at, created_at, last_redeem_at
             FROM license_keys ORDER BY id DESC LIMIT $1`,
          [limit]
        );
        return send(res, 200, {
          ok: true,
          keys: r.rows.map((x) => ({
            code: x.code,
            plan: x.plan,
            maxDevices: Number(x.max_devices),
            redeemCount: Number(x.redeem_count),
            hwid: x.hwid || null,
            revoked: !!x.revoked,
            expiresAt: iso(x.expires_at),
            createdAt: iso(x.created_at),
            lastRedeemAt: iso(x.last_redeem_at),
          })),
        });
      }

      if (path === '/api/admin/keys' && method === 'POST') {
        const body = await readJson(req);
        const count = Math.max(1, Math.min(100, Number(body.count || 1)));
        const prefix = body.prefix ? String(body.prefix) : DEFAULT_PREFIX;
        const plan = body.plan ? String(body.plan) : 'lifetime';
        const created = [];
        for (let i = 0; i < count; i++) {
          let inserted = null;
          for (let attempt = 0; attempt < 5 && !inserted; attempt++) {
            const code = generateKey(prefix);
            const codeNorm = normalizeKey(code);
            const r = await pool.query(
              `INSERT INTO license_keys (code, code_norm, prefix, plan, max_devices)
               VALUES ($1, $2, $3, $4, 1)
               ON CONFLICT (code_norm) DO NOTHING
               RETURNING code, plan, created_at`,
              [code, codeNorm, prefix.toUpperCase(), plan]
            );
            inserted = r.rows[0] || null;
          }
          if (!inserted) {
            return send(res, 500, { ok: false, error: 'could not generate unique key', reason: 'keygen failed' });
          }
          created.push({ code: inserted.code, plan: inserted.plan, maxDevices: 1, createdAt: iso(inserted.created_at) });
        }
        return send(res, 201, { ok: true, keys: created });
      }

      if (path === '/api/admin/keys/revoke' && method === 'POST') {
        const body = await readJson(req);
        const codeNorm = normalizeKey(body.code);
        const revoked = body.revoked === undefined ? true : !!body.revoked;
        if (!codeNorm) return send(res, 400, { ok: false, error: 'missing code', reason: 'missing code' });
        const r = await pool.query(
          'UPDATE license_keys SET revoked = $2 WHERE code_norm = $1 RETURNING code, revoked',
          [codeNorm, revoked]
        );
        if (!r.rows[0]) return send(res, 404, { ok: false, error: 'invalid key', reason: 'invalid key' });
        return send(res, 200, { ok: true, code: r.rows[0].code, revoked: !!r.rows[0].revoked });
      }

      if (path === '/api/admin/keys/unbind' && method === 'POST') {
        const body = await readJson(req);
        const codeNorm = normalizeKey(body.code);
        if (!codeNorm) return send(res, 400, { ok: false, error: 'missing code', reason: 'missing code' });
        const r = await pool.query(
          'UPDATE license_keys SET hwid = NULL WHERE code_norm = $1 RETURNING code, hwid',
          [codeNorm]
        );
        if (!r.rows[0]) return send(res, 404, { ok: false, error: 'invalid key', reason: 'invalid key' });
        return send(res, 200, { ok: true, code: r.rows[0].code, hwid: null });
      }

      if (path === '/api/admin/payload' && method === 'GET') {
        const meta = await getPayloadMeta();
        return send(res, 200, { ok: true, payload: meta ? payloadOut(meta, base) : null, updatedAt: meta ? iso(meta.updated_at) : null });
      }

      if (path === '/api/admin/payload' && method === 'POST') {
        const version = String(url.searchParams.get('version') || DEFAULT_PAYLOAD_VERSION).trim();
        if (!version || version.length > 128) {
          return send(res, 400, { ok: false, error: 'invalid version', reason: 'invalid version' });
        }
        const filename = String(url.searchParams.get('filename') || 'payload.zip').replace(/[^A-Za-z0-9._-]/g, '_');
        await storePayloadStream(req, pool, { version, filename, chunkBytes: payloadChunkBytes });
        const meta = await getPayloadMeta();
        return send(res, 200, { ok: true, payload: payloadOut(meta, base) });
      }
    }

    return send(res, 404, { ok: false, error: 'not found', reason: 'not found' });
  }

  return async function handler(req, res) {
    try {
      await handle(req, res);
    } catch (e) {
      const status = e && e.status ? e.status : 500;
      const msg = status === 500 ? 'server error' : String(e && e.message ? e.message : 'bad request');
      if (status === 500) console.error('[custard] error:', e && e.stack ? e.stack : e);
      if (!res.headersSent) send(res, status, { ok: false, error: msg, reason: msg });
      else res.end();
    }
  };
}

module.exports = {
  createApp,
  normalizeKey,
  generateKey,
  signToken,
  verifyToken,
  DEFAULT_PAYLOAD_VERSION,
  API_VERSION,
  WORKER_VERSION,
};
