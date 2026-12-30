// SPDX-License-Identifier: MIT
// Cryptographic OIDC/JWT (EdDSA / Ed25519) Segregation of Duties & SQLite Persistence (Node 22 built-in)
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

const b64url = (buf) => Buffer.from(buf).toString('base64url');
const unb64url = (str) => Buffer.from(str, 'base64url');

export class MockOidcIdP {
  constructor(issuer = 'https://idp.enterprise.example') {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    this.issuer = issuer;
    this.publicKey = publicKey;
    this.privateKey = privateKey;
  }

  issueToken({ sub, roles = [], aud = 'chg-01-governance', ttlSec = 900, nowSec = Math.floor(Date.now() / 1000) }) {
    const header = b64url(JSON.stringify({ alg: 'EdDSA', typ: 'JWT' }));
    const payload = b64url(
      JSON.stringify({ iss: this.issuer, sub, aud, roles, iat: nowSec, exp: nowSec + ttlSec, jti: crypto.randomUUID() }),
    );
    const sig = crypto.sign(null, Buffer.from(`${header}.${payload}`), this.privateKey);
    return `${header}.${payload}.${b64url(sig)}`;
  }

  verifyToken(jwt, { expectedAud = 'chg-01-governance', nowSec = Math.floor(Date.now() / 1000) } = {}) {
    if (typeof jwt !== 'string') return { valid: false, reason: 'MISSING_JWT' };
    const parts = jwt.split('.');
    if (parts.length !== 3) return { valid: false, reason: 'MALFORMED_JWT' };
    const [h, p, s] = parts;
    const ok = crypto.verify(null, Buffer.from(`${h}.${p}`), this.publicKey, unb64url(s));
    if (!ok) return { valid: false, reason: 'INVALID_SIGNATURE' };
    let claims;
    try {
      claims = JSON.parse(unb64url(p).toString('utf8'));
    } catch {
      return { valid: false, reason: 'INVALID_CLAIMS' };
    }
    if (claims.iss !== this.issuer || claims.aud !== expectedAud) return { valid: false, reason: 'AUD_ISS_MISMATCH' };
    if (typeof claims.exp !== 'number' || claims.exp <= nowSec) return { valid: false, reason: 'TOKEN_EXPIRED' };
    if (typeof claims.sub !== 'string' || claims.sub.length < 3) return { valid: false, reason: 'INVALID_SUB' };
    return { valid: true, claims };
  }
}

export function verifyCryptographicSoD(idp, { requesterJwt, approverJwt, secondaryApproverJwt = null, minApprovers = 1, nowSec }) {
  const req = idp.verifyToken(requesterJwt, { nowSec });
  if (!req.valid) return { ok: false, code: 'INVALID_REQUESTER_JWT', reason: req.reason };
  if (minApprovers === 0) return { ok: true, requester: req.claims.sub, approvers: [] };

  const app1 = idp.verifyToken(approverJwt, { nowSec });
  if (!app1.valid) return { ok: false, code: 'INVALID_APPROVER_JWT', reason: app1.reason };
  if (!Array.isArray(app1.claims.roles) || !app1.claims.roles.some((r) => r === 'cab_reviewer' || r === 'peer_reviewer')) {
    return { ok: false, code: 'INSUFFICIENT_ROLE', reason: 'Approver 1 lacks reviewer role' };
  }
  if (app1.claims.sub === req.claims.sub) {
    return { ok: false, code: 'SOD_VIOLATION', reason: 'sub_approver_1 must differ from sub_requester' };
  }

  const approvers = [app1.claims.sub];
  if (minApprovers >= 2) {
    const app2 = idp.verifyToken(secondaryApproverJwt, { nowSec });
    if (!app2.valid) return { ok: false, code: 'MISSING_OR_INVALID_SECONDARY_JWT', reason: app2.reason };
    if (!Array.isArray(app2.claims.roles) || !app2.claims.roles.includes('cab_reviewer')) {
      return { ok: false, code: 'INSUFFICIENT_ROLE', reason: 'Approver 2 lacks cab_reviewer role' };
    }
    if (app2.claims.sub === req.claims.sub || app2.claims.sub === app1.claims.sub) {
      return { ok: false, code: 'SOD_VIOLATION', reason: 'sub_approver_2 must differ from requester and approver 1' };
    }
    approvers.push(app2.claims.sub);
  }
  return { ok: true, requester: req.claims.sub, approvers };
}

export class SqliteGovernanceStore {
  constructor(dbPath = ':memory:') {
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS replay_cache (
        replay_key TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS itsm_tickets (
        change_id TEXT PRIMARY KEY,
        requester_sub TEXT NOT NULL,
        approval_gate TEXT NOT NULL,
        risk_level TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
    `);
  }

  recordReplayOnce(key, expiresAtMs, nowMs = Date.now()) {
    this.db.prepare('DELETE FROM replay_cache WHERE expires_at <= ?').run(nowMs);
    const exists = this.db.prepare('SELECT 1 FROM replay_cache WHERE replay_key = ?').get(key);
    if (exists) return false;
    this.db.prepare('INSERT INTO replay_cache (replay_key, expires_at) VALUES (?, ?)').run(key, expiresAtMs);
    return true;
  }

  upsertTicketIdempotent({ change_id, requester_sub, approval_gate, risk_level, nowMs = Date.now() }) {
    const existing = this.db.prepare('SELECT * FROM itsm_tickets WHERE change_id = ?').get(change_id);
    if (existing) return { created: false, ticket: existing };
    this.db
      .prepare('INSERT INTO itsm_tickets (change_id, requester_sub, approval_gate, risk_level, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(change_id, requester_sub, approval_gate, risk_level, nowMs);
    return { created: true, ticket: this.db.prepare('SELECT * FROM itsm_tickets WHERE change_id = ?').get(change_id) };
  }

  close() {
    this.db.close();
  }
}
