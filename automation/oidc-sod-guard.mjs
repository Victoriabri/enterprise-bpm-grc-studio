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

  issueToken({ sub, roles = [], aud = 'chg-01-governance', changeId = null, ttlSec = 900, nowSec = Math.floor(Date.now() / 1000) }) {
    const header = b64url(JSON.stringify({ alg: 'EdDSA', typ: 'JWT' }));
    const claims = { iss: this.issuer, sub, aud, roles, iat: nowSec, exp: nowSec + ttlSec, jti: crypto.randomUUID() };
    if (changeId) claims.change_id = changeId;
    const payload = b64url(JSON.stringify(claims));
    const sig = crypto.sign(null, Buffer.from(`${header}.${payload}`), this.privateKey);
    return `${header}.${payload}.${b64url(sig)}`;
  }

  verifyToken(jwt, { expectedAud = 'chg-01-governance', expectedChangeId = null, nowSec = Math.floor(Date.now() / 1000) } = {}) {
    if (typeof jwt !== 'string') return { valid: false, reason: 'MISSING_JWT' };
    const parts = jwt.split('.');
    if (parts.length !== 3) return { valid: false, reason: 'MALFORMED_JWT' };
    const [h, p, s] = parts;
    let hdr;
    try {
      hdr = JSON.parse(unb64url(h).toString('utf8'));
    } catch {
      return { valid: false, reason: 'INVALID_HEADER' };
    }
    if (hdr?.alg !== 'EdDSA' || hdr?.typ !== 'JWT') return { valid: false, reason: 'UNSUPPORTED_ALG' };
    const ok = crypto.verify(null, Buffer.from(`${h}.${p}`), this.publicKey, unb64url(s));
    if (!ok) return { valid: false, reason: 'INVALID_SIGNATURE' };
    let claims;
    try {
      claims = JSON.parse(unb64url(p).toString('utf8'));
    } catch {
      return { valid: false, reason: 'INVALID_CLAIMS' };
    }
    if (claims.iss !== this.issuer || claims.aud !== expectedAud) return { valid: false, reason: 'AUD_ISS_MISMATCH' };
    if (typeof claims.nbf === 'number' && claims.nbf > nowSec) return { valid: false, reason: 'TOKEN_NOT_YET_VALID' };
    if (typeof claims.exp !== 'number' || claims.exp <= nowSec) return { valid: false, reason: 'TOKEN_EXPIRED' };
    if (typeof claims.sub !== 'string' || claims.sub.length < 3) return { valid: false, reason: 'INVALID_SUB' };
    if (expectedChangeId && claims.change_id !== expectedChangeId) return { valid: false, reason: 'CHANGE_ID_MISMATCH' };
    return { valid: true, claims };
  }
}

export function verifyCryptographicSoD(idp, {
  requesterJwt, approverJwt, secondaryApproverJwt = null, minApprovers = 1, approvalGate = null, changeId = null, nowSec,
}) {
  const req = idp.verifyToken(requesterJwt, { nowSec });
  if (!req.valid) return { ok: false, code: 'INVALID_REQUESTER_JWT', reason: req.reason };
  if (minApprovers === 0) return { ok: true, requester: req.claims.sub, approvers: [] };

  const requireCabRole = minApprovers >= 2 || approvalGate === 'CAB_REVIEW' || approvalGate === 'CAB_DUAL_APPROVAL';
  const app1 = idp.verifyToken(approverJwt, { expectedChangeId: changeId, nowSec });
  if (!app1.valid) return { ok: false, code: 'INVALID_APPROVER_JWT', reason: app1.reason };
  const app1Roles = Array.isArray(app1.claims.roles) ? app1.claims.roles : [];
  const app1Authorized = requireCabRole
    ? app1Roles.includes('cab_reviewer')
    : app1Roles.some((r) => r === 'cab_reviewer' || r === 'peer_reviewer');
  if (!app1Authorized) {
    return { ok: false, code: 'INSUFFICIENT_ROLE', reason: requireCabRole ? 'Approver 1 lacks cab_reviewer role' : 'Approver 1 lacks reviewer role' };
  }
  if (app1.claims.sub === req.claims.sub) {
    return { ok: false, code: 'SOD_VIOLATION', reason: 'sub_approver_1 must differ from sub_requester' };
  }

  const approvers = [app1.claims.sub];
  if (minApprovers >= 2) {
    const app2 = idp.verifyToken(secondaryApproverJwt, { expectedChangeId: changeId, nowSec });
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
    const res = this.db.prepare('INSERT OR IGNORE INTO replay_cache (replay_key, expires_at) VALUES (?, ?)').run(key, expiresAtMs);
    return res.changes === 1;
  }

  upsertTicketIdempotent({ change_id, requester_sub, approval_gate, risk_level, nowMs = Date.now() }) {
    const existing = this.db.prepare('SELECT * FROM itsm_tickets WHERE change_id = ?').get(change_id);
    if (existing) {
      const conflict = existing.requester_sub !== requester_sub
        || existing.approval_gate !== approval_gate
        || existing.risk_level !== risk_level;
      return { created: false, conflict, ticket: existing };
    }
    this.db
      .prepare('INSERT INTO itsm_tickets (change_id, requester_sub, approval_gate, risk_level, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(change_id, requester_sub, approval_gate, risk_level, nowMs);
    return { created: true, conflict: false, ticket: this.db.prepare('SELECT * FROM itsm_tickets WHERE change_id = ?').get(change_id) };
  }

  close() {
    this.db.close();
  }
}
