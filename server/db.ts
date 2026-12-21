// Data layer over D1. Stored per site: the URL, a hash of the manage token,
// the verification token, the encrypted webhook, snapshots and changes.

import type { Change, Snapshot } from '../src/analyze';

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS sites (
     id TEXT PRIMARY KEY,
     url TEXT NOT NULL,
     host TEXT NOT NULL,
     lang TEXT NOT NULL DEFAULT 'es',
     manage_hash TEXT NOT NULL,
     verify_token TEXT NOT NULL,
     verified INTEGER NOT NULL DEFAULT 0,
     verified_by TEXT,
     webhook_enc TEXT,
     webhook_hint TEXT,
     created INTEGER NOT NULL,
     expires INTEGER,
     last_check INTEGER,
     next_check INTEGER,
     manual_at INTEGER,
     fails INTEGER NOT NULL DEFAULT 0,
     score INTEGER,
     grade TEXT
   )`,
  `CREATE INDEX IF NOT EXISTS sites_due ON sites (verified, next_check)`,
  `CREATE INDEX IF NOT EXISTS sites_expires ON sites (expires)`,
  `CREATE TABLE IF NOT EXISTS snapshots (
     id INTEGER PRIMARY KEY AUTOINCREMENT,
     site_id TEXT NOT NULL,
     at INTEGER NOT NULL,
     data TEXT NOT NULL
   )`,
  `CREATE INDEX IF NOT EXISTS snapshots_site ON snapshots (site_id, id)`,
  `CREATE TABLE IF NOT EXISTS changes (
     id INTEGER PRIMARY KEY AUTOINCREMENT,
     site_id TEXT NOT NULL,
     at INTEGER NOT NULL,
     kind TEXT NOT NULL,
     severity TEXT NOT NULL,
     params TEXT
   )`,
  `CREATE INDEX IF NOT EXISTS changes_site ON changes (site_id, id)`,
  `CREATE TABLE IF NOT EXISTS rl (
     k TEXT PRIMARY KEY,
     n INTEGER NOT NULL,
     exp INTEGER NOT NULL
   )`,
];

const ready = new WeakSet<D1Database>();

export async function ensureSchema(db: D1Database): Promise<void> {
  if (ready.has(db)) return;
  await db.batch(SCHEMA.map((sql) => db.prepare(sql)));
  ready.add(db);
}

export interface SiteRow {
  id: string;
  url: string;
  host: string;
  lang: string;
  manage_hash: string;
  verify_token: string;
  verified: number;
  verified_by: string | null;
  webhook_enc: string | null;
  webhook_hint: string | null;
  created: number;
  expires: number | null;
  last_check: number | null;
  next_check: number | null;
  manual_at: number | null;
  fails: number;
  score: number | null;
  grade: string | null;
}

/** Inserts a site only while the global cap has room, in one statement. */
export async function insertSite(
  db: D1Database,
  row: { id: string; url: string; host: string; lang: string; manageHash: string; verifyToken: string; now: number; expires: number; score: number; grade: string },
  maxSites: number,
): Promise<boolean> {
  const res = await db
    .prepare(
      `INSERT OR IGNORE INTO sites (id, url, host, lang, manage_hash, verify_token, created, expires, last_check, score, grade)
       SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?7, ?9, ?10
       WHERE (SELECT COUNT(*) FROM sites WHERE expires IS NULL OR expires > ?7) < ?11`,
    )
    .bind(row.id, row.url, row.host, row.lang, row.manageHash, row.verifyToken, row.now, row.expires, row.score, row.grade, maxSites)
    .run();
  return (res.meta?.changes ?? 0) === 1;
}

export async function countActive(db: D1Database, now: number): Promise<number> {
  const r = await db.prepare(`SELECT COUNT(*) AS n FROM sites WHERE expires IS NULL OR expires > ?1`).bind(now).first<{ n: number }>();
  return r?.n ?? 0;
}

export async function getSite(db: D1Database, id: string, now: number): Promise<SiteRow | null> {
  return db.prepare(`SELECT * FROM sites WHERE id = ?1 AND (expires IS NULL OR expires > ?2)`).bind(id, now).first<SiteRow>();
}

export async function markVerified(db: D1Database, id: string, how: string, now: number): Promise<void> {
  await db
    .prepare(`UPDATE sites SET verified = 1, verified_by = ?2, expires = NULL, next_check = ?3 WHERE id = ?1`)
    .bind(id, how, now)
    .run();
}

export async function unverify(db: D1Database, id: string, now: number, expires: number): Promise<void> {
  await db.prepare(`UPDATE sites SET verified = 0, verified_by = NULL, next_check = NULL, expires = ?3, last_check = ?2 WHERE id = ?1`).bind(id, now, expires).run();
}

export async function setWebhook(db: D1Database, id: string, enc: string | null, hint: string | null): Promise<void> {
  await db.prepare(`UPDATE sites SET webhook_enc = ?2, webhook_hint = ?3 WHERE id = ?1`).bind(id, enc, hint).run();
}

export async function deleteSite(db: D1Database, id: string): Promise<void> {
  await db.batch([
    db.prepare(`DELETE FROM changes WHERE site_id = ?1`).bind(id),
    db.prepare(`DELETE FROM snapshots WHERE site_id = ?1`).bind(id),
    db.prepare(`DELETE FROM sites WHERE id = ?1`).bind(id),
  ]);
}

/** Claims one due site atomically: only the caller whose UPDATE changes the row gets it. */
export async function claimDue(db: D1Database, now: number, every: number): Promise<SiteRow | null> {
  const due = await db
    .prepare(`SELECT id FROM sites WHERE verified = 1 AND next_check <= ?1 ORDER BY next_check LIMIT 1`)
    .bind(now)
    .first<{ id: string }>();
  if (!due) return null;
  const res = await db
    .prepare(`UPDATE sites SET next_check = ?2 WHERE id = ?1 AND next_check <= ?3`)
    .bind(due.id, now + every, now)
    .run();
  if ((res.meta?.changes ?? 0) !== 1) return null;
  return db.prepare(`SELECT * FROM sites WHERE id = ?1`).bind(due.id).first<SiteRow>();
}

export async function countDue(db: D1Database, now: number): Promise<number> {
  const r = await db.prepare(`SELECT COUNT(*) AS n FROM sites WHERE verified = 1 AND next_check <= ?1`).bind(now).first<{ n: number }>();
  return r?.n ?? 0;
}

/** Claims the manual "check now" slot (one per window per site). */
export async function claimManual(db: D1Database, id: string, now: number, window: number): Promise<boolean> {
  const res = await db
    .prepare(`UPDATE sites SET manual_at = ?2 WHERE id = ?1 AND (manual_at IS NULL OR manual_at <= ?3)`)
    .bind(id, now, now - window)
    .run();
  return (res.meta?.changes ?? 0) === 1;
}

export async function latestSnapshot(db: D1Database, siteId: string): Promise<Snapshot | null> {
  const r = await db.prepare(`SELECT data FROM snapshots WHERE site_id = ?1 ORDER BY id DESC LIMIT 1`).bind(siteId).first<{ data: string }>();
  return r ? (JSON.parse(r.data) as Snapshot) : null;
}

export async function saveCheck(
  db: D1Database,
  siteId: string,
  snap: Snapshot,
  changes: Change[],
  now: number,
  keep: number,
): Promise<void> {
  const stmts = [
    db.prepare(`INSERT INTO snapshots (site_id, at, data) VALUES (?1, ?2, ?3)`).bind(siteId, now, JSON.stringify(snap)),
    db.prepare(`UPDATE sites SET last_check = ?2, fails = 0, score = ?3, grade = ?4 WHERE id = ?1`).bind(siteId, now, snap.score, snap.grade),
    db
      .prepare(`DELETE FROM snapshots WHERE site_id = ?1 AND id NOT IN (SELECT id FROM snapshots WHERE site_id = ?1 ORDER BY id DESC LIMIT ?2)`)
      .bind(siteId, keep),
  ];
  for (const c of changes) {
    stmts.push(
      db.prepare(`INSERT INTO changes (site_id, at, kind, severity, params) VALUES (?1, ?2, ?3, ?4, ?5)`).bind(siteId, now, c.kind, c.severity, c.params ? JSON.stringify(c.params) : null),
    );
  }
  await db.batch(stmts);
}

export async function recordFailure(db: D1Database, siteId: string, now: number): Promise<number> {
  await db.prepare(`UPDATE sites SET fails = fails + 1, last_check = ?2 WHERE id = ?1`).bind(siteId, now).run();
  const r = await db.prepare(`SELECT fails FROM sites WHERE id = ?1`).bind(siteId).first<{ fails: number }>();
  return r?.fails ?? 0;
}

export async function addChange(db: D1Database, siteId: string, c: Change, now: number): Promise<void> {
  await db
    .prepare(`INSERT INTO changes (site_id, at, kind, severity, params) VALUES (?1, ?2, ?3, ?4, ?5)`)
    .bind(siteId, now, c.kind, c.severity, c.params ? JSON.stringify(c.params) : null)
    .run();
}

export interface ChangeRow {
  id: number;
  at: number;
  kind: string;
  severity: string;
  params: string | null;
}

export async function listChanges(db: D1Database, siteId: string, limit: number): Promise<ChangeRow[]> {
  const r = await db.prepare(`SELECT id, at, kind, severity, params FROM changes WHERE site_id = ?1 ORDER BY id DESC LIMIT ?2`).bind(siteId, limit).all<ChangeRow>();
  return r.results ?? [];
}

/** Housekeeping: drop expired unverified sites, old changes and old rate-limit rows. */
export async function sweep(db: D1Database, now: number, changesKeptSeconds: number): Promise<void> {
  await db.batch([
    db.prepare(`DELETE FROM snapshots WHERE site_id IN (SELECT id FROM sites WHERE expires IS NOT NULL AND expires <= ?1)`).bind(now),
    db.prepare(`DELETE FROM changes WHERE site_id IN (SELECT id FROM sites WHERE expires IS NOT NULL AND expires <= ?1)`).bind(now),
    db.prepare(`DELETE FROM sites WHERE expires IS NOT NULL AND expires <= ?1`).bind(now),
    db.prepare(`DELETE FROM changes WHERE at < ?1`).bind(now - changesKeptSeconds),
    db.prepare(`DELETE FROM rl WHERE exp <= ?1`).bind(now),
  ]);
}

/** Fixed-window counter. Returns false once the limit is reached. */
export async function hit(db: D1Database, key: string, limit: number, windowSeconds: number, now: number, cost = 1): Promise<boolean> {
  const exp = now + windowSeconds;
  const row = await db
    .prepare(
      `INSERT INTO rl (k, n, exp) VALUES (?1, ?2, ?3)
       ON CONFLICT(k) DO UPDATE SET
         n = CASE WHEN rl.exp <= ?4 THEN ?2 ELSE rl.n + ?2 END,
         exp = CASE WHEN rl.exp <= ?4 THEN ?3 ELSE rl.exp END
       RETURNING n`,
    )
    .bind(key, cost, exp, now)
    .first<{ n: number }>();
  return (row?.n ?? cost) <= limit;
}
