// Request handlers for the Scarline API.

import { diffSnapshots, normaliseTarget, type Change, type Snapshot } from '../src/analyze';
import type { Lang } from '../src/messages';
import { buildAlert, buildTest, sendWebhook, shouldAlert } from './alerts';
import * as db from './db';
import { DEFAULT_LIMITS, type Env, type Limits } from './env';
import { FetchError, findVerification, sameOwnerHost, scan, type FetchFn } from './fetcher';
import { DISCORD_WEBHOOK, hmacHex, openWebhook, randomToken, sealWebhook, sha256Hex, timingSafeEqual } from './secrets';

export interface Ctx {
  waitUntil(promise: Promise<unknown>): void;
}

export interface Options {
  now?: number;
  limits?: Limits;
  fetchFn?: FetchFn;
}

const ID_RE = /^[A-Za-z0-9_-]{22}$/;
const TOKEN_RE = /^[A-Za-z0-9_-]{22,64}$/;

const API_HEADERS: Record<string, string> = {
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  'Cross-Origin-Resource-Policy': 'same-origin',
};

export function json(status: number, body: unknown, extra: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { ...API_HEADERS, 'Content-Type': 'application/json; charset=utf-8', ...extra } });
}
const fail = (status: number, error: string, extra?: Record<string, string>) => json(status, { error }, extra);

function sameOrigin(request: Request): boolean {
  const origin = request.headers.get('Origin');
  if (origin === null) return true;
  return origin === new URL(request.url).origin;
}

/** IPv6 clients usually own a whole /64, so they are limited as one. */
export function ipBucket(ip: string): string {
  if (!ip.includes(':')) return ip;
  const [head = '', tail = ''] = ip.split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const full = ip.includes('::') ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right] : left;
  return full.slice(0, 4).map((g) => (g || '0').toLowerCase().replace(/^0+(?=.)/, '')).join(':') + '::/64';
}

async function readJson(request: Request, max = 4096): Promise<Record<string, unknown> | null> {
  const type = request.headers.get('content-type') ?? '';
  if (!/^application\/json\s*(;|$)/i.test(type)) return null;
  const text = await request.text();
  if (text.length > max) return null;
  try {
    const v = JSON.parse(text);
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function lang(v: unknown): Lang {
  return v === 'en' ? 'en' : 'es';
}

const SCAN_ERROR: Record<FetchError['code'], [number, string]> = {
  bad_url: [400, 'bad_url'],
  unreachable: [502, 'unreachable'],
  too_many_redirects: [502, 'too_many_redirects'],
  not_html: [422, 'not_html'],
  http_error: [502, 'http_error'],
};

function scanFailure(e: unknown): Response {
  if (e instanceof FetchError) {
    const [status, code] = SCAN_ERROR[e.code];
    return fail(status, code);
  }
  return fail(502, 'unreachable');
}

class Api {
  readonly now: number;
  readonly limits: Limits;
  readonly fetchFn: FetchFn;
  constructor(
    readonly request: Request,
    readonly env: Env,
    readonly ctx: Ctx,
    opts: Options,
  ) {
    this.now = opts.now ?? Math.floor(Date.now() / 1000);
    this.limits = opts.limits ?? DEFAULT_LIMITS;
    this.fetchFn = opts.fetchFn ?? ((input, init) => fetch(input, init));
  }

  private ipKey?: string;
  async ip(): Promise<string> {
    if (this.ipKey) return this.ipKey;
    if (!this.env.RL_SALT) throw new Error('RL_SALT missing');
    const raw = this.request.headers.get('CF-Connecting-IP') ?? 'unknown';
    this.ipKey = (await hmacHex(this.env.RL_SALT, ipBucket(raw))).slice(0, 32);
    return this.ipKey;
  }

  async limit(name: string, max: number, window: number, cost = 1): Promise<boolean> {
    return db.hit(this.env.DB, `${name}:${await this.ip()}`, max, window, this.now, cost);
  }

  async auth(id: string): Promise<db.SiteRow | Response> {
    if (!ID_RE.test(id)) return fail(404, 'not_found');
    const header = this.request.headers.get('Authorization') ?? '';
    const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
    const site = await db.getSite(this.env.DB, id, this.now);
    // Same answer for "no such site" and "wrong token", so ids cannot be probed.
    if (!site || !TOKEN_RE.test(token) || !timingSafeEqual(await sha256Hex(token), site.manage_hash)) return fail(404, 'not_found');
    return site;
  }

  appUrl(): string {
    return new URL('/', this.request.url).href;
  }

  // ---- public scan, nothing stored
  async scan(): Promise<Response> {
    const body = await readJson(this.request);
    const target = normaliseTarget(typeof body?.url === 'string' ? body.url : '');
    if (!target) return fail(400, 'bad_url');
    if (!(await this.limit('scan', this.limits.scansPerIpHour, 3600))) return fail(429, 'rate_limited', { 'Retry-After': '3600' });
    if (!(await db.hit(this.env.DB, 'scan:global', this.limits.scansPerDay, 86400, this.now))) return fail(429, 'busy');
    try {
      const { snapshot } = await scan(this.fetchFn, target);
      return json(200, { snapshot });
    } catch (e) {
      return scanFailure(e);
    }
  }

  // ---- start watching a site
  async createSite(): Promise<Response> {
    const body = await readJson(this.request);
    const target = normaliseTarget(typeof body?.url === 'string' ? body.url : '');
    if (!target) return fail(400, 'bad_url');
    if (!(await this.limit('site', this.limits.sitesPerIpDay, 86400))) return fail(429, 'rate_limited', { 'Retry-After': '86400' });
    if ((await db.countActive(this.env.DB, this.now)) >= this.limits.maxSites) return fail(503, 'full');
    if (!(await db.hit(this.env.DB, 'scan:global', this.limits.scansPerDay, 86400, this.now))) return fail(429, 'busy');
    let snapshot: Snapshot;
    try {
      snapshot = (await scan(this.fetchFn, target)).snapshot;
    } catch (e) {
      return scanFailure(e);
    }
    const id = randomToken(16);
    const manageToken = randomToken(24);
    const verifyToken = 'scarline-' + randomToken(12);
    const ok = await db.insertSite(
      this.env.DB,
      {
        id,
        url: target.href,
        host: target.hostname,
        lang: lang(body?.lang),
        manageHash: await sha256Hex(manageToken),
        verifyToken,
        now: this.now,
        expires: this.now + this.limits.unverifiedTtlSeconds,
        score: snapshot.score,
        grade: snapshot.grade,
      },
      this.limits.maxSites,
    );
    if (!ok) return fail(503, 'full');
    await db.saveCheck(this.env.DB, id, snapshot, [{ kind: 'baseline', severity: 'info' }], this.now, this.limits.snapshotsKept);
    return json(201, { id, manageToken, verifyToken });
  }

  async getSite(id: string): Promise<Response> {
    const site = await this.auth(id);
    if (site instanceof Response) return site;
    const [snapshot, changes] = await Promise.all([db.latestSnapshot(this.env.DB, id), db.listChanges(this.env.DB, id, 100)]);
    return json(200, {
      id: site.id,
      url: site.url,
      host: site.host,
      lang: site.lang,
      verified: site.verified === 1,
      verifiedBy: site.verified_by,
      verifyToken: site.verify_token,
      expires: site.expires,
      lastCheck: site.last_check,
      nextCheck: site.verified ? site.next_check : null,
      fails: site.fails,
      webhook: site.webhook_hint,
      snapshot,
      changes: changes.map((c) => ({ id: c.id, at: c.at, kind: c.kind, severity: c.severity, params: c.params ? JSON.parse(c.params) : undefined })),
    });
  }

  async verify(id: string): Promise<Response> {
    const site = await this.auth(id);
    if (site instanceof Response) return site;
    if (site.verified) return json(200, { verified: true, by: site.verified_by });
    if (!(await this.limit('verify', 30, 3600))) return fail(429, 'rate_limited');
    const target = normaliseTarget(site.url);
    if (!target) return fail(400, 'bad_url');
    const how = await findVerification(this.fetchFn, target, site.verify_token);
    if (!how) return fail(422, 'not_verified');
    await db.markVerified(this.env.DB, id, how, this.now + this.limits.checkEverySeconds);
    return json(200, { verified: true, by: how });
  }

  async checkNow(id: string): Promise<Response> {
    const site = await this.auth(id);
    if (site instanceof Response) return site;
    if (!site.verified) return fail(403, 'not_verified');
    if (!(await db.claimManual(this.env.DB, id, this.now, this.limits.manualCheckSeconds))) return fail(429, 'too_soon');
    const result = await this.runCheck(site);
    return json(200, result);
  }

  async setWebhook(id: string): Promise<Response> {
    const site = await this.auth(id);
    if (site instanceof Response) return site;
    const body = await readJson(this.request);
    if (body === null) return fail(400, 'bad_request');
    if (body.url === null || body.url === '') {
      await db.setWebhook(this.env.DB, id, null, null);
      return json(200, { webhook: null });
    }
    if (typeof body.url !== 'string' || !DISCORD_WEBHOOK.test(body.url.trim())) return fail(400, 'bad_webhook');
    if (!this.env.WEBHOOK_KEY) return fail(503, 'alerts_unavailable');
    const url = body.url.trim();
    const hint = 'discord…' + url.slice(-4);
    await db.setWebhook(this.env.DB, id, await sealWebhook(this.env.WEBHOOK_KEY, id, url), hint);
    return json(200, { webhook: hint });
  }

  async testWebhook(id: string): Promise<Response> {
    const site = await this.auth(id);
    if (site instanceof Response) return site;
    if (!site.webhook_enc || !this.env.WEBHOOK_KEY) return fail(400, 'no_webhook');
    if (!(await this.limit('wtest', 10, 3600))) return fail(429, 'rate_limited');
    const url = await openWebhook(this.env.WEBHOOK_KEY, id, site.webhook_enc);
    if (!url) return fail(400, 'no_webhook');
    const ok = await sendWebhook(this.fetchFn, url, buildTest(site.host, lang(site.lang)));
    return ok ? json(200, { sent: true }) : fail(502, 'webhook_failed');
  }

  async remove(id: string): Promise<Response> {
    const site = await this.auth(id);
    if (site instanceof Response) return site;
    await db.deleteSite(this.env.DB, id);
    return json(200, { deleted: true });
  }

  // ---- scheduled checks (called by GitHub Actions with a shared secret)
  async cron(): Promise<Response> {
    const secret = this.env.CRON_SECRET;
    const header = this.request.headers.get('Authorization') ?? '';
    const given = header.startsWith('Bearer ') ? header.slice(7) : '';
    if (!secret || secret.length < 24 || !timingSafeEqual(await sha256Hex(given), await sha256Hex(secret))) return fail(404, 'not_found');
    await db.sweep(this.env.DB, this.now, this.limits.changesKeptSeconds);
    let processed = 0;
    for (let i = 0; i < this.limits.sitesPerCronCall; i++) {
      const site = await db.claimDue(this.env.DB, this.now, this.limits.checkEverySeconds);
      if (!site) break;
      await this.runCheck(site);
      processed++;
    }
    const remaining = await db.countDue(this.env.DB, this.now);
    return json(200, { processed, remaining });
  }

  /** Scans a verified site, stores the snapshot and changes, and alerts if needed. */
  async runCheck(site: db.SiteRow): Promise<{ ok: boolean; changes: Change[]; alerted: boolean }> {
    const target = normaliseTarget(site.url);
    let snapshot: Snapshot;
    let verification: string[];
    try {
      if (!target) throw new FetchError('bad_url');
      ({ snapshot, verification } = await scan(this.fetchFn, target));
    } catch (e) {
      if (e instanceof FetchError && e.code === 'bad_url') {
        // The stored URL (or its redirect) is no longer allowed: stop, do not retry.
        await db.unverify(this.env.DB, site.id, this.now, this.now + this.limits.unverifiedTtlSeconds);
        const change: Change = { kind: 'unreachable', severity: 'medium', params: { count: '1' } };
        await db.addChange(this.env.DB, site.id, change, this.now);
        return { ok: false, changes: [change], alerted: false };
      }
      if (!(e instanceof FetchError)) console.error('check failed', site.id, e);
      const fails = await db.recordFailure(this.env.DB, site.id, this.now);
      let alerted = false;
      if (fails === 3) {
        const change: Change = { kind: 'unreachable', severity: 'medium', params: { count: '3' } };
        await db.addChange(this.env.DB, site.id, change, this.now);
        alerted = await this.alert(site, [change]);
        return { ok: false, changes: [change], alerted };
      }
      return { ok: false, changes: [], alerted };
    }
    // The owner can withdraw consent at any time by removing the tag or file.
    const stillOwned =
      (verification.includes(site.verify_token) && sameOwnerHost(new URL(snapshot.finalUrl).hostname, site.host)) ||
      (await findVerification(this.fetchFn, target!, site.verify_token, { fileOnly: true })) !== null;
    if (!stillOwned) {
      const change: Change = { kind: 'verification_lost', severity: 'info' };
      await db.unverify(this.env.DB, site.id, this.now, this.now + this.limits.unverifiedTtlSeconds);
      await db.addChange(this.env.DB, site.id, change, this.now);
      return { ok: true, changes: [change], alerted: false };
    }
    const prev = await db.latestSnapshot(this.env.DB, site.id);
    const changes = prev ? diffSnapshots(prev, snapshot) : [{ kind: 'baseline', severity: 'info' as const }];
    await db.saveCheck(this.env.DB, site.id, snapshot, changes, this.now, this.limits.snapshotsKept);
    const alerted = shouldAlert(changes) ? await this.alert(site, changes, snapshot) : false;
    return { ok: true, changes, alerted };
  }

  async alert(site: db.SiteRow, changes: Change[], snap?: Snapshot): Promise<boolean> {
    if (!site.verified || !site.webhook_enc || !this.env.WEBHOOK_KEY) return false;
    const url = await openWebhook(this.env.WEBHOOK_KEY, site.id, site.webhook_enc);
    if (!url) return false;
    const body = buildAlert(site.host, changes, lang(site.lang), this.appUrl(), snap ? { grade: snap.grade, score: snap.score } : undefined);
    return sendWebhook(this.fetchFn, url, body);
  }
}

/** Single entry point for everything under /api. */
export async function route(request: Request, env: Env, ctx: Ctx, opts: Options = {}): Promise<Response> {
  const url = new URL(request.url);
  const parts = url.pathname.replace(/\/+$/, '').split('/').filter(Boolean); // ['api', ...]
  if (parts[0] !== 'api') return fail(404, 'not_found');
  const method = request.method.toUpperCase();
  if (method !== 'GET' && !sameOrigin(request)) return fail(403, 'forbidden_origin');
  await db.ensureSchema(env.DB);
  const api = new Api(request, env, ctx, opts);
  try {
    const [, a, id, b, c] = parts;
    if (a === 'scan' && !id && method === 'POST') return await api.scan();
    if (a === 'cron' && !id && method === 'POST') return await api.cron();
    if (a === 'sites') {
      if (!id && method === 'POST') return await api.createSite();
      if (id && !b && method === 'GET') return await api.getSite(id);
      if (id && !b && method === 'DELETE') return await api.remove(id);
      if (id && b === 'verify' && !c && method === 'POST') return await api.verify(id);
      if (id && b === 'check' && !c && method === 'POST') return await api.checkNow(id);
      if (id && b === 'webhook' && !c && method === 'PUT') return await api.setWebhook(id);
      if (id && b === 'webhook' && c === 'test' && method === 'POST') return await api.testWebhook(id);
    }
    return fail(404, 'not_found');
  } catch (e) {
    if (e instanceof Error && e.message === 'RL_SALT missing') return fail(503, 'misconfigured');
    return fail(500, 'server_error');
  }
}
