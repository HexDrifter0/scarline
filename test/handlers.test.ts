import { beforeEach, describe, expect, it } from 'vitest';
import { route } from '../server/handlers';
import { DEFAULT_LIMITS, type Env } from '../server/env';
import type { FetchFn } from '../server/fetcher';
import { fakeD1 } from './fakes';

const ctx = { waitUntil() {} };
const ORIGIN = 'https://scarline.pages.dev';

interface Page {
  status?: number;
  headers?: Record<string, string>;
  body?: string;
}

let pages: Map<string, Page>;
let posted: Array<{ url: string; body: unknown }>;
let requested: string[];
let now: number;
let env: Env;

const fetchFn: FetchFn = async (url, init) => {
  if (init?.method === 'POST') {
    posted.push({ url, body: JSON.parse(String(init.body)) });
    return new Response(null, { status: 204 });
  }
  requested.push(url);
  const p = pages.get(url);
  if (!p) return new Response('nope', { status: 404, headers: { 'content-type': 'text/html' } });
  return new Response(p.body ?? '', { status: p.status ?? 200, headers: { 'content-type': 'text/html', ...p.headers } });
};

function req(method: string, path: string, body?: unknown, token?: string, extra: Record<string, string> = {}) {
  const headers: Record<string, string> = { 'CF-Connecting-IP': '203.0.113.9', ...extra };
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (token) headers.Authorization = `Bearer ${token}`;
  return route(new Request(ORIGIN + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) }), env, ctx, { now, fetchFn });
}

const SAFE = { 'strict-transport-security': 'max-age=31536000', 'content-security-policy': "default-src 'self'", 'x-frame-options': 'DENY', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'permissions-policy': 'camera=()' };
const HOOK = 'https://discord.com/api/webhooks/123456789012/abcdefghijklmnopqrstuvwxyz_ABCDEF';

beforeEach(() => {
  pages = new Map([['https://shop.es/', { headers: SAFE, body: '<html><head><script src="/a.js"></script></head></html>' }], ['https://shop.es/a.js', { body: 'console.log(1)' }]]);
  posted = [];
  requested = [];
  now = 1_800_000_000;
  env = { DB: fakeD1(), RL_SALT: 'salt-salt-salt', WEBHOOK_KEY: 'webhook-key-for-tests-0123456789', CRON_SECRET: 'cron-secret-0123456789-abcdef' };
});

async function createVerified() {
  const r = await req('POST', '/api/sites', { url: 'shop.es', lang: 'en' });
  expect(r.status).toBe(201);
  const site = (await r.json()) as { id: string; manageToken: string; verifyToken: string };
  pages.set('https://shop.es/', { headers: SAFE, body: `<html><head><meta name="scarline-verification" content="${site.verifyToken}"><script src="/a.js"></script></head></html>` });
  const v = await req('POST', `/api/sites/${site.id}/verify`, {}, site.manageToken);
  expect(v.status).toBe(200);
  return site;
}

describe('scan', () => {
  it('scans a public page and grades it', async () => {
    const r = await req('POST', '/api/scan', { url: 'shop.es' });
    expect(r.status).toBe(200);
    const { snapshot } = (await r.json()) as { snapshot: { grade: string; scripts: Array<{ hash: string }> } };
    expect(snapshot.grade).toBe('A');
    expect(snapshot.scripts[0]?.hash).toMatch(/^sha256-/);
    expect(r.headers.get('cache-control')).toBe('no-store');
  });
  it('rejects private targets without fetching', async () => {
    const r = await req('POST', '/api/scan', { url: 'http://127.0.0.1/admin' });
    expect(r.status).toBe(400);
    expect(requested).toEqual([]);
  });
  it('refuses redirects into private space', async () => {
    pages.set('https://shop.es/', { status: 302, headers: { location: 'http://169.254.169.254/latest' } });
    const r = await req('POST', '/api/scan', { url: 'shop.es' });
    expect(r.status).toBe(400);
    expect(requested).toEqual(['https://shop.es/']);
  });
  it('rate limits per IP', async () => {
    for (let i = 0; i < DEFAULT_LIMITS.scansPerIpHour; i++) expect((await req('POST', '/api/scan', { url: 'shop.es' })).status).toBe(200);
    expect((await req('POST', '/api/scan', { url: 'shop.es' })).status).toBe(429);
  });
  it('blocks cross-origin writes', async () => {
    const r = await req('POST', '/api/scan', { url: 'shop.es' }, undefined, { Origin: 'https://evil.io' });
    expect(r.status).toBe(403);
  });
});

describe('sites', () => {
  it('needs the manage token and hides whether an id exists', async () => {
    const r = await req('POST', '/api/sites', { url: 'shop.es' });
    const { id } = (await r.json()) as { id: string };
    expect((await req('GET', `/api/sites/${id}`, undefined, 'x'.repeat(32))).status).toBe(404);
    expect((await req('GET', `/api/sites/${'a'.repeat(22)}`, undefined, 'x'.repeat(32))).status).toBe(404);
  });
  it('does not verify without the token on the page', async () => {
    const r = await req('POST', '/api/sites', { url: 'shop.es' });
    const s = (await r.json()) as { id: string; manageToken: string };
    expect((await req('POST', `/api/sites/${s.id}/verify`, {}, s.manageToken)).status).toBe(422);
  });
  it('verifies via the well-known file', async () => {
    const r = await req('POST', '/api/sites', { url: 'shop.es' });
    const s = (await r.json()) as { id: string; manageToken: string; verifyToken: string };
    pages.set('https://shop.es/.well-known/scarline.txt', { body: s.verifyToken + '\n' });
    const v = await req('POST', `/api/sites/${s.id}/verify`, {}, s.manageToken);
    expect(await v.json()).toEqual({ verified: true, by: 'file' });
  });
  it('does not accept the token from another subdomain', async () => {
    const r = await req('POST', '/api/sites', { url: 'shop.es' });
    const s = (await r.json()) as { id: string; manageToken: string; verifyToken: string };
    pages.set('https://shop.es/.well-known/scarline.txt', { status: 302, headers: { location: 'https://evil.shop.es/t.txt' } });
    pages.set('https://evil.shop.es/t.txt', { body: s.verifyToken });
    expect((await req('POST', `/api/sites/${s.id}/verify`, {}, s.manageToken)).status).toBe(422);
  });
  it('expires unverified sites', async () => {
    const r = await req('POST', '/api/sites', { url: 'shop.es' });
    const s = (await r.json()) as { id: string; manageToken: string };
    now += DEFAULT_LIMITS.unverifiedTtlSeconds + 1;
    expect((await req('GET', `/api/sites/${s.id}`, undefined, s.manageToken)).status).toBe(404);
  });
  it('only accepts Discord webhook URLs and never returns them', async () => {
    const s = await createVerified();
    expect((await req('PUT', `/api/sites/${s.id}/webhook`, { url: 'https://evil.io/hook' }, s.manageToken)).status).toBe(400);
    const ok = await req('PUT', `/api/sites/${s.id}/webhook`, { url: HOOK }, s.manageToken);
    expect(await ok.json()).toEqual({ webhook: 'discord…CDEF' });
    const view = await (await req('GET', `/api/sites/${s.id}`, undefined, s.manageToken)).text();
    expect(view).not.toContain('abcdefghijklmnop');
    expect((await req('POST', `/api/sites/${s.id}/webhook/test`, {}, s.manageToken)).status).toBe(200);
    expect(posted[0]?.url).toBe(HOOK);
  });
  it('deletes everything', async () => {
    const s = await createVerified();
    expect((await req('DELETE', `/api/sites/${s.id}`, undefined, s.manageToken)).status).toBe(200);
    expect((await req('GET', `/api/sites/${s.id}`, undefined, s.manageToken)).status).toBe(404);
  });
});

describe('cron', () => {
  it('rejects a wrong secret', async () => {
    expect((await req('POST', '/api/cron', undefined, 'wrong')).status).toBe(404);
  });
  it('detects a new skimmer script and alerts Discord', async () => {
    const s = await createVerified();
    await req('PUT', `/api/sites/${s.id}/webhook`, { url: HOOK }, s.manageToken);
    pages.set('https://shop.es/', {
      headers: SAFE,
      body: `<meta name="scarline-verification" content="${s.verifyToken}"><script src="/a.js"></script><script src="https://skimmer.ru/s.js"></script>`,
    });
    pages.set('https://skimmer.ru/s.js', { body: 'steal()' });
    now += DEFAULT_LIMITS.checkEverySeconds;
    const r = await req('POST', '/api/cron', undefined, env.CRON_SECRET);
    expect(await r.json()).toEqual({ processed: 1, remaining: 0 });
    expect(posted).toHaveLength(1);
    const body = posted[0]!.body as { allowed_mentions: unknown; embeds: Array<{ description: string }> };
    expect(body.allowed_mentions).toEqual({ parse: [] });
    expect(body.embeds[0]!.description).toContain('skimmer.ru');
    const view = (await (await req('GET', `/api/sites/${s.id}`, undefined, s.manageToken)).json()) as { changes: Array<{ kind: string }> };
    expect(view.changes.map((c) => c.kind)).toContain('script_added');
  });
  it('stops watching when the owner removes the verification code', async () => {
    const s = await createVerified();
    pages.set('https://shop.es/', { headers: SAFE, body: '<script src="/a.js"></script>' });
    now += DEFAULT_LIMITS.checkEverySeconds;
    await req('POST', '/api/cron', undefined, env.CRON_SECRET);
    const view = (await (await req('GET', `/api/sites/${s.id}`, undefined, s.manageToken)).json()) as { verified: boolean; changes: Array<{ kind: string }> };
    expect(view.verified).toBe(false);
    expect(view.changes[0]?.kind).toBe('verification_lost');
  });
  it('does nothing when no site is due', async () => {
    await createVerified();
    const r = await req('POST', '/api/cron', undefined, env.CRON_SECRET);
    expect(await r.json()).toEqual({ processed: 0, remaining: 0 });
  });
});
