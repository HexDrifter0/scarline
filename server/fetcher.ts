// Fetches one public page the way a browser would, plus the scripts it loads.
// Passive only: plain GET requests, an honest User-Agent, size and time caps,
// and every redirect hop is checked against the same URL rules.

import { LIMITS, buildSnapshot, normaliseTarget, parsePage, pickHeaders, type Snapshot } from '../src/analyze';

export const USER_AGENT = 'Scarline/1.0 (+https://scarline.pages.dev/bot; passive security-header check)';

export type FetchFn = (input: string, init?: RequestInit) => Promise<Response>;

export interface FetchedPage {
  url: string;
  finalUrl: string;
  status: number;
  headers: Headers;
  html: string;
}

export class FetchError extends Error {
  constructor(public code: 'bad_url' | 'unreachable' | 'too_many_redirects' | 'not_html' | 'http_error', message?: string) {
    super(message ?? code);
  }
}

const PAGE_MAX = 2_000_000;
const SCRIPT_MAX = 3_000_000;
const TIMEOUT_MS = 10_000;

async function readCapped(res: Response, max: number): Promise<Uint8Array<ArrayBuffer>> {
  if (!res.body) return new Uint8Array(0);
  const reader = res.body.getReader();
  const parts: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    const room = max - total;
    if (value.byteLength >= room) {
      parts.push(value.subarray(0, room));
      total += room;
      await reader.cancel().catch(() => {});
      break;
    }
    parts.push(value);
    total += value.byteLength;
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

async function get(fetchFn: FetchFn, url: string, accept: string): Promise<Response> {
  return fetchFn(url, {
    method: 'GET',
    redirect: 'manual',
    headers: { 'User-Agent': USER_AGENT, Accept: accept, 'Accept-Language': 'es,en;q=0.8' },
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
}

/** GET with manually followed redirects (max 5), each hop re-validated. */
async function follow(fetchFn: FetchFn, start: URL, accept: string): Promise<{ res: Response; url: URL }> {
  let url = start;
  for (let hop = 0; hop <= 5; hop++) {
    let res: Response;
    try {
      res = await get(fetchFn, url.href, accept);
    } catch {
      throw new FetchError('unreachable');
    }
    if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
      await res.body?.cancel().catch(() => {});
      let next: URL | null = null;
      try {
        next = normaliseTarget(new URL(res.headers.get('location') ?? '', url).href);
      } catch {
        next = null;
      }
      if (!next) throw new FetchError('bad_url', 'redirect to a disallowed address');
      url = next;
      continue;
    }
    return { res, url };
  }
  throw new FetchError('too_many_redirects');
}

export async function fetchPage(fetchFn: FetchFn, target: URL): Promise<FetchedPage> {
  const { res, url } = await follow(fetchFn, target, 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5');
  const type = (res.headers.get('content-type') ?? '').toLowerCase();
  if (res.status >= 400) {
    await res.body?.cancel().catch(() => {});
    throw new FetchError('http_error', String(res.status));
  }
  if (type && !type.includes('html')) {
    await res.body?.cancel().catch(() => {});
    throw new FetchError('not_html');
  }
  const bytes = await readCapped(res, PAGE_MAX);
  return { url: target.href, finalUrl: url.href, status: res.status, headers: res.headers, html: new TextDecoder().decode(bytes) };
}

function b64(bytes: ArrayBuffer): string {
  let s = '';
  for (const b of new Uint8Array(bytes)) s += String.fromCharCode(b);
  return btoa(s);
}

async function hashScript(fetchFn: FetchFn, src: string): Promise<string | null> {
  const u = normaliseTarget(src);
  if (!u) return null;
  try {
    const { res } = await follow(fetchFn, u, '*/*');
    if (res.status >= 400) {
      await res.body?.cancel().catch(() => {});
      return null;
    }
    const bytes = await readCapped(res, SCRIPT_MAX);
    const digest = await crypto.subtle.digest('SHA-256', bytes);
    return 'sha256-' + b64(digest);
  } catch {
    return null;
  }
}

export interface ScanResult {
  snapshot: Snapshot;
  verification: string[];
}

/** Fetches a page and up to LIMITS.maxScripts of its external scripts, then builds a snapshot. */
export async function scan(fetchFn: FetchFn, target: URL): Promise<ScanResult> {
  const page = await fetchPage(fetchFn, target);
  const parsed = parsePage(page.html, page.finalUrl);
  // Third-party scripts first: they are the ones that can change behind your back.
  const ordered = [...parsed.scripts].sort((a, b) => Number(b.thirdParty) - Number(a.thirdParty));
  const toHash = ordered.slice(0, LIMITS.maxScripts);
  const hashes = await Promise.all(toHash.map((s) => hashScript(fetchFn, s.src)));
  const hashOf = new Map(toHash.map((s, i) => [s.src, hashes[i] ?? null]));
  const scripts = parsed.scripts.slice(0, LIMITS.maxListed).map((s) => ({ ...s, hash: hashOf.get(s.src) ?? null }));
  const snapshot = buildSnapshot({
    url: page.url,
    finalUrl: page.finalUrl,
    status: page.status,
    https: new URL(page.finalUrl).protocol === 'https:',
    headers: pickHeaders((h) => page.headers.get(h)),
    scripts,
    inlineScripts: parsed.inlineScripts,
    mixed: parsed.mixed,
    insecureForms: parsed.insecureForms,
    scriptsTruncated: parsed.scripts.length > LIMITS.maxScripts,
  });
  return { snapshot, verification: parsed.verification };
}

/** Looks for the ownership token in the page meta tag or in /.well-known/scarline.txt. */
export async function findVerification(fetchFn: FetchFn, target: URL, token: string, opts: { fileOnly?: boolean } = {}): Promise<'meta' | 'file' | null> {
  if (!opts.fileOnly) try {
    const page = await fetchPage(fetchFn, target);
    // The token must come from the site itself, not from wherever an open redirect points.
    const sameSite = sameOwnerHost(new URL(page.finalUrl).hostname, target.hostname);
    if (sameSite && parsePage(page.html, page.finalUrl).verification.includes(token)) return 'meta';
  } catch {
    // fall through to the file method
  }
  try {
    const fileUrl = new URL('/.well-known/scarline.txt', target.origin);
    const { res, url } = await follow(fetchFn, fileUrl, 'text/plain');
    if (res.status === 200 && sameOwnerHost(url.hostname, target.hostname)) {
      const text = new TextDecoder().decode(await readCapped(res, 4096));
      if (text.split(/\s+/).includes(token)) return 'file';
    } else {
      await res.body?.cancel().catch(() => {});
    }
  } catch {
    // not found
  }
  return null;
}

/** Ownership proof must come from the same host (www. and apex count as one), not any subdomain. */
export function sameOwnerHost(a: string, b: string): boolean {
  const strip = (h: string) => h.toLowerCase().replace(/\.$/, '').replace(/^www\./, '');
  return strip(a) === strip(b);
}
