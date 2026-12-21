// Pure analysis code shared by the server (which fetches pages) and the tests.
// It reads only what any browser receives: the HTML of one page, its response
// headers and the bytes of the scripts it loads. Nothing here probes a site.

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export const WATCHED_HEADERS = [
  'strict-transport-security',
  'content-security-policy',
  'content-security-policy-report-only',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy',
] as const;
export type HeaderName = (typeof WATCHED_HEADERS)[number];

export interface ScriptInfo {
  /** Absolute URL of the script. */
  src: string;
  host: string;
  /** Loaded from a different site than the page (registrable-domain heuristic). */
  thirdParty: boolean;
  /** The integrity attribute as written in the HTML, if any. */
  integrity: string | null;
  /** sha256-<base64> of the bytes we downloaded, or null if we could not fetch it. */
  hash: string | null;
}

export interface Finding {
  id: string;
  severity: Severity;
  params?: Record<string, string>;
}

export interface Snapshot {
  v: 1;
  url: string;
  finalUrl: string;
  status: number;
  https: boolean;
  headers: Record<HeaderName, string | null>;
  scripts: ScriptInfo[];
  inlineScripts: number;
  mixed: string[];
  insecureForms: string[];
  /** True when the page had more external scripts than we hash per check. */
  scriptsTruncated: boolean;
  score: number;
  grade: string;
  findings: Finding[];
}

export interface Change {
  kind: string;
  severity: Severity;
  params?: Record<string, string>;
}

export const LIMITS = {
  maxScripts: 12,
  maxListed: 40,
} as const;

// ---------------------------------------------------------------- HTML parsing

export interface ParsedTag {
  name: string;
  attrs: Record<string, string>;
}

const ATTR_RE = /([^\s"'=<>`/]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

function parseAttrs(raw: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  for (const m of raw.matchAll(ATTR_RE)) {
    const name = (m[1] ?? '').toLowerCase();
    if (!name || name in attrs) continue;
    attrs[name] = decodeEntities(m[2] ?? m[3] ?? m[4] ?? '');
  }
  return attrs;
}

function decodeEntities(s: string): string {
  return s
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .trim();
}

/**
 * Finds the tags we care about. It is a tolerant scanner, not a full HTML
 * parser: comments are skipped and the content of <script> and <style> is
 * not scanned for tags, so text inside them cannot fake an element.
 */
export function scanTags(html: string, wanted: ReadonlySet<string>): { tags: ParsedTag[]; inlineScripts: number } {
  const tags: ParsedTag[] = [];
  let inlineScripts = 0;
  const src = html.slice(0, 3_000_000);
  const re = /<!--[\s\S]*?(?:-->|$)|<([a-zA-Z][a-zA-Z0-9-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(src)) !== null) {
    const name = m[1]?.toLowerCase();
    if (!name) continue; // a comment
    const attrs = parseAttrs(m[2] ?? '');
    if (name === 'script' || name === 'style') {
      // Skip raw text up to the matching close tag.
      const close = new RegExp(`</${name}\\s*>`, 'ig');
      close.lastIndex = re.lastIndex;
      const end = close.exec(src);
      const body = src.slice(re.lastIndex, end ? end.index : src.length);
      re.lastIndex = end ? close.lastIndex : src.length;
      if (name === 'script' && !('src' in attrs)) {
        const type = (attrs.type ?? '').toLowerCase();
        const executable = type === '' || type.includes('javascript') || type === 'module';
        if (executable && body.trim()) inlineScripts++;
      }
    }
    if (wanted.has(name)) tags.push({ name, attrs });
  }
  return { tags, inlineScripts };
}

function resolve(ref: string, base: string): URL | null {
  if (!ref || /^(data|blob|javascript|about|mailto|tel):/i.test(ref)) return null;
  try {
    return new URL(ref, base);
  } catch {
    return null;
  }
}

// A tiny registrable-domain guess: last two labels, or three for common
// two-level public suffixes. Good enough to tell "your site" from "someone else".
const TWO_LEVEL = new Set(['co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.es', 'org.es', 'nom.es', 'gob.es', 'com.au', 'com.br', 'com.mx', 'com.ar', 'co.jp', 'co.nz', 'com.tr', 'co.in']);
export function siteOf(host: string): string {
  const labels = host.toLowerCase().replace(/\.$/, '').split('.');
  if (labels.length <= 2) return labels.join('.');
  const last2 = labels.slice(-2).join('.');
  return TWO_LEVEL.has(last2) ? labels.slice(-3).join('.') : last2;
}

export interface PageParse {
  scripts: Array<{ src: string; host: string; thirdParty: boolean; integrity: string | null }>;
  inlineScripts: number;
  mixed: string[];
  insecureForms: string[];
  verification: string[];
}

const WANTED = new Set(['script', 'link', 'img', 'iframe', 'audio', 'video', 'source', 'embed', 'object', 'form', 'base', 'meta']);

export function parsePage(html: string, pageUrl: string): PageParse {
  const { tags, inlineScripts } = scanTags(html, WANTED);
  let base = pageUrl;
  const baseTag = tags.find((t) => t.name === 'base' && t.attrs.href);
  if (baseTag) {
    const b = resolve(baseTag.attrs.href ?? '', pageUrl);
    if (b && (b.protocol === 'https:' || b.protocol === 'http:')) base = b.href;
  }
  const page = new URL(pageUrl);
  const pageSite = siteOf(page.hostname);
  const httpsPage = page.protocol === 'https:';
  const scripts: PageParse['scripts'] = [];
  const seen = new Set<string>();
  const mixed = new Set<string>();
  const insecureForms = new Set<string>();
  const verification: string[] = [];

  const noteMixed = (u: URL | null) => {
    if (httpsPage && u && u.protocol === 'http:') mixed.add(u.href);
  };

  for (const t of tags) {
    const a = t.attrs;
    switch (t.name) {
      case 'script': {
        const u = resolve(a.src ?? '', base);
        if (!u) break;
        noteMixed(u);
        if (seen.has(u.href)) break;
        seen.add(u.href);
        scripts.push({
          src: u.href,
          host: u.hostname,
          thirdParty: siteOf(u.hostname) !== pageSite,
          integrity: a.integrity ? a.integrity : null,
        });
        break;
      }
      case 'link': {
        const rel = (a.rel ?? '').toLowerCase().split(/\s+/);
        if (rel.some((r) => r === 'stylesheet' || r === 'modulepreload' || r === 'preload' || r === 'icon')) noteMixed(resolve(a.href ?? '', base));
        break;
      }
      case 'img':
      case 'iframe':
      case 'audio':
      case 'video':
      case 'source':
      case 'embed':
        noteMixed(resolve(a.src ?? '', base));
        break;
      case 'object':
        noteMixed(resolve(a.data ?? '', base));
        break;
      case 'form': {
        const u = resolve(a.action ?? '', base);
        if (httpsPage && u && u.protocol === 'http:') insecureForms.add(u.href);
        if (!httpsPage && (a.action === undefined || (u && u.protocol === 'http:'))) {
          // The whole page is plain HTTP; that is reported once as no_https.
        }
        break;
      }
      case 'meta':
        if ((a.name ?? '').toLowerCase() === 'scarline-verification' && a.content) verification.push(a.content);
        break;
    }
  }
  return {
    scripts,
    inlineScripts,
    mixed: [...mixed].slice(0, LIMITS.maxListed),
    insecureForms: [...insecureForms].slice(0, LIMITS.maxListed),
    verification,
  };
}

// ------------------------------------------------------------------- headers

export function pickHeaders(get: (name: string) => string | null): Record<HeaderName, string | null> {
  const out = {} as Record<HeaderName, string | null>;
  for (const h of WATCHED_HEADERS) {
    const v = get(h);
    out[h] = v === null ? null : v.trim().slice(0, 2000);
  }
  return out;
}

/** Returns the directives of a CSP string as a map (lowercased names). */
export function parseCsp(csp: string | null): Map<string, string[]> {
  const map = new Map<string, string[]>();
  if (!csp) return map;
  for (const part of csp.split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    const name = tokens.shift()?.toLowerCase();
    if (name && !map.has(name)) map.set(name, tokens);
  }
  return map;
}

/** True when the CSP lets any inline script run (no nonce or hash to limit it). */
export function cspAllowsInlineScript(csp: string | null): boolean {
  const d = parseCsp(csp);
  const list = d.get('script-src') ?? d.get('default-src');
  if (!list) return true;
  const lower = list.map((s) => s.toLowerCase());
  if (!lower.includes("'unsafe-inline'")) return false;
  // Browsers ignore 'unsafe-inline' when a nonce, hash or 'strict-dynamic' is present.
  return !lower.some((s) => s.startsWith("'nonce-") || s.startsWith("'sha256-") || s.startsWith("'sha384-") || s.startsWith("'sha512-") || s === "'strict-dynamic'");
}

/** True when `b` lets more script run than `a` (unsafe-eval, wildcard, new hosts, lost frame-ancestors). */
export function cspWeakerScripts(a: string | null, b: string | null): boolean {
  const pa = parseCsp(a), pb = parseCsp(b);
  const src = (d: Map<string, string[]>) => new Set((d.get('script-src') ?? d.get('default-src') ?? ['*']).map((s) => s.toLowerCase()));
  const sa = src(pa), sb = src(pb);
  for (const tok of sb) if (!sa.has(tok) && !tok.startsWith("'nonce-") && !tok.startsWith("'sha")) return true;
  if (pa.has('frame-ancestors') && !pb.has('frame-ancestors')) return true;
  if (pa.has('object-src') && !pb.has('object-src') && !pb.has('default-src')) return true;
  return false;
}

function hstsMaxAge(v: string | null): number {
  const m = v?.match(/max-age\s*=\s*"?(\d+)/i);
  return m ? Number(m[1]) : 0;
}

// -------------------------------------------------------------------- scoring

const WEIGHT: Record<Severity, number> = { critical: 40, high: 15, medium: 7, low: 3, info: 0 };

export function findingsFor(s: Omit<Snapshot, 'score' | 'grade' | 'findings'>): Finding[] {
  const f: Finding[] = [];
  const h = s.headers;
  if (!s.https) f.push({ id: 'no_https', severity: 'critical' });
  if (s.https) {
    if (!h['strict-transport-security']) f.push({ id: 'no_hsts', severity: 'high' });
    else if (hstsMaxAge(h['strict-transport-security']) < 15_552_000) f.push({ id: 'weak_hsts', severity: 'low' });
  }
  const csp = h['content-security-policy'];
  if (!csp) {
    f.push({ id: h['content-security-policy-report-only'] ? 'csp_report_only' : 'no_csp', severity: h['content-security-policy-report-only'] ? 'medium' : 'high' });
  } else if (cspAllowsInlineScript(csp)) {
    f.push({ id: 'csp_unsafe_inline', severity: 'medium' });
  }
  const frameAncestors = parseCsp(csp).has('frame-ancestors');
  if (!h['x-frame-options'] && !frameAncestors) f.push({ id: 'no_frame_protection', severity: 'medium' });
  if ((h['x-content-type-options'] ?? '').toLowerCase() !== 'nosniff') f.push({ id: 'no_nosniff', severity: 'low' });
  if (!h['referrer-policy']) f.push({ id: 'no_referrer_policy', severity: 'low' });
  if (!h['permissions-policy']) f.push({ id: 'no_permissions_policy', severity: 'low' });
  if (s.mixed.length) f.push({ id: 'mixed_content', severity: 'high', params: { count: String(s.mixed.length) } });
  if (s.insecureForms.length) f.push({ id: 'insecure_form', severity: 'high', params: { count: String(s.insecureForms.length) } });
  const noSri = s.scripts.filter((x) => x.thirdParty && !x.integrity);
  if (noSri.length) f.push({ id: 'third_party_no_sri', severity: 'medium', params: { count: String(noSri.length) } });
  return f;
}

export function scoreOf(findings: Finding[]): { score: number; grade: string } {
  let penalty = 0;
  for (const x of findings) {
    if (x.id === 'third_party_no_sri') penalty += Math.min(21, 3 * Number(x.params?.count ?? 1));
    else penalty += WEIGHT[x.severity];
  }
  const score = Math.max(0, 100 - penalty);
  const critical = findings.some((x) => x.severity === 'critical');
  const grade = critical ? (score >= 40 ? 'D' : 'F') : score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  return { score, grade };
}

export function buildSnapshot(input: Omit<Snapshot, 'v' | 'score' | 'grade' | 'findings'>): Snapshot {
  const base = { v: 1 as const, ...input };
  const findings = findingsFor(base);
  return { ...base, ...scoreOf(findings), findings };
}

// ---------------------------------------------------------------------- diff

const HEADER_REMOVED_SEVERITY: Record<HeaderName, Severity> = {
  'strict-transport-security': 'high',
  'content-security-policy': 'high',
  'content-security-policy-report-only': 'low',
  'x-frame-options': 'medium',
  'x-content-type-options': 'low',
  'referrer-policy': 'low',
  'permissions-policy': 'low',
};

function short(v: string | null, n = 160): string {
  if (v === null) return '';
  return v.length > n ? v.slice(0, n - 1) + '…' : v;
}

export function diffSnapshots(prev: Snapshot, next: Snapshot): Change[] {
  const out: Change[] = [];
  if (prev.https && !next.https) out.push({ kind: 'https_lost', severity: 'critical' });
  if (!prev.https && next.https) out.push({ kind: 'https_gained', severity: 'info' });

  for (const h of WATCHED_HEADERS) {
    const a = prev.headers[h];
    const b = next.headers[h];
    if (a === b) continue;
    if (a !== null && b === null) out.push({ kind: 'header_removed', severity: HEADER_REMOVED_SEVERITY[h], params: { header: h, before: short(a) } });
    else if (a === null && b !== null) out.push({ kind: 'header_added', severity: 'info', params: { header: h, after: short(b) } });
    else if (h === 'content-security-policy' && !cspAllowsInlineScript(a) && cspAllowsInlineScript(b)) {
      out.push({ kind: 'csp_weakened', severity: 'high', params: { header: h, before: short(a), after: short(b) } });
    } else if (h === 'content-security-policy' && cspWeakerScripts(a, b)) {
      out.push({ kind: 'csp_loosened', severity: 'high', params: { header: h, before: short(a), after: short(b) } });
    } else if (h === 'strict-transport-security' && hstsMaxAge(b) < hstsMaxAge(a)) {
      out.push({ kind: 'header_weakened', severity: 'medium', params: { header: h, before: short(a), after: short(b) } });
    } else {
      out.push({ kind: 'header_changed', severity: h === 'content-security-policy' ? 'medium' : 'low', params: { header: h, before: short(a), after: short(b) } });
    }
  }

  const before = new Map(prev.scripts.map((s) => [s.src, s]));
  const after = new Map(next.scripts.map((s) => [s.src, s]));
  const knownHosts = new Set(prev.scripts.map((s) => s.host));
  let firstPartyChanged = 0;
  const firstPartyAdded: ScriptInfo[] = [];

  for (const s of next.scripts) {
    const old = before.get(s.src);
    if (!old) {
      // A versioned first-party bundle renamed by a deploy is noise, not news.
      if (!s.thirdParty) {
        firstPartyAdded.push(s);
        continue;
      }
      out.push({
        kind: 'script_added',
        severity: knownHosts.has(s.host) ? 'medium' : 'high',
        params: { src: short(s.src, 200), host: s.host, sri: s.integrity ? 'yes' : 'no' },
      });
      continue;
    }
    if (old.integrity && !s.integrity) out.push({ kind: 'sri_removed', severity: 'high', params: { src: short(s.src, 200), host: s.host } });
    else if (old.hash && s.hash && old.hash !== s.hash) {
      if (!s.thirdParty) firstPartyChanged++;
      else if (s.integrity) out.push({ kind: 'script_changed_sri', severity: 'info', params: { src: short(s.src, 200), host: s.host } });
      else out.push({ kind: 'script_changed', severity: 'medium', params: { src: short(s.src, 200), host: s.host } });
    }
  }
  for (const s of prev.scripts) {
    if (!after.has(s.src) && s.thirdParty) out.push({ kind: 'script_removed', severity: 'info', params: { src: short(s.src, 200), host: s.host } });
  }
  // A renamed bundle replaces a removed one; anything beyond that is a genuinely new script.
  const firstPartyRemoved = prev.scripts.filter((s) => !s.thirdParty && !after.has(s.src)).length;
  firstPartyChanged += Math.min(firstPartyAdded.length, firstPartyRemoved);
  for (const s of firstPartyAdded.slice(firstPartyRemoved)) {
    out.push({ kind: 'first_party_added', severity: 'medium', params: { src: short(s.src, 200), host: s.host } });
  }
  if (next.inlineScripts > prev.inlineScripts) {
    out.push({ kind: 'inline_added', severity: 'medium', params: { before: String(prev.inlineScripts), after: String(next.inlineScripts) } });
  }
  if (firstPartyChanged) out.push({ kind: 'first_party_changed', severity: 'low', params: { count: String(firstPartyChanged) } });

  const oldMixed = new Set(prev.mixed);
  const newMixed = next.mixed.filter((m) => !oldMixed.has(m));
  if (newMixed.length) out.push({ kind: 'mixed_added', severity: 'high', params: { count: String(newMixed.length), example: short(newMixed[0] ?? '', 200) } });
  const oldForms = new Set(prev.insecureForms);
  const newForms = next.insecureForms.filter((m) => !oldForms.has(m));
  if (newForms.length) out.push({ kind: 'insecure_form_added', severity: 'high', params: { count: String(newForms.length), example: short(newForms[0] ?? '', 200) } });

  if (prev.finalUrl !== next.finalUrl && new URL(prev.finalUrl).host !== new URL(next.finalUrl).host) {
    out.push({ kind: 'redirect_changed', severity: 'high', params: { before: short(prev.finalUrl, 200), after: short(next.finalUrl, 200) } });
  }

  if (out.length && prev.score !== next.score) {
    out.push({ kind: 'score_changed', severity: next.score < prev.score ? 'low' : 'info', params: { before: String(prev.score), after: String(next.score) } });
  }
  return out.sort((x, y) => SEVERITY_ORDER.indexOf(x.severity) - SEVERITY_ORDER.indexOf(y.severity));
}

export function worst(changes: Change[]): Severity | null {
  let best: Severity | null = null;
  for (const c of changes) if (best === null || SEVERITY_ORDER.indexOf(c.severity) < SEVERITY_ORDER.indexOf(best)) best = c.severity;
  return best;
}

// ------------------------------------------------------------------- URL rules

/**
 * Accepts only ordinary public web addresses: http(s), default port, a
 * hostname with a dot, no IP literals, no local names, no credentials.
 * Returns the normalised URL or null.
 */
export function normaliseTarget(input: string): URL | null {
  let raw = input.trim();
  if (!raw || raw.length > 500) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) raw = 'https://' + raw;
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return null;
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
  if (u.username || u.password) return null;
  if (u.port && u.port !== '80' && u.port !== '443') return null;
  const host = u.hostname.toLowerCase().replace(/\.$/, '');
  if (!host.includes('.') || host.length > 253) return null;
  if (/^[\d.]+$/.test(host) || host.startsWith('[') || host.includes(':')) return null;
  if (/(^|\.)(localhost|local|internal|intranet|lan|home|corp|home\.arpa|localdomain|test|invalid|example|onion)$/.test(host)) return null;
  if (!/^[a-z0-9.-]+$/.test(host) || host.split('.').some((l) => !l || l.length > 63 || l.startsWith('-') || l.endsWith('-'))) return null;
  u.hash = '';
  return u;
}
