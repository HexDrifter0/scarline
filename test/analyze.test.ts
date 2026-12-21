import { describe, expect, it } from 'vitest';
import { buildSnapshot, diffSnapshots, normaliseTarget, parsePage, pickHeaders, scoreOf, siteOf, worst, type Snapshot } from '../src/analyze';
import { CHANGES, FINDINGS, changeText, findingText } from '../src/messages';

const goodHeaders = {
  'strict-transport-security': 'max-age=31536000; includeSubDomains',
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
  'content-security-policy-report-only': null,
  'x-frame-options': 'DENY',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'permissions-policy': 'camera=()',
};

function snap(over: Partial<Parameters<typeof buildSnapshot>[0]> = {}): Snapshot {
  return buildSnapshot({
    url: 'https://shop.es/',
    finalUrl: 'https://shop.es/',
    status: 200,
    https: true,
    headers: { ...goodHeaders },
    scripts: [],
    inlineScripts: 0,
    mixed: [],
    insecureForms: [],
    scriptsTruncated: false,
    ...over,
  });
}

describe('normaliseTarget', () => {
  it('adds https and keeps normal hosts', () => {
    expect(normaliseTarget('panaderia.es')?.href).toBe('https://panaderia.es/');
    expect(normaliseTarget('http://www.bar-pepe.com/menu')?.href).toBe('http://www.bar-pepe.com/menu');
  });
  it.each(['localhost', 'http://127.0.0.1', 'https://[::1]/', 'http://10.0.0.1', 'https://user:pw@site.es', 'https://site.es:8080', 'ftp://site.es', 'router.lan', 'printer.local', 'intranet', 'file:///etc/passwd', 'https://2130706433/', 'https://0x7f.1/'])(
    'rejects %s',
    (u) => expect(normaliseTarget(u)).toBeNull(),
  );
});

describe('siteOf', () => {
  it('groups subdomains and two-level TLDs', () => {
    expect(siteOf('cdn.shop.es')).toBe('shop.es');
    expect(siteOf('www.shop.co.uk')).toBe('shop.co.uk');
  });
});

describe('parsePage', () => {
  it('finds scripts, SRI, mixed content, insecure forms and the verification tag', () => {
    const html = `<!doctype html><html><head>
      <meta name="scarline-verification" content="scarline-abc">
      <script src="/app.js"></script>
      <script src="https://cdn.evil.io/x.js" integrity="sha384-zzz" crossorigin></script>
      <script src="//static.shop.es/b.js"></script>
      <script>inline()</script>
      <link rel="stylesheet" href="http://old.cdn.com/a.css">
      </head><body><img src="http://img.host/a.png"><form action="http://shop.es/login"></form>
      <!-- <script src="https://commented.out/x.js"></script> -->
      </body></html>`;
    const p = parsePage(html, 'https://shop.es/');
    expect(p.scripts.map((s) => [s.src, s.thirdParty, s.integrity])).toEqual([
      ['https://shop.es/app.js', false, null],
      ['https://cdn.evil.io/x.js', true, 'sha384-zzz'],
      ['https://static.shop.es/b.js', false, null],
    ]);
    expect(p.inlineScripts).toBe(1);
    expect(p.mixed.sort()).toEqual(['http://img.host/a.png', 'http://old.cdn.com/a.css']);
    expect(p.insecureForms).toEqual(['http://shop.es/login']);
    expect(p.verification).toEqual(['scarline-abc']);
  });
  it('does not treat script text as tags', () => {
    const p = parsePage('<script>var s = "<script src=https://x.io/a.js></script>";</script>', 'https://a.es/');
    expect(p.scripts).toEqual([]);
  });
});

describe('findings and score', () => {
  it('gives a clean site an A', () => {
    const s = snap();
    expect(s.findings).toEqual([]);
    expect(s.grade).toBe('A');
  });
  it('flags plain http as critical', () => {
    const s = snap({ https: false, headers: pickHeaders(() => null) });
    expect(s.findings[0]?.id).toBe('no_https');
    expect(s.grade).toBe('F');
  });
  it('caps the SRI penalty', () => {
    expect(scoreOf([{ id: 'third_party_no_sri', severity: 'medium', params: { count: '50' } }]).score).toBe(79);
  });
  it('flags unsafe-inline CSP', () => {
    const s = snap({ headers: { ...goodHeaders, 'content-security-policy': "script-src 'self' 'unsafe-inline'" } });
    expect(s.findings.map((f) => f.id)).toContain('csp_unsafe_inline');
  });
});

describe('diffSnapshots', () => {
  const tp = (src: string, extra: Partial<{ integrity: string | null; hash: string | null }> = {}) => ({ src, host: new URL(src).hostname, thirdParty: true, integrity: null, hash: 'h1', ...extra });

  it('reports nothing when nothing changed', () => {
    expect(diffSnapshots(snap(), snap())).toEqual([]);
  });
  it('flags a new third-party script from an unknown host as high', () => {
    const c = diffSnapshots(snap(), snap({ scripts: [tp('https://skimmer.ru/s.js')] }));
    expect(c[0]).toMatchObject({ kind: 'script_added', severity: 'high' });
    expect(worst(c)).toBe('high');
  });
  it('flags removed HSTS and weakened CSP', () => {
    const c = diffSnapshots(snap(), snap({ headers: { ...goodHeaders, 'strict-transport-security': null, 'content-security-policy': "script-src * 'unsafe-inline'" } }));
    expect(c.map((x) => x.kind)).toEqual(expect.arrayContaining(['header_removed', 'csp_weakened', 'score_changed']));
  });
  it('flags a third-party script whose content changed without SRI', () => {
    const c = diffSnapshots(snap({ scripts: [tp('https://cdn.x.io/a.js')] }), snap({ scripts: [tp('https://cdn.x.io/a.js', { hash: 'h2' })] }));
    expect(c[0]).toMatchObject({ kind: 'script_changed', severity: 'medium' });
  });
  it('treats renamed first-party bundles as low noise', () => {
    const fp = (src: string) => ({ src, host: 'shop.es', thirdParty: false, integrity: null, hash: 'x' });
    const c = diffSnapshots(snap({ scripts: [fp('https://shop.es/a.1.js')] }), snap({ scripts: [fp('https://shop.es/a.2.js')] }));
    expect(c).toEqual([{ kind: 'first_party_changed', severity: 'low', params: { count: '1' } }]);
  });
  it('flags https loss and host-changing redirects', () => {
    const c = diffSnapshots(snap(), snap({ https: false, finalUrl: 'http://other.com/' }));
    expect(c.map((x) => x.kind)).toEqual(expect.arrayContaining(['https_lost', 'redirect_changed']));
    expect(c[0]?.severity).toBe('critical');
  });
});

describe('messages', () => {
  it('has ES and EN text for every finding and change kind', () => {
    for (const id of Object.keys(FINDINGS)) for (const l of ['es', 'en'] as const) expect(findingText(id, { count: '2' }, l).length).toBeGreaterThan(10);
    for (const k of Object.keys(CHANGES)) for (const l of ['es', 'en'] as const) expect(changeText(k, { header: 'content-security-policy', count: '2', host: 'a.io', src: 'https://a.io/x.js', before: '1', after: '2', example: 'http://a' }, l).length).toBeGreaterThan(10);
  });
});

describe('review fixes', () => {
  const fp = (src: string) => ({ src, host: 'shop.es', thirdParty: false, integrity: null, hash: 'x' });
  it('reports a genuinely new first-party script', () => {
    const c = diffSnapshots(snap({ scripts: [fp('https://shop.es/a.js')] }), snap({ scripts: [fp('https://shop.es/a.js'), fp('https://shop.es/wp-content/x.js')] }));
    expect(c[0]).toMatchObject({ kind: 'first_party_added', severity: 'medium' });
  });
  it('reports more inline scripts', () => {
    expect(diffSnapshots(snap({ inlineScripts: 1 }), snap({ inlineScripts: 3 })).map((c) => c.kind)).toContain('inline_added');
  });
  it('flags CSP loosened with a new host or unsafe-eval', () => {
    const a = { ...goodHeaders, 'content-security-policy': "script-src 'self'; frame-ancestors 'none'" };
    const b = { ...goodHeaders, 'content-security-policy': "script-src 'self' 'unsafe-eval' https://cdn.x.io; frame-ancestors 'none'" };
    expect(diffSnapshots(snap({ headers: a }), snap({ headers: b }))[0]).toMatchObject({ kind: 'csp_loosened', severity: 'high' });
  });
  it('never grades plain http above D', () => {
    expect(snap({ https: false }).grade).toBe('D');
  });
  it('does not double-report SRI removal', () => {
    const t = (integrity: string | null, hash: string) => ({ src: 'https://cdn.x.io/a.js', host: 'cdn.x.io', thirdParty: true, integrity, hash });
    expect(diffSnapshots(snap({ scripts: [t('sha384-a', 'h1')] }), snap({ scripts: [t(null, 'h2')] })).filter((c) => c.kind !== 'score_changed').map((c) => c.kind)).toEqual(['sri_removed']);
  });
});
