import '@fontsource-variable/bricolage-grotesque';
import '@fontsource/jetbrains-mono/400.css';
import './style.css';

import type { Snapshot } from './analyze';
import { WATCHED_HEADERS } from './analyze';
import * as api from './api';
import { dict, detectLang, type Strings } from './i18n';
import { changeText, findingFix, findingText, headerLabel, type Lang } from './messages';

// ---------------------------------------------------------------- DOM helper (text only, never innerHTML)

type Child = Node | string | null | false | undefined;
function h<K extends keyof HTMLElementTagNameMap>(tag: K, props: Record<string, string | boolean | ((e: Event) => void)> = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (typeof v === 'function') el.addEventListener(k.replace(/^on/, ''), v);
    else if (v === true) el.setAttribute(k, '');
    else if (v !== false) el.setAttribute(k, v);
  }
  for (const c of children) if (c) el.append(c);
  return el;
}

let lang: Lang = detectLang();
let t: Strings = dict[lang];
const app = document.getElementById('app') as HTMLElement;
const status = document.getElementById('status') as HTMLElement;
const announce = (s: string) => (status.textContent = s);

function errText(e: unknown): string {
  if (e instanceof api.ApiError && e.code in t) return t[e.code as keyof Strings];
  return t.generic;
}

const fmtDate = (s: number) => new Date(s * 1000).toLocaleString(lang === 'es' ? 'es-ES' : 'en-GB', { dateStyle: 'medium', timeStyle: 'short' });

function staticText(): void {
  document.documentElement.lang = lang;
  for (const el of document.querySelectorAll<HTMLElement>('[data-t]')) el.textContent = t[el.dataset.t as keyof Strings] ?? '';
  (document.getElementById('lang') as HTMLButtonElement).textContent = lang === 'es' ? 'EN' : 'ES';
}

// ---------------------------------------------------------------- saved dashboards (this browser only)

interface Saved {
  id: string;
  token: string;
  host: string;
}
function savedSites(): Saved[] {
  try {
    const v = JSON.parse(localStorage.getItem('scarline-sites') ?? '[]');
    return Array.isArray(v) ? v.filter((x) => x && typeof x.id === 'string' && typeof x.token === 'string' && typeof x.host === 'string') : [];
  } catch {
    return [];
  }
}
function setSaved(list: Saved[]): void {
  localStorage.setItem('scarline-sites', JSON.stringify(list.slice(0, 20)));
}

// ---------------------------------------------------------------- shared pieces

function gradeBadge(grade: string, score: number): HTMLElement {
  return h('div', { class: `grade g-${grade.toLowerCase()}`, 'aria-label': `${t.grade} ${grade}, ${score}/100` }, h('span', { class: 'grade-letter' }, grade), h('span', { class: 'grade-score' }, `${score}/100`));
}

function sevTag(sev: string): HTMLElement {
  return h('span', { class: `sev sev-${sev}` }, t[`sev${sev}` as keyof Strings] ?? sev);
}

function report(snap: Snapshot): HTMLElement {
  const findings = h('ul', { class: 'findings' });
  if (!snap.findings.length) findings.append(h('li', { class: 'clean' }, t.noFindings));
  for (const f of snap.findings) {
    const fix = findingFix(f.id, lang);
    findings.append(
      h('li', {}, h('div', { class: 'f-head' }, sevTag(f.severity), h('span', {}, findingText(f.id, f.params, lang))), fix && h('details', {}, h('summary', {}, t.howToFix), h('p', { class: 'mono' }, fix))),
    );
  }
  const headers = h('ul', { class: 'headers' });
  for (const name of WATCHED_HEADERS) {
    const v = snap.headers[name];
    if (name === 'content-security-policy-report-only' && !v) continue;
    headers.append(h('li', { class: v ? 'on' : 'off' }, h('span', { class: 'h-name' }, headerLabel(name, lang)), h('code', {}, v ?? t.missing)));
  }
  const scripts = h('ul', { class: 'scripts' });
  if (!snap.scripts.length) scripts.append(h('li', { class: 'clean' }, t.scriptsNone));
  for (const s of snap.scripts) {
    scripts.append(
      h(
        'li',
        {},
        h('code', { class: 'src' }, s.src),
        h('span', { class: 'chips' }, h('span', { class: s.thirdParty ? 'chip warn' : 'chip' }, s.thirdParty ? t.third : t.first), s.thirdParty && h('span', { class: s.integrity ? 'chip' : 'chip bad' }, s.integrity ? t.sri : t.noSri)),
        s.hash && h('code', { class: 'hash' }, s.hash.slice(0, 22) + '…'),
      ),
    );
  }
  return h(
    'div',
    { class: 'report' },
    h('div', { class: 'report-head' }, gradeBadge(snap.grade, snap.score), h('div', {}, h('p', { class: 'muted' }, t.resultFor), h('p', { class: 'host mono' }, new URL(snap.finalUrl).host))),
    h('section', {}, h('h3', {}, t.findingsTitle), findings),
    h('section', {}, h('h3', {}, t.headersTitle), headers),
    h('section', {}, h('h3', {}, t.scriptsTitle), scripts, snap.scriptsTruncated && h('p', { class: 'muted small' }, t.truncated)),
  );
}

function copyButton(text: () => string, label: string): HTMLButtonElement {
  const b = h('button', { type: 'button', class: 'ghost' }, label);
  b.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(text());
      b.textContent = t.copied;
      announce(t.copied);
      setTimeout(() => (b.textContent = label), 1600);
    } catch {
      /* clipboard blocked: the text is still selectable */
    }
  });
  return b;
}

// ---------------------------------------------------------------- home

function home(): void {
  const input = h('input', { id: 'url', type: 'text', inputmode: 'url', autocomplete: 'url', spellcheck: 'false', placeholder: t.urlPlaceholder, required: true, maxlength: '300' });
  const button = h('button', { type: 'submit', class: 'primary' }, t.scan);
  const out = h('div', { class: 'out', 'aria-live': 'polite' });
  const form = h('form', { class: 'scan' }, h('label', { for: 'url', class: 'visually-hidden' }, t.urlLabel), h('div', { class: 'field' }, h('span', { class: 'prompt mono', 'aria-hidden': 'true' }, 'https://'), input), button);

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const url = input.value.trim();
    if (!url) return;
    button.disabled = true;
    out.replaceChildren(h('p', { class: 'scanning' }, h('span', { class: 'pulse', 'aria-hidden': 'true' }), t.scanning));
    announce(t.scanning);
    try {
      const { snapshot } = await api.scanUrl(url);
      const watch = h('button', { type: 'button', class: 'primary' }, t.watch);
      watch.addEventListener('click', async () => {
        watch.disabled = true;
        watch.textContent = t.watching;
        try {
          const r = await api.createSite(url, lang);
          setSaved([{ id: r.id, token: r.manageToken, host: new URL(snapshot.finalUrl).host }, ...savedSites()]);
          location.hash = `#/s/${r.id}/${r.manageToken}`;
        } catch (err) {
          watch.disabled = false;
          watch.textContent = t.watch;
          out.append(h('p', { class: 'error', role: 'alert' }, errText(err)));
        }
      });
      out.replaceChildren(report(snapshot), h('aside', { class: 'watch' }, h('h3', {}, t.watchTitle), h('p', {}, t.watchText), watch));
      announce(`${t.grade} ${snapshot.grade}`);
    } catch (err) {
      out.replaceChildren(h('p', { class: 'error', role: 'alert' }, errText(err)));
    } finally {
      button.disabled = false;
    }
  });

  const saved = savedSites();
  const list =
    saved.length > 0 &&
    h(
      'section',
      { class: 'saved' },
      h('h2', {}, t.yourSites),
      h(
        'ul',
        {},
        ...saved.map((s) => {
          const forget = h('button', { type: 'button', class: 'link' }, t.forget);
          forget.addEventListener('click', () => {
            setSaved(savedSites().filter((x) => x.id !== s.id));
            home();
          });
          return h('li', {}, h('a', { href: `#/s/${s.id}/${s.token}`, class: 'mono' }, s.host), forget);
        }),
      ),
    );

  const steps = [
    [t.how1Title, t.how1],
    [t.how2Title, t.how2],
    [t.how3Title, t.how3],
  ] as const;
  app.replaceChildren(
    h('section', { class: 'hero' }, h('h1', {}, t.heroTitle), h('p', { class: 'lede' }, t.heroLede), form, out),
    list || '',
    h(
      'section',
      { id: 'how', class: 'how' },
      h('h2', {}, t.howTitle),
      h('ol', { class: 'steps' }, ...steps.map(([a, b], i) => h('li', {}, h('span', { class: 'step-n mono' }, `0${i + 1}`), h('h3', {}, a), h('p', {}, b)))),
      h('div', { class: 'limits' }, h('h2', {}, t.limitsTitle), h('ul', {}, h('li', {}, t.lim1), h('li', {}, t.lim2), h('li', {}, t.lim3))),
    ),
  );
}

// ---------------------------------------------------------------- manage dashboard

async function manage(id: string, token: string): Promise<void> {
  app.replaceChildren(h('p', { class: 'scanning' }, h('span', { class: 'pulse', 'aria-hidden': 'true' }), '…'));
  let site: api.SiteView;
  try {
    site = await api.getSite(id, token);
  } catch (e) {
    app.replaceChildren(h('section', { class: 'card' }, h('p', { class: 'error', role: 'alert' }, errText(e)), h('a', { href: '#/' }, t.back)));
    return;
  }
  const link = `${location.origin}/#/s/${id}/${token}`;
  const isSaved = savedSites().some((s) => s.id === id);
  const remember = h('button', { type: 'button', class: 'ghost', disabled: isSaved }, isSaved ? t.remembered : t.remember);
  remember.addEventListener('click', () => {
    setSaved([{ id, token, host: site.host }, ...savedSites().filter((s) => s.id !== id)]);
    remember.disabled = true;
    remember.textContent = t.remembered;
  });

  const keyCard = h('section', { class: 'card key' }, h('p', {}, t.saveLink), h('code', { class: 'link-box' }, link), h('div', { class: 'row' }, copyButton(() => link, t.copyLink), remember));

  // verification
  let verifyCard: HTMLElement;
  if (!site.verified) {
    const meta = `<meta name="scarline-verification" content="${site.verifyToken}">`;
    const msg = h('p', { class: 'error', role: 'alert', hidden: true });
    const btn = h('button', { type: 'button', class: 'primary' }, t.verifyButton);
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      btn.textContent = t.verifying;
      try {
        await api.verifySite(id, token);
        void manage(id, token);
      } catch (e) {
        msg.hidden = false;
        msg.textContent = e instanceof api.ApiError && e.code === 'not_verified' ? t.verifyFail : errText(e);
        btn.disabled = false;
        btn.textContent = t.verifyButton;
      }
    });
    verifyCard = h(
      'section',
      { class: 'card verify' },
      h('h2', {}, t.verifyTitle),
      h('p', {}, t.verifyText),
      h('p', { class: 'small' }, t.verifyMeta),
      h('div', { class: 'code-row' }, h('code', {}, meta), copyButton(() => meta, t.copyLink.split(' ')[0] ?? 'Copy')),
      h('p', { class: 'small' }, t.verifyFile),
      h('div', { class: 'code-row' }, h('code', {}, site.verifyToken), copyButton(() => site.verifyToken, t.copyLink.split(' ')[0] ?? 'Copy')),
      btn,
      msg,
      site.expires ? h('p', { class: 'muted small' }, `${t.expiresIn} ${fmtDate(site.expires)}.`) : null,
    );
  } else {
    const msg = h('p', { class: 'small', role: 'status' });
    const check = h('button', { type: 'button', class: 'ghost' }, t.checkNow);
    check.addEventListener('click', async () => {
      check.disabled = true;
      check.textContent = t.checking;
      try {
        const r = await api.checkSite(id, token);
        if (r.ok && r.changes.length === 0) {
          msg.textContent = t.noChanges;
          check.textContent = t.checkNow;
        } else void manage(id, token);
      } catch (e) {
        msg.textContent = errText(e);
        check.textContent = t.checkNow;
      }
    });
    // alerts
    const hook = h('input', { type: 'url', placeholder: t.webhookPlaceholder, autocomplete: 'off', spellcheck: 'false', 'aria-label': t.alertsTitle });
    const hookMsg = h('p', { class: 'small', role: 'status' }, site.webhook ? `${t.webhookSet}: ${site.webhook}` : '');
    const save = h('button', { type: 'button', class: 'primary' }, t.saveWebhook);
    save.addEventListener('click', async () => {
      try {
        const r = await api.saveWebhook(id, token, hook.value.trim());
        hook.value = '';
        hookMsg.textContent = r.webhook ? `${t.webhookSet}: ${r.webhook}` : '';
        void manage(id, token);
      } catch (e) {
        hookMsg.textContent = e instanceof api.ApiError && e.code === 'bad_webhook' ? t.badWebhook : errText(e);
      }
    });
    const extra: HTMLElement[] = [];
    if (site.webhook) {
      const test = h('button', { type: 'button', class: 'ghost' }, t.testWebhook);
      test.addEventListener('click', async () => {
        try {
          await api.testWebhook(id, token);
          hookMsg.textContent = t.testSent;
        } catch (e) {
          hookMsg.textContent = errText(e);
        }
      });
      const rm = h('button', { type: 'button', class: 'link' }, t.removeWebhook);
      rm.addEventListener('click', async () => {
        await api.saveWebhook(id, token, null).catch(() => {});
        void manage(id, token);
      });
      extra.push(test, rm);
    }
    verifyCard = h(
      'section',
      { class: 'card' },
      h('div', { class: 'row spread' }, h('p', { class: 'ok' }, `${t.verifiedBy} ${site.verifiedBy === 'file' ? '/.well-known' : 'meta'}`), check),
      h('p', { class: 'muted small' }, `${t.lastCheck}: ${site.lastCheck ? fmtDate(site.lastCheck) : '—'}${site.nextCheck ? ` · ${t.nextCheck}: ${fmtDate(site.nextCheck)}` : ''}`),
      msg,
      h('h2', {}, t.alertsTitle),
      h('p', { class: 'small' }, t.alertsText),
      h('div', { class: 'code-row' }, hook, save),
      h('div', { class: 'row' }, ...extra),
      hookMsg,
    );
  }

  // timeline
  const timeline = h('ol', { class: 'timeline' });
  if (!site.changes.length) timeline.append(h('li', { class: 'muted' }, t.timelineEmpty));
  for (const c of site.changes) {
    timeline.append(h('li', { class: `tl tl-${c.severity}` }, h('time', { class: 'mono small', datetime: new Date(c.at * 1000).toISOString() }, fmtDate(c.at)), h('div', {}, sevTag(c.severity), h('p', {}, changeText(c.kind, c.params, lang)))));
  }

  const del = h('button', { type: 'button', class: 'danger' }, t.deleteSite);
  del.addEventListener('click', async () => {
    if (!confirm(t.confirmDelete)) return;
    try {
      await api.deleteSite(id, token);
      setSaved(savedSites().filter((s) => s.id !== id));
      announce(t.deleted);
      location.hash = '#/';
    } catch (e) {
      alert(errText(e));
    }
  });

  app.replaceChildren(
    h('section', { class: 'dash-head' }, h('p', { class: 'muted' }, t.manageTitle), h('h1', { class: 'mono host' }, site.host), site.snapshot && gradeBadge(site.snapshot.grade, site.snapshot.score)),
    keyCard,
    verifyCard,
    h('section', { class: 'card' }, h('h2', {}, t.timelineTitle), timeline),
    site.snapshot ? report(site.snapshot) : '',
    h('div', { class: 'row end' }, del),
  );
  app.focus({ preventScroll: true });
}

// ---------------------------------------------------------------- bot page

function botPage(): void {
  app.replaceChildren(h('section', { class: 'card prose' }, h('h1', {}, t.botTitle), h('p', {}, t.botText1), h('p', {}, t.botText2), h('p', {}, t.botText3), h('a', { href: '/' }, t.back)));
}

// ---------------------------------------------------------------- router

function render(): void {
  staticText();
  if (location.pathname.replace(/\/$/, '') === '/bot') return botPage();
  const m = /^#\/s\/([A-Za-z0-9_-]{22})\/([A-Za-z0-9_-]{22,64})$/.exec(location.hash);
  if (m) return void manage(m[1]!, m[2]!);
  home();
}

document.getElementById('lang')?.addEventListener('click', () => {
  lang = lang === 'es' ? 'en' : 'es';
  t = dict[lang];
  localStorage.setItem('scarline-lang', lang);
  render();
});
window.addEventListener('hashchange', render);

// Scroll colour morph: the accent drifts from scar-red to cold teal as you read.
const root = document.documentElement;
const motion = window.matchMedia('(prefers-reduced-motion: reduce)');
let ticking = false;
window.addEventListener(
  'scroll',
  () => {
    if (motion.matches || ticking) return;
    ticking = true;
    requestAnimationFrame(() => {
      const max = Math.max(1, root.scrollHeight - innerHeight);
      root.style.setProperty('--p', String(Math.min(1, scrollY / max)));
      ticking = false;
    });
  },
  { passive: true },
);

render();
