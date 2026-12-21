// Discord webhook alerts. One message per check that found something worth
// knowing (medium or worse). No tokens or private links are ever included.

import { SEVERITY_ORDER, worst, type Change, type Severity } from '../src/analyze';
import { changeText, type Lang } from '../src/messages';
import type { FetchFn } from './fetcher';

export const AVATAR_URL = 'https://scarline.pages.dev/icon-512.png';

const COLOR: Record<Severity, number> = { critical: 0xff2d55, high: 0xff6b3d, medium: 0xf5c542, low: 0x8a94a6, info: 0x5ad1a5 };
const LABEL: Record<Lang, Record<Severity, string>> = {
  es: { critical: 'CRÍTICO', high: 'ALTO', medium: 'MEDIO', low: 'BAJO', info: 'INFO' },
  en: { critical: 'CRITICAL', high: 'HIGH', medium: 'MEDIUM', low: 'LOW', info: 'INFO' },
};

export function shouldAlert(changes: Change[]): boolean {
  const w = worst(changes);
  return w !== null && SEVERITY_ORDER.indexOf(w) <= SEVERITY_ORDER.indexOf('medium');
}

/** Builds the webhook body. Mentions are disabled so a site cannot ping @everyone. */
export function buildAlert(host: string, changes: Change[], lang: Lang, appUrl: string, score?: { grade: string; score: number }) {
  const w = worst(changes) ?? 'info';
  const lines = changes.slice(0, 10).map((c) => `**${LABEL[lang][c.severity]}** · ${changeText(c.kind, c.params, lang)}`);
  if (changes.length > 10) lines.push(lang === 'es' ? `…y ${changes.length - 10} más.` : `…and ${changes.length - 10} more.`);
  const title = lang === 'es' ? `Cambios de seguridad en ${host}` : `Security changes on ${host}`;
  const footer = lang === 'es' ? 'Scarline · abre tu enlace de gestión para ver el detalle' : 'Scarline · open your manage link for details';
  return {
    username: 'Scarline',
    avatar_url: AVATAR_URL,
    allowed_mentions: { parse: [] as string[] },
    embeds: [
      {
        title: title.slice(0, 250),
        description: lines.join('\n').slice(0, 3900),
        color: COLOR[w],
        url: appUrl,
        fields: score ? [{ name: lang === 'es' ? 'Nota' : 'Score', value: `${score.grade} · ${score.score}/100`, inline: true }] : [],
        footer: { text: footer },
        timestamp: new Date().toISOString(),
      },
    ],
  };
}

export function buildTest(host: string, lang: Lang) {
  return {
    username: 'Scarline',
    avatar_url: AVATAR_URL,
    allowed_mentions: { parse: [] as string[] },
    embeds: [
      {
        title: lang === 'es' ? 'Prueba de Scarline' : 'Scarline test',
        description:
          lang === 'es'
            ? `Las alertas de **${host}** llegarán a este canal.`
            : `Alerts for **${host}** will arrive in this channel.`,
        color: COLOR.info,
      },
    ],
  };
}

export async function sendWebhook(fetchFn: FetchFn, url: string, body: unknown): Promise<boolean> {
  try {
    const res = await fetchFn(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      redirect: 'manual',
      signal: AbortSignal.timeout(8000),
    });
    await res.body?.cancel().catch(() => {});
    return res.ok;
  } catch {
    return false;
  }
}
