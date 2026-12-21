// Plain-language text for every finding and change, in Spanish and English.
// Shared by the web app and the Discord alerts so both say the same thing.

export type Lang = 'es' | 'en';

type Params = Record<string, string> | undefined;
type Text = (p: Params) => string;

const HEADER_LABEL: Record<string, { es: string; en: string }> = {
  'strict-transport-security': { es: 'HSTS (obliga a usar HTTPS)', en: 'HSTS (forces HTTPS)' },
  'content-security-policy': { es: 'CSP (qué scripts pueden ejecutarse)', en: 'CSP (which scripts may run)' },
  'content-security-policy-report-only': { es: 'CSP en modo solo informe', en: 'Report-only CSP' },
  'x-frame-options': { es: 'X-Frame-Options (evita que te metan en un iframe)', en: 'X-Frame-Options (stops framing)' },
  'x-content-type-options': { es: 'X-Content-Type-Options', en: 'X-Content-Type-Options' },
  'referrer-policy': { es: 'Referrer-Policy (qué se cuenta al salir de tu web)', en: 'Referrer-Policy (what leaks when visitors leave)' },
  'permissions-policy': { es: 'Permissions-Policy (cámara, micro, ubicación…)', en: 'Permissions-Policy (camera, mic, location…)' },
};

export function headerLabel(h: string | undefined, lang: Lang): string {
  return (h && HEADER_LABEL[h]?.[lang]) || h || '';
}

const n = (p: Params) => p?.count ?? '1';

export const FINDINGS: Record<string, { es: Text; en: Text; fixEs: string; fixEn: string }> = {
  no_https: {
    es: () => 'La web se sirve sin HTTPS. Cualquiera en la misma wifi puede leer o cambiar lo que ven tus visitantes.',
    en: () => 'The site is served without HTTPS. Anyone on the same wifi can read or change what visitors see.',
    fixEs: 'Activa HTTPS en tu hosting (casi todos lo dan gratis) y redirige http a https.',
    fixEn: 'Turn on HTTPS at your host (most do it for free) and redirect http to https.',
  },
  no_hsts: {
    es: () => 'Falta HSTS: el navegador no sabe que siempre debe usar HTTPS, así que la primera visita se puede interceptar.',
    en: () => 'No HSTS: browsers are not told to always use HTTPS, so a first visit can be intercepted.',
    fixEs: 'Añade la cabecera Strict-Transport-Security: max-age=31536000',
    fixEn: 'Add the header Strict-Transport-Security: max-age=31536000',
  },
  weak_hsts: {
    es: () => 'HSTS está, pero dura menos de 6 meses.',
    en: () => 'HSTS is there, but lasts less than 6 months.',
    fixEs: 'Sube max-age a 31536000 (un año).',
    fixEn: 'Raise max-age to 31536000 (one year).',
  },
  no_csp: {
    es: () => 'No hay CSP: si alguien consigue colar un script, el navegador lo ejecutará sin rechistar.',
    en: () => 'No CSP: if someone sneaks a script in, the browser will run it without question.',
    fixEs: 'Añade una Content-Security-Policy que solo permita tus scripts y los de confianza.',
    fixEn: 'Add a Content-Security-Policy that only allows your own and trusted scripts.',
  },
  csp_report_only: {
    es: () => 'La CSP está en modo "solo informe": avisa, pero no bloquea nada.',
    en: () => 'The CSP is "report-only": it reports, but blocks nothing.',
    fixEs: 'Cuando no dé falsos avisos, pásala a Content-Security-Policy normal.',
    fixEn: 'Once it stops raising false alarms, switch it to a normal Content-Security-Policy.',
  },
  csp_unsafe_inline: {
    es: () => "La CSP permite 'unsafe-inline': cualquier script metido en el HTML se ejecuta.",
    en: () => "The CSP allows 'unsafe-inline': any script injected into the HTML runs.",
    fixEs: "Quita 'unsafe-inline' y usa nonces o hashes para tus scripts en línea.",
    fixEn: "Drop 'unsafe-inline' and use nonces or hashes for your inline scripts.",
  },
  no_frame_protection: {
    es: () => 'Otra web puede meter la tuya en un iframe invisible y engañar a tus visitantes para que hagan clic (clickjacking).',
    en: () => 'Another site can load yours in a hidden iframe and trick visitors into clicking (clickjacking).',
    fixEs: "Añade X-Frame-Options: DENY o frame-ancestors 'none' en la CSP.",
    fixEn: "Add X-Frame-Options: DENY or frame-ancestors 'none' to the CSP.",
  },
  no_nosniff: {
    es: () => 'Falta X-Content-Type-Options: nosniff, así que el navegador puede adivinar tipos de archivo de forma peligrosa.',
    en: () => 'X-Content-Type-Options: nosniff is missing, so browsers may guess file types unsafely.',
    fixEs: 'Añade X-Content-Type-Options: nosniff',
    fixEn: 'Add X-Content-Type-Options: nosniff',
  },
  no_referrer_policy: {
    es: () => 'No hay Referrer-Policy: al salir de tu web, otras pueden ver la dirección completa de donde venían.',
    en: () => 'No Referrer-Policy: other sites may see the full address visitors came from.',
    fixEs: 'Añade Referrer-Policy: strict-origin-when-cross-origin',
    fixEn: 'Add Referrer-Policy: strict-origin-when-cross-origin',
  },
  no_permissions_policy: {
    es: () => 'No hay Permissions-Policy: los scripts de terceros podrían pedir cámara, micro o ubicación.',
    en: () => 'No Permissions-Policy: third-party scripts could ask for camera, mic or location.',
    fixEs: 'Añade Permissions-Policy: camera=(), microphone=(), geolocation=()',
    fixEn: 'Add Permissions-Policy: camera=(), microphone=(), geolocation=()',
  },
  mixed_content: {
    es: (p) => `${n(p)} recurso(s) se cargan por http dentro de una página https. Se pueden interceptar.`,
    en: (p) => `${n(p)} resource(s) load over http inside an https page. They can be intercepted.`,
    fixEs: 'Cambia esos enlaces a https://',
    fixEn: 'Switch those links to https://',
  },
  insecure_form: {
    es: (p) => `${n(p)} formulario(s) envían datos por http. Lo que escriba la gente viaja sin cifrar.`,
    en: (p) => `${n(p)} form(s) send data over http. What people type travels unencrypted.`,
    fixEs: 'Haz que el formulario envíe a una dirección https://',
    fixEn: 'Make the form post to an https:// address',
  },
  third_party_no_sri: {
    es: (p) => `${n(p)} script(s) de otras webs se cargan sin SRI. Si esa otra web cambia el archivo, tu página ejecuta lo nuevo sin enterarse.`,
    en: (p) => `${n(p)} script(s) from other sites load without SRI. If that site changes the file, your page runs it without noticing.`,
    fixEs: 'Añade integrity="sha384-…" y crossorigin a esos <script>, o alójalos tú.',
    fixEn: 'Add integrity="sha384-…" and crossorigin to those <script> tags, or host them yourself.',
  },
};

export const CHANGES: Record<string, { es: Text; en: Text }> = {
  https_lost: { es: () => 'La web ha dejado de usar HTTPS.', en: () => 'The site stopped using HTTPS.' },
  https_gained: { es: () => 'La web ya usa HTTPS. Bien.', en: () => 'The site now uses HTTPS. Good.' },
  header_removed: {
    es: (p) => `Se ha quitado la cabecera ${headerLabel(p?.header, 'es')}.`,
    en: (p) => `The ${headerLabel(p?.header, 'en')} header was removed.`,
  },
  header_added: {
    es: (p) => `Se ha añadido la cabecera ${headerLabel(p?.header, 'es')}.`,
    en: (p) => `The ${headerLabel(p?.header, 'en')} header was added.`,
  },
  header_changed: {
    es: (p) => `Ha cambiado la cabecera ${headerLabel(p?.header, 'es')}.`,
    en: (p) => `The ${headerLabel(p?.header, 'en')} header changed.`,
  },
  header_weakened: {
    es: (p) => `La cabecera ${headerLabel(p?.header, 'es')} es ahora más débil.`,
    en: (p) => `The ${headerLabel(p?.header, 'en')} header is now weaker.`,
  },
  csp_weakened: {
    es: () => "La CSP ahora deja ejecutar scripts en línea ('unsafe-inline'). Es justo lo que usan los ataques XSS.",
    en: () => "The CSP now lets inline scripts run ('unsafe-inline'). That is exactly what XSS attacks use.",
  },
  script_added: {
    es: (p) => `Ha aparecido un script nuevo de ${p?.host ?? 'otra web'}${p?.sri === 'yes' ? ' (con SRI)' : ''}. Si no lo has puesto tú, revísalo ya.`,
    en: (p) => `A new script from ${p?.host ?? 'another site'} appeared${p?.sri === 'yes' ? ' (with SRI)' : ''}. If you didn't add it, check it now.`,
  },
  script_removed: {
    es: (p) => `Ya no se carga el script de ${p?.host ?? 'otra web'}.`,
    en: (p) => `The script from ${p?.host ?? 'another site'} is no longer loaded.`,
  },
  script_changed: {
    es: (p) => `El contenido del script de ${p?.host ?? 'otra web'} ha cambiado, y no tiene SRI que lo frene.`,
    en: (p) => `The content of the script from ${p?.host ?? 'another site'} changed, and no SRI stops it.`,
  },
  script_changed_sri: {
    es: (p) => `El script de ${p?.host ?? 'otra web'} ha cambiado, pero el SRI hará que el navegador lo bloquee.`,
    en: (p) => `The script from ${p?.host ?? 'another site'} changed, but SRI will make browsers block it.`,
  },
  sri_removed: {
    es: (p) => `Al script de ${p?.host ?? 'otra web'} le han quitado el SRI.`,
    en: (p) => `The SRI was removed from the script from ${p?.host ?? 'another site'}.`,
  },
  first_party_added: {
    es: (p) => `Hay un script nuevo servido desde tu propia web: ${p?.src ?? ''}. Si no has añadido nada, revisa quién ha tocado la web.`,
    en: (p) => `A new script is served from your own site: ${p?.src ?? ''}. If you added nothing, check who changed the site.`,
  },
  inline_added: {
    es: (p) => `La página tiene más código JavaScript incrustado que antes (${p?.before ?? '?'} → ${p?.after ?? '?'} bloques). Así entran muchos ataques de tarjetas.`,
    en: (p) => `The page has more inline JavaScript than before (${p?.before ?? '?'} → ${p?.after ?? '?'} blocks). Many card-skimming attacks get in this way.`,
  },
  csp_loosened: {
    es: () => 'La CSP ahora deja ejecutar más scripts que antes (otro dominio, comodín, unsafe-eval o se quitó frame-ancestors).',
    en: () => 'The CSP now lets more scripts run than before (new host, wildcard, unsafe-eval or frame-ancestors removed).',
  },
  first_party_changed: {
    es: (p) => `${n(p)} script(s) propios han cambiado. Es normal después de actualizar la web.`,
    en: (p) => `${n(p)} of your own scripts changed. Normal after a site update.`,
  },
  mixed_added: {
    es: (p) => `Han aparecido ${n(p)} recurso(s) nuevos por http en una página https.`,
    en: (p) => `${n(p)} new http resource(s) appeared on an https page.`,
  },
  insecure_form_added: {
    es: (p) => `Hay ${n(p)} formulario(s) nuevos que envían datos por http.`,
    en: (p) => `${n(p)} new form(s) send data over http.`,
  },
  redirect_changed: {
    es: (p) => `La web ahora redirige a otro dominio: ${p?.after ?? ''}`,
    en: (p) => `The site now redirects to another domain: ${p?.after ?? ''}`,
  },
  score_changed: {
    es: (p) => `La nota ha pasado de ${p?.before} a ${p?.after}.`,
    en: (p) => `The score went from ${p?.before} to ${p?.after}.`,
  },
  unreachable: {
    es: (p) => `No hemos podido abrir la web en ${n(p)} comprobaciones seguidas.`,
    en: (p) => `We couldn't open the site in ${n(p)} checks in a row.`,
  },
  verification_lost: {
    es: () => 'Ya no encontramos el código de verificación, así que dejamos de vigilar la web. Vuelve a ponerlo y verifica otra vez si quieres seguir.',
    en: () => 'The verification code is gone, so we stopped watching the site. Put it back and verify again to continue.',
  },
  baseline: {
    es: () => 'Primera foto de la web. A partir de aquí se avisa de cada cambio.',
    en: () => 'First snapshot of the site. Every change is reported from here on.',
  },
};

export function findingText(id: string, params: Params, lang: Lang): string {
  return FINDINGS[id]?.[lang](params) ?? id;
}

export function findingFix(id: string, lang: Lang): string {
  const f = FINDINGS[id];
  return f ? (lang === 'es' ? f.fixEs : f.fixEn) : '';
}

export function changeText(kind: string, params: Params, lang: Lang): string {
  return CHANGES[kind]?.[lang](params) ?? kind;
}
