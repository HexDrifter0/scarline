# Scarline

**Every change to your site leaves a scar. Scarline shows you where.**

Scarline is a free tool that watches your website's security. It looks at your page the way a browser does. When a new third-party script appears, a security header disappears, or something starts loading without HTTPS, it sends you a Discord alert written in plain language (Spanish or English).

It was made for small business sites (shops, bars, clinics) where nobody notices that a plugin update just added a script from a domain nobody knows.

Live: https://scarline.pages.dev

## What it records

| Thing | Why it matters |
| --- | --- |
| External `<script src>` (URL, host, SRI, SHA-256 of the bytes) | Card skimmers (Magecart) arrive as a new or changed script |
| CSP, HSTS, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy | When one silently disappears after a deploy, the site is weaker |
| Mixed content and forms posting to `http://` | Data leaks in clear text |
| Final URL after redirects | A hijacked redirect to another host |

Each check saves a snapshot in D1 and compares it with the previous one. Changes are rated from critical to info. A first-party bundle renamed by a deploy is counted as low noise, not as an alarm.

## How it works

1. **Check:** anyone can scan a public URL once. Nothing is stored.
2. **Watch:** this creates a dashboard and gives you a private link (the token sits in the `#` part, so it never reaches the server in requests or referrers). There is no account and no email.
3. **Verify ownership:** add `<meta name="scarline-verification" content="…">` or `/.well-known/scarline.txt`. Until you do, Scarline never looks at the site again, and the dashboard is deleted after 48 h.
4. **Scheduled checks:** every 6 h, GitHub Actions calls `/api/cron` with a secret. Each call checks 2 due sites, and the workflow keeps calling until none are left.
5. **Alerts:** paste a Discord webhook. Alerts go out for medium severity or worse.

## Ethics and the bot

- It only uses passive `GET` requests for the page and the scripts that page loads (at most 12 hashed per check). It does not scan ports, guess paths, or send payloads.
- It is honest about who it is: `User-Agent: Scarline/1.0 (+https://scarline.pages.dev/bot; …)`. The `/bot` page explains what it is.
- Scheduled checks only run on verified sites. **Every check confirms the verification code is still there.** If the owner removes it, monitoring stops (owner can revoke consent).
- Rate limits: 10 scans per IP per hour, 1500 per day in total, 5 new sites per IP per day, a cap of 200 sites, and a manual "check now" at most once every 10 min per site.

## Threat model

| Risk | Mitigation |
| --- | --- |
| SSRF into private networks | Only hostnames with a public TLD are allowed: no IP literals, local names, credentials or odd ports. Every redirect hop is checked again, with at most 5 hops. Workers `fetch` cannot reach private networks. |
| Being used to hammer someone else's site | Per-IP and global limits. Repeated checks need ownership. Response size cap (2 MB page, 3 MB script) and a 10 s timeout. |
| Fake ownership via open redirect | The verification token only counts if it was served from the same registrable site. |
| Stolen dashboard link | It acts like a password. Only its SHA-256 is stored, and wrong tokens and missing ids get the same 404. |
| Leaked Discord webhook | It is stored AES-GCM encrypted (HKDF key from the `WEBHOOK_KEY` secret, with the site id as AAD). It is never sent back to the client, which only sees a hint. `allowed_mentions` is empty, so no `@everyone`. |
| XSS from scanned content | The UI builds DOM only through `textContent`. Strict CSP: `script-src 'self'`, no inline code. |
| CSRF | Writes need a JSON body and a same-origin `Origin`. The token travels in `Authorization`, not in cookies. |
| IP privacy | IPs are HMAC'd with a secret salt (IPv6 grouped by /64), used only for rate limits, and expire. |

## Limits (honest)

- It reads the HTML from the server. Scripts injected later by JavaScript (tag managers) are not seen.
- It is not a vulnerability scanner. It does not look inside the server, the CMS or the database.
- TLS expiry is not checked: Workers' `fetch` does not expose the certificate.
- The free plan means a 6 h interval and 200 sites.

## Stack

TypeScript, Vite, Cloudflare Pages + Functions, D1. No frameworks or trackers, and only two npm runtime dependencies (fonts). CI runs typecheck, tests (Vitest on real SQLite via `node:sqlite`), build, `npm audit`, CodeQL and gitleaks.

```
npm ci
npm run check   # typecheck + tests + build
```

Deploy: Cloudflare Pages project `scarline` with D1 binding `DB` and the secrets `RL_SALT`, `WEBHOOK_KEY` and `CRON_SECRET`. Put the same `CRON_SECRET` in the GitHub Actions secrets.

## License

MIT © HexDrifter
