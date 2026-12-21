# Architecture (repo map)

One-page map so a new contributor (human or AI) understands Scarline at first read.

## What it is
A website security-change monitor. It scans a page passively (one GET, like a browser), grades it A–F with plain ES/EN fixes, and in watch mode re-checks verified sites every 6 h, records changes as a timeline and sends Discord alerts.

## Runtime pieces
| Piece | Where | Hosting |
|---|---|---|
| Frontend (vanilla TS + Vite, ES/EN) | `index.html`, `src/` | Cloudflare Pages project `scarline` |
| API (one router for `/api/*`) | `functions/api/[[path]].ts` → `server/handlers.ts` | Cloudflare Pages Functions |
| Database | `server/db.ts` (schema created on first use) | Cloudflare D1, binding `DB` |
| Scheduler | `.github/workflows/checks.yml` (cron `17 */6 * * *`) | GitHub Actions, POSTs `/api/cron` with `CRON_SECRET` |

## Folder map
- `src/analyze.ts`: **pure analysis**, shared by server and tests. Parses headers, scripts (third-party flag, SRI, SHA-256 of bytes), mixed content and forms, then scores, grades and diffs two snapshots into changes with severity.
- `src/main.ts`, `src/api.ts`, `src/i18n.ts`, `src/messages.ts`, `style.css`: UI, API client and translations for findings and changes.
- `server/handlers.ts`: routes `POST /api/scan`, `POST /api/cron`, `POST /api/sites`, `GET|DELETE /api/sites/:id`, `POST /api/sites/:id/verify`, `POST /api/sites/:id/check`, `PUT /api/sites/:id/webhook`, `POST /api/sites/:id/webhook/test`. Rate limits are applied here.
- `server/fetcher.ts`: the only code that touches the network. Blocks IPs, local names and odd ports, re-checks every redirect hop, caps size (2 MB page, 3 MB script) and time (10 s), sends an honest User-Agent.
- `server/db.ts`: tables `sites`, `snapshots`, `changes`, `rl` (rate limit counters) and their queries.
- `server/secrets.ts`: manage-token hashing, HMAC'd IPs, AES-GCM encryption of webhook URLs.
- `server/alerts.ts`: builds the Discord embed (no mentions; avatar from `/icon-512.png`).
- `server/env.ts`: bindings, secrets and all limits (`DEFAULT_LIMITS`).
- `test/`: Vitest on real SQLite (`node:sqlite`) with fakes for fetch and D1.

## Main data flows
1. **Scan:** `POST /api/scan {url}` → rate limit → `fetcher` GET → `analyze` → JSON result (not stored).
2. **Watch:** `POST /api/sites` → returns a private manage link (the token is the key; only its hash is stored) plus a verify token → the owner adds the `<meta name="scarline-verification">` tag or `/.well-known/scarline.txt` → `verify` → `verified=1`. Unverified sites expire after 48 h.
3. **Check:** cron or manual check → pick due sites (2 per call) → confirm the verification is still present → fetch → snapshot → diff against the previous one → `changes` → severity ≥ medium → decrypt webhook → Discord alert.

## Security boundaries
- Passive only: one page plus its scripts, no probing. SSRF protections live in `server/fetcher.ts`.
- Manage links are bearer secrets (hash at rest). Webhooks are encrypted at rest and never sent back to the browser.
- Limits: 10 scans/IP/h, 1500 scans/day total, 5 new sites/IP/day, 200 sites max, manual check every 10 min at most.
- Secrets (Pages project): `RL_SALT`, `WEBHOOK_KEY`, `CRON_SECRET` (the same value also in GitHub Actions secrets).

## Run / test / deploy
```sh
npm ci
npm run check        # typecheck (app, worker, tests) + vitest + build
npm run dev
```
CI: `ci.yml` (typecheck, tests, build, `npm audit`, gitleaks), `codeql.yml`. Deploy: Cloudflare Pages builds from `main`.

## Gotchas / limits
- No TLS certificate expiry check (Workers fetch doesn't expose the certificate).
- Reads only server-sent HTML: scripts injected later by tag managers aren't seen.
- Pages Functions have no cron, which is why GitHub Actions knocks on `/api/cron`.
- First-party bundles renamed by a deploy count as low noise, not alarms.
