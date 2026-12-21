// Bindings and secrets configured in the Cloudflare Pages project.
export interface Env {
  /** D1 database: sites, snapshots, changes and rate limits. */
  DB: D1Database;
  /** Secret used to HMAC IP addresses for rate limiting. Required. */
  RL_SALT?: string;
  /** Secret used to encrypt stored Discord webhook URLs. Required for alerts. */
  WEBHOOK_KEY?: string;
  /** Shared secret for the scheduled check endpoint (sent by GitHub Actions). */
  CRON_SECRET?: string;
}

export interface Limits {
  scansPerIpHour: number;
  scansPerDay: number;
  sitesPerIpDay: number;
  maxSites: number;
  checkEverySeconds: number;
  manualCheckSeconds: number;
  unverifiedTtlSeconds: number;
  sitesPerCronCall: number;
  snapshotsKept: number;
  changesKeptSeconds: number;
  apiPerIpHour: number;
}

export const DEFAULT_LIMITS: Limits = {
  scansPerIpHour: 10,
  scansPerDay: 1500,
  sitesPerIpDay: 5,
  maxSites: 200,
  checkEverySeconds: 6 * 3600,
  manualCheckSeconds: 600,
  unverifiedTtlSeconds: 48 * 3600,
  sitesPerCronCall: 2,
  snapshotsKept: 20,
  changesKeptSeconds: 180 * 86400,
  apiPerIpHour: 300,
};
