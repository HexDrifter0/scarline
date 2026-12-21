import type { Snapshot, Severity } from './analyze';

export class ApiError extends Error {
  constructor(
    public code: string,
    public status: number,
  ) {
    super(code);
  }
}

async function call<T>(method: string, path: string, body?: unknown, token?: string): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (token) headers.Authorization = `Bearer ${token}`;
  let res: Response;
  try {
    res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: 'omit', cache: 'no-store' });
  } catch {
    throw new ApiError('network', 0);
  }
  let data: unknown = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  if (!res.ok) throw new ApiError((data as { error?: string } | null)?.error ?? 'generic', res.status);
  return data as T;
}

export interface ChangeItem {
  id: number;
  at: number;
  kind: string;
  severity: Severity;
  params?: Record<string, string>;
}

export interface SiteView {
  id: string;
  url: string;
  host: string;
  lang: string;
  verified: boolean;
  verifiedBy: string | null;
  verifyToken: string;
  expires: number | null;
  lastCheck: number | null;
  nextCheck: number | null;
  fails: number;
  webhook: string | null;
  snapshot: Snapshot | null;
  changes: ChangeItem[];
}

export const scanUrl = (url: string) => call<{ snapshot: Snapshot }>('POST', '/api/scan', { url });
export const createSite = (url: string, lang: string) => call<{ id: string; manageToken: string; verifyToken: string }>('POST', '/api/sites', { url, lang });
export const getSite = (id: string, token: string) => call<SiteView>('GET', `/api/sites/${encodeURIComponent(id)}`, undefined, token);
export const verifySite = (id: string, token: string) => call<{ verified: boolean; by: string }>('POST', `/api/sites/${encodeURIComponent(id)}/verify`, {}, token);
export const checkSite = (id: string, token: string) =>
  call<{ ok: boolean; changes: Array<{ kind: string; severity: Severity }>; alerted: boolean }>('POST', `/api/sites/${encodeURIComponent(id)}/check`, {}, token);
export const saveWebhook = (id: string, token: string, url: string | null) => call<{ webhook: string | null }>('PUT', `/api/sites/${encodeURIComponent(id)}/webhook`, { url }, token);
export const testWebhook = (id: string, token: string) => call<{ sent: boolean }>('POST', `/api/sites/${encodeURIComponent(id)}/webhook/test`, {}, token);
export const deleteSite = (id: string, token: string) => call<{ deleted: boolean }>('DELETE', `/api/sites/${encodeURIComponent(id)}`, undefined, token);
