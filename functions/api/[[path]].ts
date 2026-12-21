import { route } from '../../server/handlers';
import type { Env } from '../../server/env';

// Everything under /api goes through one small router (server/handlers.ts).
export const onRequest: PagesFunction<Env> = (ctx) => route(ctx.request, ctx.env, ctx);
