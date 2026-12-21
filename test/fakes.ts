// In-memory stand-ins for Cloudflare D1 so the handlers can be tested
// in Node. D1 is SQLite, so the D1 shim runs the real SQL on node:sqlite.
import { DatabaseSync } from 'node:sqlite';

export function fakeD1(): D1Database {
  const sqlite = new DatabaseSync(':memory:');
  const make = (sql: string, args: unknown[] = []) => {
    const stmt = {
      bind: (...a: unknown[]) => make(sql, a),
      async first<T>() {
        const row = sqlite.prepare(sql).get(...(args as never[]));
        return (row ?? null) as T | null;
      },
      async run() {
        const r = sqlite.prepare(sql).run(...(args as never[]));
        return { success: true, meta: { changes: Number(r.changes) }, results: [] };
      },
      async all<T>() {
        return { success: true, meta: {}, results: sqlite.prepare(sql).all(...(args as never[])) as T[] };
      },
    };
    return stmt;
  };
  const db = {
    prepare: (sql: string) => make(sql),
    async batch(stmts: Array<{ run(): Promise<unknown> }>) {
      const out = [];
      for (const s of stmts) out.push(await s.run());
      return out;
    },
  };
  return db as unknown as D1Database;
}
