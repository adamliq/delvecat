/**
 * Tests run SQL on the console's own engine (SQLite's official WebAssembly build, as the
 * worker uses it), through the small interface sql.ts's helpers take: run, prepare and
 * exec. Used in place of a second SQL engine, so what passes here is what users get.
 */
import sqlite3InitModule, { type Sqlite3Static } from "@sqlite.org/sqlite-wasm";
import type { SqlDatabase, SqlValue } from "./sql";
import { splitStatements } from "./sqlEngine";

let sqlite3: Promise<Sqlite3Static> | undefined;

class Database implements SqlDatabase {
  constructor(private readonly s: Sqlite3Static, private readonly db: InstanceType<Sqlite3Static["oo1"]["DB"]>) {}
  run(sql: string, params?: SqlValue[]) {
    this.db.exec({ sql, bind: params as never });
  }
  prepare(sql: string) {
    const stmt = this.db.prepare(sql);
    return {
      run: (params: SqlValue[]) => { stmt.bind(params as never); stmt.stepReset(); stmt.clearBindings(); },
      free: () => stmt.finalize(),
    };
  }
  exec(sql: string) {
    const out: { columns: string[]; values: SqlValue[][] }[] = [];
    for (const one of splitStatements(this.s, sql)) {
      const columns: string[] = [];
      const values = this.db.exec({ sql: one, returnValue: "resultRows", rowMode: "array", columnNames: columns }) as SqlValue[][];
      if (columns.length) out.push({ columns, values });
    }
    return out;
  }
}

/** sql.js's shape: ``(await initSqlite()).Database`` makes an empty in-memory database. */
export default async function initSqlite() {
  const s = await (sqlite3 ??= sqlite3InitModule());
  return { Database: class extends Database { constructor() { super(s, new s.oo1.DB(":memory:")); } } };
}
