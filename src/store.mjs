import { DatabaseSync } from "node:sqlite";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
export class Store {
  constructor(path) {
    mkdirSync(dirname(path), { recursive: true });
    this.db = new DatabaseSync(path);
    this.db.exec(
      "PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000; CREATE TABLE IF NOT EXISTS migrations(version INTEGER PRIMARY KEY); CREATE TABLE IF NOT EXISTS records(kind TEXT NOT NULL,id TEXT NOT NULL,data TEXT NOT NULL,PRIMARY KEY(kind,id)); INSERT OR IGNORE INTO migrations VALUES(1);" +
        // Lookups by owner, so a request reads its own rows and not the whole table.
        " CREATE INDEX IF NOT EXISTS records_account ON records(kind, json_extract(data,'$.accountId'));" +
        " CREATE INDEX IF NOT EXISTS records_enrollment ON records(kind, json_extract(data,'$.enrollmentId'));" +
        " CREATE INDEX IF NOT EXISTS records_email ON records(kind, json_extract(data,'$.email'));" +
        " CREATE INDEX IF NOT EXISTS records_thumbprint ON records(kind, json_extract(data,'$.holderThumbprint'));",
    );
    this.cleanupTimer = setInterval(() => {
      try {
        const time = Math.floor(Date.now() / 1000);
        for (const kind of [
          "session",
          "rp-session",
          "transaction",
          "machine-grant",
          "issuance",
          "code",
          "nonce",
          "operation",
          "compat-issuance",
          "compat-nonce",
          "compat-offer",
          "visitor-ticket",
          "visitor-ref",
            "rate",
        ])
          this.db
            .prepare(
              "DELETE FROM records WHERE kind=? AND COALESCE(json_extract(data,'$.exp'),json_extract(data,'$.payload.exp')) < ?",
            )
            .run(kind, time - 60);
      } catch {
        /* transient busy/closed state; fail closed access still uses expiry */
      }
    }, 60000);
    this.cleanupTimer.unref();
  }
  get(kind, id) {
    const r = this.db
      .prepare("SELECT data FROM records WHERE kind=? AND id=?")
      .get(kind, id);
    return r ? JSON.parse(r.data) : null;
  }
  put(kind, id, data) {
    this.db
      .prepare(
        "INSERT INTO records VALUES(?,?,?) ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data",
      )
      .run(kind, id, JSON.stringify(data));
    return data;
  }
  list(kind) {
    return this.db
      .prepare("SELECT data FROM records WHERE kind=?")
      .all(kind)
      .map((x) => JSON.parse(x.data));
  }
  /** Rows of one kind whose top-level field equals the value. Field names are fixed by callers. */
  where(kind, field, value) {
    if (!/^[A-Za-z]+$/.test(field)) throw new Error("Invalid field");
    return this.db
      .prepare(`SELECT data FROM records WHERE kind=? AND json_extract(data,'$.${field}')=?`)
      .all(kind, value)
      .map((x) => JSON.parse(x.data));
  }
  /** How many rows of one kind, optionally only those whose top-level fields equal the values. */
  count(kind, fields = {}) {
    const names = Object.keys(fields);
    if (names.some((n) => !/^[A-Za-z]+$/.test(n))) throw new Error("Invalid field");
    return this.db
      .prepare("SELECT count(*) AS n FROM records WHERE kind=?" + names.map((n) => ` AND json_extract(data,'$.${n}')=?`).join(""))
      .get(kind, ...names.map((n) => fields[n])).n;
  }
  /** Adds one to a named counter in a record, creating either as needed. One statement. */
  bump(kind, id, field) {
    if (!/^[A-Za-z]+$/.test(field)) throw new Error("Invalid field");
    this.db
      .prepare(
        `INSERT INTO records VALUES(?,?,json_object('${field}',1)) ON CONFLICT(kind,id) DO UPDATE SET data=json_set(data,'$.${field}',COALESCE(json_extract(data,'$.${field}'),0)+1)`,
      )
      .run(kind, id);
  }
  delete(kind, id) {
    return this.db
      .prepare("DELETE FROM records WHERE kind=? AND id=?")
      .run(kind, id).changes;
  }
  atomic(fn) {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const v = fn();
      if (v && typeof v.then === "function")
        throw new Error("Atomic callback must be synchronous");
      this.db.exec("COMMIT");
      return v;
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }
  audit(action, id, result = "ok") {
    const t = crypto.randomUUID();
    this.put("audit", t, {
      id: t,
      time: new Date().toISOString(),
      action,
      target: id,
      result,
    });
    // Two budgets, so anonymous traffic (refused requests, demonstration visitors) cannot push
    // operator decisions and real issuance out of the record.
    const noisy = "(json_extract(data,'$.action') LIKE 'visitor-%' OR json_extract(data,'$.action')='request-denied')";
    for (const group of [noisy, "NOT " + noisy])
      this.db
        .prepare(
          `DELETE FROM records WHERE kind='audit' AND ${group} AND id NOT IN (SELECT id FROM records WHERE kind='audit' AND ${group} ORDER BY json_extract(data,'$.time') DESC LIMIT 1000)`,
        )
        .run();
  }
  close() {
    clearInterval(this.cleanupTimer);
    this.db.close();
  }
}
