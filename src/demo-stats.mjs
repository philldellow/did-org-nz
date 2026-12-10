// Counts of how far demonstration visitors get, per UTC day. Numbers only: no names, keys,
// addresses or identifiers. Kept in the service's own store (they outlive the accounts they
// count) and mirrored to a small JSON file beside it for the owner to read.
import { renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export function demoStats(db, directory, service) {
  const file = join(directory, "demo-stats.json");
  let timer = null;
  const write = () => {
    timer = null;
    try {
      const days = {};
      for (const row of db.db.prepare("SELECT id, data FROM records WHERE kind='demo-stat' ORDER BY id").all())
        days[row.id] = JSON.parse(row.data);
      writeFileSync(file + ".next", JSON.stringify({ service, written: new Date().toISOString(), note: "Counts per UTC day. No personal data.", days }, null, 2) + "\n");
      renameSync(file + ".next", file);
    } catch {
      /* the counts stay in the store; the file is a convenience */
    }
  };
  const count = (name) => {
    try {
      db.bump("demo-stat", new Date().toISOString().slice(0, 10), name);
    } catch {
      return; /* counting never gets in the way of the request */
    }
    if (!timer) {
      timer = setTimeout(write, 5000);
      timer.unref();
    }
  };
  write();
  return count;
}
