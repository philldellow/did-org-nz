// Owner-anchor pinning for a server-side verifier: the anchor is pinned in the verifier's own
// database on first use, and a different provisioned anchor.json is accepted afterwards only when
// an authenticated succession, signed by the recovery key pinned there, leads to it.
import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { publicOnly, thumbprint, hash } from "./crypto.mjs";
import { fail } from "./http.mjs";
import {
  COMMITMENT_FILE,
  SUCCESSION_FILE,
  initialAuthority,
  advanceAuthority,
} from "./authority.mjs";

/**
 * The stored trust checkpoint, if it still binds: only when it was recorded under the anchor now
 * pinned (signedBy is that anchor's thumbprint). A checkpoint from before anchors were recorded
 * is taken to belong to the original anchor, so it binds only while no succession was followed.
 */
export function bindingCheckpoint(stored, pinned, signedBy) {
  if (!stored) return undefined;
  const under = stored.anchor ?? (pinned.adopted.length === 0 ? signedBy : null);
  return under === signedBy ? stored : undefined;
}

/**
 * Returns an async function giving the current pinned authority state. Callers record the anchor
 * thumbprint with each trust checkpoint, so versions seen under a retired anchor stop binding.
 */
export function pinnedAuthority({ data, db, deploymentId }) {
  let cache, running;
  // One evaluation at a time: two overlapping calls must not both act on the same stored state.
  const current = () => (running ||= evaluate().finally(() => (running = undefined)));
  const evaluate = async () => {
    const provisioned = publicOnly(JSON.parse(readFileSync(join(data, "anchor.json"), "utf8")));
    const optional = (name) =>
      existsSync(join(data, name)) ? readFileSync(join(data, name), "utf8") : undefined;
    const commitment = optional(COMMITMENT_FILE),
      history = optional(SUCCESSION_FILE);
    const key = hash(JSON.stringify([provisioned, commitment, history]));
    if (cache?.key === key) return cache.state;
    const stored = db.get("authority", "pinned");
    let advanced;
    try {
      advanced = await advanceAuthority(stored || initialAuthority(provisioned, deploymentId), {
        commitment,
        successions: history ? JSON.parse(history) : [],
      });
    } catch {
      throw fail(403, "Owner anchor continuity material is invalid");
    }
    if ((await thumbprint(advanced.state.anchor)) !== (await thumbprint(provisioned)))
      throw fail(
        403,
        "Provisioned owner anchor is not reachable from the pinned authority by an authenticated succession",
      );
    if (advanced.changed || !stored)
      db.atomic(() => {
        // Another process sharing this database may have moved it meanwhile: start again then.
        if (JSON.stringify(db.get("authority", "pinned") ?? null) !== JSON.stringify(stored ?? null))
          throw fail(503, "Owner anchor state changed concurrently; retry");
        db.put("authority", "pinned", advanced.state);
      });
    cache = { key, state: advanced.state };
    return advanced.state;
  };
  return current;
}
