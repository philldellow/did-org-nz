// Demonstration visitor tokens: a credential nobody vouched for, issued without a per-request
// approval, but only while a standing policy signed by the owner anchor says so. The policy
// bounds what is issued (type, scope, lifetime, daily and total counts) and when it stops.
// A visitor credential never satisfies a check for an approved person. See docs/VISITOR-TOKENS.md.
import { randomInt } from "node:crypto";
import { ALG, PROFILE, now, verify } from "./crypto.mjs";

export const VISITOR_TYPE = "DemoVisitor";
export const VISITOR_SCOPE = "visitor:demo";
export const VISITOR_CONFIGURATION = "demo-visitor-pq";
export const VISITOR_POLICY_FILE = "visitor-policy.jws";
export const VISITOR_POLICY_TYP = "visitor-policy+jwt";
export const VISITOR_ACTION = "set-visitor-policy";
export const VISITOR_FIELDS =
  "v,operationVersion,deploymentId,issuer,profile,action,subject,algorithm,credentialType,scopes,assurance,validitySeconds,maxPerDay,maxTotal,configurationDigest,previousTrustVersion,nonce,iat,exp";
export const VISITOR_LIMITS = {
  validitySeconds: [60, 7 * 86400],
  // Bounded by what the single-file store and the shared status list carry comfortably.
  maxPerDay: [1, 1000],
  maxTotal: [1, 5000],
  lifetimeSeconds: 90 * 86400,
};

const integer = (value, [minimum, maximum]) =>
  Number.isSafeInteger(value) && value >= minimum && value <= maximum;

/** Field-level rules shared by the operator's review and by every use of the signed policy. */
export function visitorPolicyShape(p, { deploymentId, issuer }) {
  const names = VISITOR_FIELDS.split(",").sort(),
    actual = p && typeof p === "object" ? Object.keys(p).sort() : [];
  return (
    actual.length === names.length &&
    actual.every((key, i) => key === names[i]) &&
    p.v === 1 &&
    p.operationVersion === 1 &&
    p.deploymentId === deploymentId &&
    p.issuer === issuer &&
    p.subject === issuer &&
    p.profile === PROFILE &&
    p.algorithm === ALG &&
    p.action === VISITOR_ACTION &&
    p.credentialType === VISITOR_TYPE &&
    Array.isArray(p.scopes) &&
    p.scopes.length === 1 &&
    p.scopes[0] === VISITOR_SCOPE &&
    typeof p.assurance === "string" &&
    p.assurance.length > 0 &&
    p.assurance.length <= 300 &&
    !/[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2066-\u2069]/u.test(p.assurance) &&
    integer(p.validitySeconds, VISITOR_LIMITS.validitySeconds) &&
    integer(p.maxPerDay, VISITOR_LIMITS.maxPerDay) &&
    integer(p.maxTotal, VISITOR_LIMITS.maxTotal) &&
    typeof p.nonce === "string" &&
    Number.isSafeInteger(p.iat) &&
    Number.isSafeInteger(p.exp) &&
    p.exp > p.iat &&
    p.exp - p.iat <= VISITOR_LIMITS.lifetimeSeconds
  );
}

/**
 * The policy as signed by the given owner anchor, or an error. The signature check also enforces
 * the policy's own expiry. Nothing here trusts where the token came from.
 */
export async function checkVisitorPolicy(token, anchor, binding, at = now()) {
  if (typeof token !== "string" || token.length > 20000)
    throw new Error("Invalid visitor policy");
  const p = await verify(token.trim(), anchor, { typ: VISITOR_POLICY_TYP });
  if (!visitorPolicyShape(p, binding) || p.iat > at || p.exp <= at)
    throw new Error("Visitor policy does not bind this deployment or exceeds its bounds");
  return p;
}

// Account names made on the spot. They identify a throwaway demonstration account to the person
// looking at it; they are not secrets and carry no personal information.
const NOUNS = "Otter Kiwi Tui Fern Harbour Lantern Comet Pebble Kauri Falcon Glacier Ember Marble Willow Beacon Anchor Cedar Meadow Heron Cobalt Summit Thistle Quartz Ripple Saffron Tundra Velvet Walnut Zephyr Bramble Cinder Dune Fjord Garnet Hazel Indigo Juniper Kelp Lagoon Maple".split(" ");
const VERBS = "Paints Carries Follows Builds Counts Guards Borrows Chases Gathers Mends Polishes Sketches Tends Weaves Finds Lifts Plants Sorts Trades Watches Bakes Charts Folds Hums Juggles Kindles Maps Nudges Paddles Stacks".split(" ");
const PLURALS = "Rivers Lanterns Bridges Compasses Kettles Orchards Pencils Sails Teacups Umbrellas Violins Wagons Anvils Baskets Candles Drums Envelopes Feathers Gardens Hammocks Islands Jars Kites Ladders Mirrors Notebooks Oars Pillows Quilts Ribbons".split(" ");
// No "@": a name must never look like an email address.
const SYMBOLS = "!#$%&*+=?";
const NUMBERS = Array.from({ length: 90 }, (_, i) => String(i + 10)).filter((n) => !["14", "18", "69", "88"].includes(n));
const pick = (list) => list[randomInt(list.length)];
export const visitorHandle = () =>
  pick(NOUNS) + pick(VERBS) + "New" + pick(PLURALS) + pick(SYMBOLS) + pick(NUMBERS);
