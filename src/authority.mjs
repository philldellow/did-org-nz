// Owner-anchor continuity for the server side: the shared implementation in
// public/authority-core.js bound to this process's JOSE and hashing helpers.
import { decodeJwt } from "jose";
import { publicOnly, thumbprint, verify, hash, now } from "./crypto.mjs";
import { makeAuthority } from "../public/authority-core.js";

export {
  COMMITMENT_TYP,
  SUCCESSION_TYP,
  COMMITMENT_FILE,
  SUCCESSION_FILE,
  MAX_GENERATIONS,
  SUCCESSION_REASONS,
  MAX_TRUST_FLOOR,
} from "../public/authority-core.js";
export const {
  pqKey,
  initialAuthority,
  commitmentPayload,
  checkCommitment,
  checkSuccessionPayload,
  checkSuccession,
  advanceAuthority,
} = makeAuthority({ decodeJwt, publicOnly, thumbprint, verify, hash, now });
