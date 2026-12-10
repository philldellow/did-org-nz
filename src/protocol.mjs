/** Maintained OpenWallet OpenID4VC wrappers. Crypto/trust remain explicit caller policy. */
import {
  createHash,
  randomBytes,
  sign,
  verify,
  createPublicKey,
} from "node:crypto";
import { calculateJwkThumbprint } from "jose";
import {
  Openid4vciClient,
  Openid4vciIssuer,
  Openid4vciVersion,
} from "@openid4vc/openid4vci";
import { Openid4vpClient, Openid4vpVerifier } from "@openid4vc/openid4vp";

const ALGORITHMS = new Set(["ML-DSA-87", "ES256"]);
const fail = () => {
  throw new Error("JWE is not enabled in this profile");
};

export function jwkSigner(publicJwk) {
  if (!ALGORITHMS.has(publicJwk.alg))
    throw new Error("Unsupported signing algorithm");
  return { method: "jwk", alg: publicJwk.alg, publicJwk };
}

/** resolveTrustedKey MUST establish trust independently of an untrusted embedded jwk. */
export function nativeCallbacks({
  privateKey,
  publicJwk,
  resolveTrustedKey,
  fetch: safeFetch,
  onVerificationFailure,
} = {}) {
  const rejected = (reason) => {
    // Diagnostics must never alter the verification result or expose inputs.
    try { onVerificationFailure?.(reason); } catch {}
    return { verified: false };
  };
  return {
    hash: (data, alg) => {
      const name = {
        "sha-256": "sha256",
        "SHA-256": "sha256",
        "sha-384": "sha384",
        "SHA-384": "sha384",
        "sha-512": "sha512",
        "SHA-512": "sha512",
      }[alg];
      if (!name) throw new Error("Hash is not allowed");
      return new Uint8Array(
        createHash(name)
          .update(typeof data === "string" ? data : Buffer.from(data))
          .digest(),
      );
    },
    generateRandom: (size) => new Uint8Array(randomBytes(size)),
    clientAuthentication: async () => ({}),
    encryptJwe: fail,
    decryptJwe: fail,
    fetch:
      safeFetch ??
      (async () => {
        throw new Error(
          "Remote resolution is disabled unless safe fetch is configured",
        );
      }),
    signJws: async (signer, { signingInputBytes }) => {
      if (
        !privateKey ||
        !publicJwk ||
        !ALGORITHMS.has(signer.alg) ||
        signer.alg !== publicJwk.alg
      )
        throw new Error("No allowed signing key");
      if (
        signer.publicJwk &&
        (await calculateJwkThumbprint(signer.publicJwk)) !==
          (await calculateJwkThumbprint(publicJwk))
      )
        throw new Error("Signing key mismatch");
      const options =
        signer.alg === "ES256"
          ? { key: privateKey, dsaEncoding: "ieee-p1363" }
          : privateKey;
      const signature = sign(
        signer.alg === "ES256" ? "sha256" : null,
        signingInputBytes,
        options,
      );
      return {
        signature: signature.toString("base64url"),
        signerJwk: publicJwk,
      };
    },
    verifyJws: async (signer, context) => {
      if (!resolveTrustedKey || !ALGORITHMS.has(signer.alg))
        return rejected("unsupported_algorithm");
      const key = await resolveTrustedKey(signer, context);
      if (!key || key.alg !== signer.alg) return rejected("key_alg_mismatch");
      if (
        signer.publicJwk &&
        (await calculateJwkThumbprint(signer.publicJwk)) !==
          (await calculateJwkThumbprint(key))
      )
        return rejected("bound_key_mismatch");
      const publicKey = createPublicKey({ key, format: "jwk" });
      const options =
        signer.alg === "ES256"
          ? { key: publicKey, dsaEncoding: "ieee-p1363" }
          : publicKey;
      const ok = verify(
        signer.alg === "ES256" ? "sha256" : null,
        context.signingInputBytes,
        options,
        Buffer.from(context.signature, "base64url"),
      );
      return ok ? { verified: true, signerJwk: key } : rejected("signature_invalid");
    },
  };
}

export function createProtocol(callbacks) {
  const options = { callbacks, allowedSkewInSeconds: 0 };
  return {
    issuer: new Openid4vciIssuer(options),
    client: new Openid4vciClient(options),
    vpClient: new Openid4vpClient(options),
    vpVerifier: new Openid4vpVerifier(options),
  };
}

export function createIssuerMetadata(origin, configurations) {
  const issuer = new Openid4vciIssuer({ callbacks: nativeCallbacks() });
  const known = configurations ?? {
    "approved-human-pq": configuration("ML-DSA-87", "ApprovedPerson"),
    "approved-machine-pq": configuration("ML-DSA-87", "ApprovedMachine"),
    "demo-visitor-pq": configuration("ML-DSA-87", "DemoVisitor"),
  };
  const credentialIssuer = issuer.createCredentialIssuerMetadata({
    credential_issuer: origin,
    credential_endpoint: `${origin}/credential`,
    nonce_endpoint: `${origin}/nonce`,
    credential_configurations_supported: known,
  });
  return {
    credentialIssuer,
    authorizationServers: [
      {
        issuer: origin,
        token_endpoint: `${origin}/token`,
        grant_types_supported: [
          "urn:ietf:params:oauth:grant-type:pre-authorized_code",
        ],
      },
    ],
    knownCredentialConfigurations: known,
    originalDraftVersion: Openid4vciVersion.V1,
  };
}

function configuration(alg, type) {
  return {
    credential_metadata: {
      display: [
        {
          name:
            type === "ApprovedMachine"
              ? "Operator approved machine"
              : "Operator approved person",
          locale: "en-NZ",
        },
      ],
    },
    format: "jwt_vc_json",
    credential_definition: { type: ["VerifiableCredential", type] },
    credential_signing_alg_values_supported: [alg],
    cryptographic_binding_methods_supported: ["jwk"],
    proof_types_supported: {
      jwt: { proof_signing_alg_values_supported: [alg] },
    },
  };
}

export async function createIssuanceProof({
  privateKey,
  publicJwk,
  issuer,
  nonce,
  credentialConfigurationId = "approved-human-pq",
}) {
  const { client } = createProtocol(nativeCallbacks({ privateKey, publicJwk }));
  const { jwt } = await client.createCredentialRequestJwtProof({
    signer: jwkSigner(publicJwk),
    nonce,
    credentialConfigurationId,
    issuerMetadata: createIssuerMetadata(issuer),
  });
  return jwt;
}

export async function verifyIssuanceProof({
  jwt,
  issuer,
  nonce,
  publicJwk,
  nonceExpiresAt,
}) {
  let verificationFailure;
  const { issuer: protocolIssuer } = createProtocol(
    nativeCallbacks({
      resolveTrustedKey: async () => publicJwk,
      onVerificationFailure: (reason) => { verificationFailure = reason; },
    }),
  );
  try {
    return await protocolIssuer.verifyCredentialRequestJwtProof({
      jwt,
      expectedNonce: nonce,
      nonceExpiresAt,
      issuerMetadata: createIssuerMetadata(issuer),
      // Only device-authored proof timestamps get bounded tolerance. The
      // issuer's stored nonce/grant expiry and one-use checks stay exact.
      allowedSkewInSeconds: 30,
    });
  } catch (cause) {
    const proofFailure = classifyProofFailure(cause, verificationFailure);
    const messages = {
      clock_skew: "Holder proof rejected (clock_skew). Turn on automatic date and time on this device, then collect again.",
      bound_key_mismatch: "Holder proof rejected (bound_key_mismatch). This proof does not match the approved holder key. Contact the operator.",
      signature_invalid: "Holder proof rejected (signature_invalid). The holder signature could not be verified. Contact the operator.",
      invalid_proof: "Holder proof rejected (invalid_proof). Refresh and try collecting again; contact the operator if it continues.",
    };
    const error = new Error(messages[proofFailure.category], { cause });
    error.status = 403;
    error.proofFailure = proofFailure;
    throw error;
  }
}

const PROOF_ERROR_NAMES = new Set([
  "JoseValidationError", "JoseSignatureVerificationError", "JoseAlgorithmNotAllowedError",
  "JoseParseError", "JoseInvalidArgumentError", "Openid4vciError",
  "Oauth2ServerErrorResponseError", "TypeError", "Error", "DataError",
  "NotSupportedError", "OperationError",
]);
const PROOF_ISSUE_CODES = new Set([
  "claim_missing", "claim_value_mismatch", "expired", "invalid_crit",
  "invalid_format", "invalid_type", "invalid_value", "not_allowed",
  "not_yet_valid", "unsupported_crit",
]);
const PROOF_ISSUE_CLAIMS = new Set([
  "iat", "exp", "nbf", "nonce", "aud", "iss", "alg", "jwk", "typ",
]);

/** Never serialize the original exception: its messages/contexts may contain proof data. */
export function classifyProofFailure(error, verificationFailure) {
  const causes = [], issues = [], seen = new Set();
  for (let current = error; current && causes.length < 4 && !seen.has(current); current = current.cause) {
    seen.add(current);
    causes.push(PROOF_ERROR_NAMES.has(current.name) ? current.name : "UnknownError");
    if (Array.isArray(current.issues))
      for (const issue of current.issues.slice(0, 4)) {
        const claim = Array.isArray(issue?.path) ? issue.path[0] : undefined;
        if (issues.length < 4 && PROOF_ISSUE_CODES.has(issue?.code) && PROOF_ISSUE_CLAIMS.has(claim))
          issues.push({ code: issue.code, path: [claim] });
      }
  }
  const category = verificationFailure === "bound_key_mismatch"
    ? "bound_key_mismatch"
    : verificationFailure === "signature_invalid"
      ? "signature_invalid"
      : issues.some((issue) => issue.path[0] === "iat" && ["not_yet_valid", "expired"].includes(issue.code))
        ? "clock_skew"
        : "invalid_proof";
  return { category, causes, issues };
}

/** Signed, short-lived, pre-registered verifier request. requestUri is an exact configured URL. */
export async function createPresentationRequest({
  callbacks,
  clientId,
  responseUri,
  requestUri,
  nonce,
  state,
  signer,
  type = "ApprovedPerson",
  format = "jwt_vc_json",
  alg = "ML-DSA-87",
  clientMetadata,
}) {
  const { vpVerifier } = createProtocol(callbacks);
  // Pre-registered clients authenticate with their registered key, not an embedded self-asserted JWK.
  const requestSigner =
    signer.method === "jwk"
      ? { method: "custom", alg: signer.alg, kid: `${clientId}#request-key` }
      : signer;
  return vpVerifier.createOpenid4vpAuthorizationRequest({
    authorizationRequestPayload: {
      client_id: clientId,
      response_uri: responseUri,
      response_type: "vp_token",
      response_mode: "direct_post",
      nonce,
      state,
      ...(clientMetadata ? { client_metadata: clientMetadata } : {}),
      dcql_query: {
        credentials: [
          {
            id: "identity",
            format,
            meta: { type_values: [["VerifiableCredential", type]] },
          },
        ],
      },
    },
    jar: { jwtSigner: requestSigner, requestUri, expiresInSeconds: 120 },
  });
}

/** Envelope/state validation only: caller MUST verify VC/VP signatures, holder binding, claims and current status. */
export async function parsePresentationResponse({
  callbacks = nativeCallbacks(),
  request,
  response,
}) {
  const { vpVerifier } = createProtocol(callbacks);
  return vpVerifier.parseOpenid4vpAuthorizationResponse({
    authorizationRequestPayload: request,
    authorizationResponse: response,
  });
}

export { Openid4vciVersion };
