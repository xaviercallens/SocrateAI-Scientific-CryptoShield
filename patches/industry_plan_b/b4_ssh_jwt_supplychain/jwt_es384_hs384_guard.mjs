// Plan B [P1.2] — Zero-Dependency Fail-Closed JWT Policy & HMAC Guard (Node.js 20+ ESM)
// Strictly separates verifyHmacJwt (HS384 >=48B / HS512 >=64B; single issuer = single verifier ONLY) from
// validateAsymmetricJwtPolicyPrecheck (every cross-service token) to eliminate algorithm confusion.
// The asymmetric allowlist is configurable and STAGED so a migration never causes an outage:
//   "migrate" (default): target algs + legacy ES256/RS256/PS256/EdDSA (accepted, reported as legacyAlg);
//   "target": ES384/PS384/ES512/PS512 (+ ML-DSA names if your JOSE library implements them); "pqc-only": ML-DSA.
// Select with { stage } or { allowedAlgs }, or PLANB_JWT_STAGE. Recommended order: ES384 -> PS384 -> ML-DSA.
import crypto from "node:crypto";

export const ALLOWED_HMAC_ALGS = new Set(["HS384", "HS512"]);
export const TARGET_ASYMMETRIC_ALGS = new Set(["ES384", "PS384", "ES512", "PS512"]);
// IETF JOSE/COSE ML-DSA draft names; accept only if your signature library implements them.
export const PQC_ASYMMETRIC_ALGS = new Set(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]);
export const LEGACY_ASYMMETRIC_ALGS = new Set(["ES256", "RS256", "PS256", "EdDSA"]);
export const KNOWN_ASYMMETRIC_ALGS = new Set([...TARGET_ASYMMETRIC_ALGS, ...PQC_ASYMMETRIC_ALGS, ...LEGACY_ASYMMETRIC_ALGS]);
export const ASYMMETRIC_STAGES = {
  migrate: KNOWN_ASYMMETRIC_ALGS,
  target: new Set([...TARGET_ASYMMETRIC_ALGS, ...PQC_ASYMMETRIC_ALGS]),
  "pqc-only": PQC_ASYMMETRIC_ALGS,
};
export const DEFAULT_STAGE = "migrate";
// Backward-compatible name: the end-state classical set.
export const ALLOWED_ASYMMETRIC_ALGS = TARGET_ASYMMETRIC_ALGS;
export const MAX_TTL_SECONDS = 900;
export const CLOCK_SKEW_SECONDS = 60;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;

function b64urlDecodeStrict(seg) {
  if (typeof seg !== "string" || !seg || !B64URL_RE.test(seg)) {
    throw new Error("Non-canonical Base64URL segment");
  }
  const buf = Buffer.from(seg, "base64url");
  if (buf.toString("base64url") !== seg) {
    throw new Error("Non-canonical Base64URL trailing bits rejected");
  }
  return buf;
}

function isPlainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function validateStructureAndClaims(token, allowedAlgs, expectedIss, expectedAud, nowSec) {
  if (typeof token !== "string") throw new Error("Token must be a string");
  if (typeof expectedIss !== "string" || !expectedIss.trim()) throw new Error("expectedIss must be a non-empty string");
  if (typeof expectedAud !== "string" || !expectedAud.trim()) throw new Error("expectedAud must be a non-empty string");

  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((p) => !p)) throw new Error("Malformed compact JWS token");

  const header = JSON.parse(b64urlDecodeStrict(parts[0]).toString("utf8"));
  const claims = JSON.parse(b64urlDecodeStrict(parts[1]).toString("utf8"));
  const sigBytes = b64urlDecodeStrict(parts[2]);
  if (!isPlainObject(header) || !isPlainObject(claims)) {
    throw new Error("JWT header and claims must be plain JSON objects");
  }
  if (typeof header.alg !== "string" || !allowedAlgs.has(header.alg)) {
    throw new Error(`Disallowed JWT alg '${header.alg}'; required one of ${[...allowedAlgs].join(",")}`);
  }
  if ("crit" in header) throw new Error("Unsupported crit header rejected fail-closed");

  const now = nowSec ?? Math.floor(Date.now() / 1000);
  if (!Number.isInteger(claims.exp) || !Number.isInteger(claims.iat)) {
    throw new Error("JWT requires integer exp and iat");
  }
  if (claims.exp <= now) throw new Error("JWT is expired");
  if (claims.iat > now + CLOCK_SKEW_SECONDS) throw new Error("JWT iat is in the future");
  if ("nbf" in claims) {
    if (!Number.isInteger(claims.nbf)) throw new Error("JWT nbf must be an integer");
    if (claims.nbf > now + CLOCK_SKEW_SECONDS) throw new Error("JWT is not yet valid (nbf in future)");
  }
  if (claims.exp - claims.iat <= 0 || claims.exp - claims.iat > MAX_TTL_SECONDS) {
    throw new Error(`JWT TTL (${claims.exp - claims.iat}s) exceeds max ${MAX_TTL_SECONDS}s`);
  }
  if (claims.iss !== expectedIss) throw new Error("JWT issuer mismatch");
  const audOk = claims.aud === expectedAud || (Array.isArray(claims.aud) && claims.aud.includes(expectedAud));
  if (!audOk) throw new Error("JWT audience mismatch");

  return { alg: header.alg, header, claims, parts, sigBytes };
}

export function verifyHmacJwt(token, { expectedIss, expectedAud, hmacSecret, nowSec } = {}) {
  if (!Buffer.isBuffer(hmacSecret)) throw new Error("hmacSecret must be a Node.js Buffer");
  const { alg, header, claims, parts, sigBytes } = validateStructureAndClaims(
    token, ALLOWED_HMAC_ALGS, expectedIss, expectedAud, nowSec
  );
  const minKeyLen = alg === "HS384" ? 48 : 64;
  if (hmacSecret.length < minKeyLen) {
    throw new Error(`${alg} requires >= ${minKeyLen}-byte Buffer secret (RFC 7518 §3.2)`);
  }
  const hash = alg === "HS384" ? "sha384" : "sha512";
  const expected = crypto.createHmac(hash, hmacSecret).update(`${parts[0]}.${parts[1]}`).digest();
  if (expected.length !== sigBytes.length || !crypto.timingSafeEqual(expected, sigBytes)) {
    throw new Error("Invalid HMAC JWT signature");
  }
  return { alg, header, claims, verifiedHmac: true };
}

export function resolveAsymmetricAllowlist({ stage, allowedAlgs } = {}) {
  if (allowedAlgs !== undefined) {
    const algs = new Set(allowedAlgs);
    const unknown = [...algs].filter((a) => !KNOWN_ASYMMETRIC_ALGS.has(a));
    if (algs.size === 0 || unknown.length > 0) {
      throw new Error(`allowedAlgs must be a non-empty subset of ${[...KNOWN_ASYMMETRIC_ALGS].join(",")}`);
    }
    return { stage: "custom", allowlist: algs };
  }
  const chosen = stage ?? process.env.PLANB_JWT_STAGE ?? DEFAULT_STAGE;
  if (!Object.prototype.hasOwnProperty.call(ASYMMETRIC_STAGES, chosen)) {
    throw new Error(`Unknown JWT migration stage '${chosen}'`);
  }
  return { stage: chosen, allowlist: ASYMMETRIC_STAGES[chosen] };
}

export function validateAsymmetricJwtPolicyPrecheck(token, { expectedIss, expectedAud, nowSec, stage, allowedAlgs } = {}) {
  const resolved = resolveAsymmetricAllowlist({ stage, allowedAlgs });
  const { alg, header, claims } = validateStructureAndClaims(
    token, resolved.allowlist, expectedIss, expectedAud, nowSec
  );
  return {
    alg,
    header,
    claims,
    stage: resolved.stage,
    legacyAlg: LEGACY_ASYMMETRIC_ALGS.has(alg),
    signatureVerified: false,
    note: "Pre-check only; pass to a verified asymmetric JWS library before trusting claims.",
  };
}
