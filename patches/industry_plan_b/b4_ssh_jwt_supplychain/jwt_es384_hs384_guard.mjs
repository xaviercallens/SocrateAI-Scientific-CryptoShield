// Plan B [P1.2] — Zero-Dependency Fail-Closed JWT Policy & HMAC Guard (Node.js 20+ ESM)
// Strictly separates verifyHmacJwt (HS384 >=48B / HS512 >=64B ONLY) from
// validateAsymmetricJwtPolicyPrecheck (ES384 / PS384 ONLY) to eliminate algorithm confusion.
import crypto from "node:crypto";

export const ALLOWED_HMAC_ALGS = new Set(["HS384", "HS512"]);
export const ALLOWED_ASYMMETRIC_ALGS = new Set(["ES384", "PS384"]);
const FORBIDDEN_HEADER_PARAMS_LOWER = new Set(["crit", "jwk", "jku", "x5u", "x5c", "b64", "enc", "zip"]);
const FORBIDDEN_JSON_KEYS = new Set(["__proto__", "constructor", "prototype"]);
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

// Strict RFC 8259 JSON parser rejecting duplicate object keys and prototype-pollution keys at all depths.
function parseJsonStrictNoDupes(src) {
  let i = 0;
  const n = src.length;
  function skipWs() {
    while (i < n && (src[i] === " " || src[i] === "\t" || src[i] === "\n" || src[i] === "\r")) i++;
  }
  function parseString() {
    if (src[i] !== '"') throw new Error("Expected JSON string");
    const start = i++;
    while (i < n) {
      const ch = src[i++];
      if (ch === "\\") {
        if (i >= n) throw new Error("Unterminated escape in JSON string");
        if (src[i] === "u") i += 5;
        else i += 1;
      } else if (ch === '"') {
        return JSON.parse(src.slice(start, i));
      }
    }
    throw new Error("Unterminated JSON string");
  }
  function parseValue(depth) {
    if (depth > 32) throw new Error("JSON nesting depth exceeded");
    skipWs();
    if (i >= n) throw new Error("Unexpected end of JSON");
    const ch = src[i];
    if (ch === "{") {
      i++;
      skipWs();
      const obj = Object.create(null);
      const seen = new Set();
      if (src[i] === "}") { i++; return obj; }
      while (true) {
        skipWs();
        const key = parseString();
        if (FORBIDDEN_JSON_KEYS.has(key)) throw new Error(`Forbidden JSON key '${key}' rejected fail-closed`);
        if (seen.has(key)) throw new Error(`Duplicate JSON key '${key}' rejected fail-closed`);
        seen.add(key);
        skipWs();
        if (src[i] !== ":") throw new Error("Expected ':' in JSON object");
        i++;
        obj[key] = parseValue(depth + 1);
        skipWs();
        if (src[i] === "}") { i++; return obj; }
        if (src[i] !== ",") throw new Error("Expected ',' or '}' in JSON object");
        i++;
      }
    }
    if (ch === "[") {
      i++;
      skipWs();
      const arr = [];
      if (src[i] === "]") { i++; return arr; }
      while (true) {
        arr.push(parseValue(depth + 1));
        skipWs();
        if (src[i] === "]") { i++; return arr; }
        if (src[i] !== ",") throw new Error("Expected ',' or ']' in JSON array");
        i++;
      }
    }
    if (ch === '"') return parseString();
    const m = /^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(src.slice(i));
    if (!m) throw new Error("Invalid JSON token");
    i += m[0].length;
    return JSON.parse(m[0]);
  }
  const val = parseValue(0);
  skipWs();
  if (i !== n) throw new Error("Trailing characters in JSON");
  return val;
}

function validateStructureAndClaims(token, allowedAlgs, expectedIss, expectedAud, nowSec) {
  if (typeof token !== "string") throw new Error("Token must be a string");
  if (typeof expectedIss !== "string" || !expectedIss.trim()) throw new Error("expectedIss must be a non-empty string");
  if (typeof expectedAud !== "string" || !expectedAud.trim()) throw new Error("expectedAud must be a non-empty string");

  const now = nowSec === undefined ? Math.floor(Date.now() / 1000) : nowSec;
  if (!Number.isSafeInteger(now)) throw new Error("nowSec must be a finite safe integer");

  const parts = token.split(".");
  if (parts.length !== 3 || parts.some((p) => !p)) throw new Error("Malformed compact JWS token");

  const header = parseJsonStrictNoDupes(b64urlDecodeStrict(parts[0]).toString("utf8"));
  const claims = parseJsonStrictNoDupes(b64urlDecodeStrict(parts[1]).toString("utf8"));
  const sigBytes = b64urlDecodeStrict(parts[2]);
  if (!isPlainObject(header) || !isPlainObject(claims)) {
    throw new Error("JWT header and claims must be plain JSON objects");
  }
  for (const hdrKey of Object.keys(header)) {
    if (FORBIDDEN_HEADER_PARAMS_LOWER.has(hdrKey.toLowerCase())) {
      throw new Error(`Forbidden JWT header parameter '${hdrKey}' rejected fail-closed (RFC 8725 / RFC 7797)`);
    }
  }
  if ("kid" in header) {
    if (typeof header.kid !== "string" || !header.kid.trim() || /[\x00-\x1f]/.test(header.kid)) {
      throw new Error("JWT header 'kid' must be a non-empty printable string");
    }
  }
  if ("typ" in header) {
    if (typeof header.typ !== "string" || !header.typ.trim()) {
      throw new Error("JWT header 'typ' must be a non-empty string");
    }
  }
  if (typeof header.alg !== "string" || !allowedAlgs.has(header.alg)) {
    throw new Error(`Disallowed JWT alg '${header.alg}'; required one of ${[...allowedAlgs].join(",")}`);
  }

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

export function validateAsymmetricJwtPolicyPrecheck(token, { expectedIss, expectedAud, nowSec } = {}) {
  const { alg, header, claims } = validateStructureAndClaims(
    token, ALLOWED_ASYMMETRIC_ALGS, expectedIss, expectedAud, nowSec
  );
  return {
    alg,
    header,
    claims,
    signatureVerified: false,
    note: "Pre-check only; pass to verified ES384/PS384 cryptographic verifier before trusting claims.",
  };
}
