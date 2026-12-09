// Plan B [P0.1 / REX-006] — Node.js 20/22/24+ Hardened TLS 1.3 P-384 + Optional RFC 10024 Hybrid Helper
// Enforces TLS 1.3-only, 256-bit AEAD ciphers, SSL_OP_NO_TICKET, and strict peer certificate verification.
// On Node.js 24+ (OpenSSL 3.5+), pass `{ enableMlKemHybrid: true }` to prepend `X25519MLKEM768` ahead of `secp384r1:secp521r1`
// (or run with `OPENSSL_CONF=/etc/ssl/openssl35_rfc10024_hybrid.cnf`). Never set `NODE_TLS_REJECT_UNAUTHORIZED=0`.

import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';

export function createHardenedTlsOptions({
  certPath,
  keyPath,
  caPath,
  requireClientCert = true,
  enableMlKemHybrid = false,
}) {
  if (!certPath || !keyPath || !caPath) {
    throw new Error('certPath, keyPath, and caPath are required (load from vault-mounted 0600 paths)');
  }
  const ecdhCurve = enableMlKemHybrid
    ? 'X25519MLKEM768:secp384r1:secp521r1'
    : 'secp384r1:secp521r1';

  return {
    cert: fs.readFileSync(certPath),
    key: fs.readFileSync(keyPath),
    ca: fs.readFileSync(caPath),
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3',
    ciphers: 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256',
    ecdhCurve,
    honorCipherOrder: true,
    requestCert: Boolean(requireClientCert),
    rejectUnauthorized: true,
    secureOptions: crypto.constants.SSL_OP_NO_TICKET,
  };
}

export function createHardenedHttpsServer(tlsConfig, requestListener) {
  const options = createHardenedTlsOptions(tlsConfig);
  return https.createServer(options, requestListener);
}
