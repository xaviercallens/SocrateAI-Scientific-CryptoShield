<?php
declare(strict_types=1);

/**
 * Plan B [P0.1 / REX-006] — PHP 8.2+/8.4+ Hardened TLS 1.3 P-384 Streams & cURL Helper
 *
 * Enforces TLS 1.3-only transport, mandatory peer + hostname verification (`CURLOPT_SSL_VERIFYHOST => 2`),
 * fail-closed option verification, and zero self-signed bypasses.
 * IMPORTANT (OpenSSL 3.5+ & PHP Streams):
 * - PHP stream contexts cannot override TLS 1.3 ciphersuites or ML-KEM hybrid groups in userland; pair PHP-FPM / CLI
 *   with `OPENSSL_CONF=/etc/ssl/openssl35_rfc10024_hybrid.cnf` so streams inherit 256-bit AEAD suites and RFC 10024
 *   ML-KEM hybrids automatically.
 * - For cURL, `CURLOPT_TLS13_CIPHERS` enforces 256-bit AEAD suites directly, and `CURLOPT_SSL_EC_CURVES` enforces
 *   `secp384r1:secp521r1` unless `$useOpenSslConfGroups = true` (recommended on OpenSSL 3.5+ with `OPENSSL_CONF`).
 * - For inbound PHP-FPM traffic, terminate TLS 1.3 P-384 + RFC 10024 at Nginx/Caddy/HAProxy in front of PHP-FPM.
 */

function socrate_tls13_stream_context(string $caFile = '/etc/ssl/certs/ca-certificates.crt', ?string $clientPem = null): mixed
{
    $ssl = [
        'crypto_method'       => STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT,
        'verify_peer'         => true,
        'verify_peer_name'    => true,
        'allow_self_signed'   => false,
        'verify_depth'        => 5,
        'cafile'              => $caFile,
        'SNI_enabled'         => true,
        'disable_compression' => true,
        'capture_peer_cert'   => true,
    ];
    if ($clientPem !== null && $clientPem !== '') {
        // Vault-mounted 0600 P-384 mTLS client cert+key bundle (never store in Git)
        $ssl['local_cert'] = $clientPem;
    }
    return stream_context_create(['ssl' => $ssl]);
}

function socrate_tls13_curl_handle(
    string $url,
    string $caFile = '/etc/ssl/certs/ca-certificates.crt',
    bool $useOpenSslConfGroups = false
): CurlHandle {
    if (!str_starts_with(strtolower($url), 'https://')) {
        throw new InvalidArgumentException('Refusing non-HTTPS URL for hardened TLS 1.3 cURL handle');
    }
    $ch = curl_init($url);
    if ($ch === false) {
        throw new RuntimeException('curl_init failed');
    }
    $opts = [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_SSLVERSION     => CURL_SSLVERSION_TLSv1_3,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_CAINFO         => $caFile,
        CURLOPT_TLS13_CIPHERS  => 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256',
        CURLOPT_CONNECTTIMEOUT => 5,
        CURLOPT_TIMEOUT        => 15,
    ];
    if (defined('CURLOPT_PROTOCOLS_STR') && defined('CURLOPT_REDIR_PROTOCOLS_STR')) {
        $opts[CURLOPT_PROTOCOLS_STR] = 'https';
        $opts[CURLOPT_REDIR_PROTOCOLS_STR] = 'https';
    } else {
        $opts[CURLOPT_PROTOCOLS] = CURLPROTO_HTTPS;
        $opts[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTPS;
    }
    if (!$useOpenSslConfGroups && defined('CURLOPT_SSL_EC_CURVES')) {
        $opts[CURLOPT_SSL_EC_CURVES] = 'secp384r1:secp521r1';
    }
    if (!curl_setopt_array($ch, $opts)) {
        curl_close($ch);
        throw new RuntimeException('Failed to apply hardened TLS 1.3 cURL options (fail-closed)');
    }
    return $ch;
}
