# Plan B [P1.4 / Wave B6.2] — Open Policy Agent (Rego v1) Fail-Closed CycloneDX 1.6 CBOM Gate
# Epistemic basis: OFFICIAL_POLICY (NSA PP-26-4956, CNSA 2.0, NIST IR 8547, RFC 10024, Chrome 164 Mar 15 2027).
# Enforces a strict ALLOWLIST over CycloneDX 1.6 cryptographic components & `cryptoProperties` (fail-closed `default allow := false`).
# Usage with Conftest / OPA:
#   opa eval --fail-defined -d opa_cbom_pqc_gate.rego -i cbom.json "data.socrateai.cbom.deny[_]"
#   opa eval --fail         -d opa_cbom_pqc_gate.rego -i cbom.json "data.socrateai.cbom.allow"
#   conftest test cbom.json -p opa_cbom_pqc_gate.rego
package socrateai.cbom

import rego.v1

default allow := false

# Strict interim + PQC allowlist (rejects all legacy/forbidden/Chrome-164-P256/unknown algorithms fail-closed)
allowed_crypto_assets := {
    "tls 1.3",
    "tls-1.3",
    "tlsv1.3",
    "secp384r1",
    "p-384",
    "nist-p384",
    "ecdsa-p384",
    "secp521r1",
    "p-521",
    "nist-p521",
    "aes-256-gcm",
    "aes-256-gcm-siv",
    "chacha20-poly1305",
    "sha-384",
    "sha-512",
    "sha3-384",
    "sha3-512",
    "rsa-3072",
    "rsa-4096",
    "x25519mlkem768",
    "secp384r1mlkem1024",
    "ml-kem-768",
    "ml-kem-1024",
    "ml-dsa-65",
    "ml-dsa-87",
    "slh-dsa",
    "slh-dsa-sha2-256s",
    "mlkem768x25519-sha256",
    "rfc8784-ppk",
    "rosenpass",
}

allowed_oids := {
    "1.3.132.0.34",
    "1.3.132.0.35",
    "2.16.840.1.101.3.4.1.46",
    "2.16.840.1.101.3.4.2.2",
    "2.16.840.1.101.3.4.2.3",
    "2.16.840.1.101.3.4.4.2",
    "2.16.840.1.101.3.4.4.3",
    "2.16.840.1.101.3.4.3.18",
    "2.16.840.1.101.3.4.3.19",
}

allowed_modes := {"gcm", "gcm-siv", "aead"}
allowed_tls_ciphers := {"tls_aes_256_gcm_sha384", "tls_chacha20_poly1305_sha256"}
allowed_key_states := {"pre-activation", "active"}

is_crypto_component(c) if {
    is_object(c)
    t := object.get(c, "type", null)
    is_string(t)
    trim_space(lower(t)) == "cryptographic-asset"
}

is_crypto_component(c) if {
    is_object(c)
    object.get(c, "cryptoProperties", null) != null
}

crypto_components := [c |
    is_object(input)
    comps := object.get(input, "components", null)
    is_array(comps)
    some c in comps
    is_crypto_component(c)
]

# 1. Top-level & structural CycloneDX 1.6 validation (fail-closed on malformed types)
deny contains msg if {
    not is_object(input)
    msg := "CBOM input must be a JSON object."
}

deny contains msg if {
    is_object(input)
    object.get(input, "bomFormat", "") != "CycloneDX"
    msg := sprintf("Unsupported CBOM bomFormat %q (expected CycloneDX).", [object.get(input, "bomFormat", "")])
}

deny contains msg if {
    is_object(input)
    object.get(input, "specVersion", "") != "1.6"
    msg := sprintf("Unsupported CycloneDX specVersion %q (expected 1.6).", [object.get(input, "specVersion", "")])
}

deny contains msg if {
    is_object(input)
    not is_array(object.get(input, "components", null))
    msg := "CBOM 'components' must be a JSON array."
}

deny contains msg if {
    is_object(input)
    comps := object.get(input, "components", null)
    is_array(comps)
    some i, c in comps
    not is_object(c)
    msg := sprintf("CBOM component[%d] must be a JSON object.", [i])
}

deny contains msg if {
    is_object(input)
    comps := object.get(input, "components", null)
    is_array(comps)
    some i, c in comps
    is_object(c)
    t := object.get(c, "type", null)
    not _nonempty_string(t)
    msg := sprintf("CBOM component[%d].type must be a non-empty string (CycloneDX 1.6 required).", [i])
}

_nonempty_string(v) if {
    is_string(v)
    trim_space(v) != ""
}

deny contains msg if {
    is_object(input)
    is_array(object.get(input, "components", null))
    count(crypto_components) == 0
    msg := "Empty CBOM (0 cryptographic-asset components) rejected fail-closed."
}

# 2. Strict component name validation (explicitly rejects null / non-string names so Rego never aborts undefined)
deny contains msg if {
    some c in crypto_components
    not is_string(object.get(c, "name", null))
    msg := "CBOM cryptographic component missing string 'name' (rejected fail-closed)."
}

deny contains msg if {
    some c in crypto_components
    raw_name := object.get(c, "name", null)
    is_string(raw_name)
    not trim_space(lower(raw_name)) in allowed_crypto_assets
    msg := sprintf("Disallowed or non-allowlisted CBOM cryptographic asset %q (NSA PP-26-4956 / Chrome 164 freeze).", [raw_name])
}

# 3. Deep CycloneDX 1.6 `cryptoProperties` inspection (OID, curve, mode, TLS version/ciphers, key state)
deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", null)
    cp != null
    not is_object(cp)
    msg := "CBOM 'cryptoProperties' must be a JSON object."
}

deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", {})
    is_object(cp)
    some subkey in {"algorithmProperties", "protocolProperties", "relatedCryptoMaterialProperties"}
    sub := object.get(cp, subkey, null)
    sub != null
    not is_object(sub)
    msg := sprintf("CBOM cryptoProperties.%s must be a JSON object.", [subkey])
}

deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", {})
    is_object(cp)
    pp := object.get(cp, "protocolProperties", {})
    is_object(pp)
    suites := object.get(pp, "cipherSuites", null)
    suites != null
    not is_array(suites)
    msg := "CBOM protocolProperties.cipherSuites must be a JSON array."
}

deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", {})
    is_object(cp)
    oid := object.get(cp, "oid", null)
    oid != null
    not _valid_oid(oid)
    msg := sprintf("Non-allowlisted CBOM cryptoProperties.oid %v.", [oid])
}

_valid_oid(oid) if {
    is_string(oid)
    trim_space(oid) in allowed_oids
}

deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", {})
    is_object(cp)
    ap := object.get(cp, "algorithmProperties", null)
    ap != null
    is_object(ap)
    curve := object.get(ap, "curve", null)
    curve != null
    not _valid_curve(curve)
    msg := sprintf("Non-allowlisted CBOM algorithmProperties.curve %v.", [curve])
}

_valid_curve(curve) if {
    is_string(curve)
    trim_space(lower(curve)) in allowed_crypto_assets
}

deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", {})
    is_object(cp)
    ap := object.get(cp, "algorithmProperties", null)
    ap != null
    is_object(ap)
    mode := object.get(ap, "mode", null)
    mode != null
    not _valid_mode(mode)
    msg := sprintf("Non-allowlisted CBOM algorithmProperties.mode %v (require AEAD GCM/GCM-SIV).", [mode])
}

_valid_mode(mode) if {
    is_string(mode)
    trim_space(lower(mode)) in allowed_modes
}

deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", {})
    is_object(cp)
    pp := object.get(cp, "protocolProperties", null)
    pp != null
    is_object(pp)
    not _nonempty_string(object.get(pp, "type", null))
    msg := "CBOM protocolProperties.type must be a non-empty string."
}

deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", {})
    is_object(cp)
    pp := object.get(cp, "protocolProperties", null)
    pp != null
    is_object(pp)
    ptype := object.get(pp, "type", null)
    is_string(ptype)
    trim_space(lower(ptype)) == "ssl"
    msg := "Forbidden SSL protocol detected in CBOM protocolProperties (NSA PP-26-4956 Action 2)."
}

deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", {})
    is_object(cp)
    pp := object.get(cp, "protocolProperties", null)
    pp != null
    is_object(pp)
    ptype := object.get(pp, "type", null)
    is_string(ptype)
    trim_space(lower(ptype)) in {"tls", "dtls"}
    pver := object.get(pp, "version", null)
    not _valid_tls13_version(pver)
    msg := sprintf("Non-TLS-1.3 protocolProperties.version %v (NSA PP-26-4956 Action 2).", [pver])
}

_valid_tls13_version(v) if {
    is_string(v)
    trim_space(lower(v)) in {"1.3", "tls 1.3", "tlsv1.3", "tls-1.3"}
}

deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", {})
    is_object(cp)
    pp := object.get(cp, "protocolProperties", null)
    pp != null
    is_object(pp)
    suites := object.get(pp, "cipherSuites", [])
    is_array(suites)
    some cs in suites
    not _valid_cipher_suite(cs)
    msg := sprintf("Non-allowlisted TLS cipherSuite entry %v in protocolProperties.", [cs])
}

_valid_cipher_suite(cs) if {
    is_object(cs)
    cname := object.get(cs, "name", null)
    is_string(cname)
    trim_space(lower(cname)) in allowed_tls_ciphers
}

deny contains msg if {
    some c in crypto_components
    cp := object.get(c, "cryptoProperties", {})
    is_object(cp)
    rcmp := object.get(cp, "relatedCryptoMaterialProperties", null)
    rcmp != null
    is_object(rcmp)
    kstate := object.get(rcmp, "state", null)
    kstate != null
    not _valid_key_state(kstate)
    msg := sprintf("Unsafe relatedCryptoMaterialProperties.state %v (compromised/deactivated key).", [kstate])
}

_valid_key_state(s) if {
    is_string(s)
    trim_space(lower(s)) in allowed_key_states
}

allow if {
    count(deny) == 0
}
