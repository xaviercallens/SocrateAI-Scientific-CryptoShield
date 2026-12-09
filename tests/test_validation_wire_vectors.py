"""Shared TLS/IKEv2 wire vectors for the Python and Rust inspectors (findings W1, W2, W5, W6).

Each vector is checked here against `socrate_crypto.runux_policy` and, through the committed file
`patches/wave3/runux_kernel/tests/wire_vectors.txt`, against the Rust guard by
`patches/wave3/runux_kernel/tests/wire_vectors.rs` (`cargo test`). The same bytes and the same
expected verdicts on both sides keep the two implementations 1-to-1.

Regenerate the committed file after editing the vectors:

    PYTHONPATH=src python3 tests/test_validation_wire_vectors.py --write
"""

from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path
from typing import Callable, Dict, List, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from socrate_crypto.runux_policy import (  # noqa: E402
    inspect_ikev2_pp26_4956,
    inspect_ikev2_udp_encap_pp26_4956,
    inspect_tls_handshake_pp26_4956,
)

VECTORS_PATH = ROOT / "patches/wave3/runux_kernel/tests/wire_vectors.txt"

# ClientHellos captured from a local `openssl s_client` (OpenSSL 3.6, default settings, SNI
# v.example) against a loopback listener. `OPENSSL_DEFAULT_CH` is the default without `-tls1_3`
# (TLS 1.2 + 1.3, DHE and static-RSA suites offered, ffdhe2048..8192 in supported_groups,
# X25519MLKEM768 + x25519 key shares); `OPENSSL_TLS13_CH` is the same with `-tls1_3`.
OPENSSL_DEFAULT_CH = bytes.fromhex(
    "16030105ff010005fb030394f8bde74684ba4e5c00b7b4b1b1f59ce7b3c3dedfa548b50b8e7f171a8135e32021a53238"
    "d6d5d8f19eafb1b1aa4cb6596d7e07d1fa8c3857757271b786050177003c130213031301c02cc030009fcca9cca8ccaa"
    "c02bc02f009ec024c028006bc023c0270067c00ac0140039c009c0130033009d009c003d003c0035002f01000576ff01"
    "0001000000000e000c000009762e6578616d706c65000b00020100000a0012001011ec001d0017001e00180019010001"
    "01002300000016000000170000000d0036003409050906090404030503060308070808081a081b081c0809080a080b08"
    "0408050806040105010601030303010302040205020602002b00050403040303002d00020101003304ea04e811ec04c0"
    "daf53195c5cb5dd5008b448a5ae05a943c4758b47885a53e02d933dde887d615ab77dab5b974cba0ca93d0060fc55a23"
    "5b26693f29990a044b5cc8cc8be358b5a5607f054badaa9636562a47554c37722b7fe99a2f854250c9810dd3c536c34d"
    "ac4c8bf4fa2e50d781624070e5e658e7040a1698c6f369b33bd348a9622a5d92663ae54872387c33572872b94d9e057b"
    "485aa9a07427cb79182fc9804554bd79f5551a827a782548d121648216679c0602790212f9d37b7f321ca7a19cbc340a"
    "e9634adad05977835d2936b18668345f2351859969227665920549f8b5b16c4ab393e1b71d552f57942e3a80ce55e018"
    "948a51785b327a0c0531b4ba623691085725b8ec9f8bb2827b9c5a37349b8a169cf6ba1a0654464812ab00717b6b7366"
    "5ee8a7bda4973273cc297b20d4fa8854fb0dd0a73256777c99721f2983cd3f94a00df154eca0750a33032b5a7c42e05c"
    "01a07108b805221232f9d85f379495bb2805a2125cd6d665f522a84140b4e59828d051bba7169d0a8b144e310d4444b6"
    "b2164f6e56074dcb184420943e1b20e7cc058f5a0d92536354484429f6418ec101a72c368cb06daff39f044121cce9bc"
    "b57455366ab4e4887ccbcb5fed485308e130fe106e7e749d9ad6ad4dd84e6a990a6e0b0afef7342cc273f5c17ddd4500"
    "0c49cc3aa614983903a8a9a313b283db2b0cf1a848e5ba0fc1d5bd0c32a8add2036f16c9b542bdd126878d665f780088"
    "ea2a0350a5042d0c0de0b8bbd0fba325a84a5bc556b400b6f676a75ebc2c08ec8cf44b1f13b11544f3886809ac4df950"
    "d7687eefe2a478468e9da38b3b282aa1ab385e38630dfaa7e6e317f0853170aa057795a9c254891893013c376d5151a7"
    "1c215fbfcc00a0aa92ffd8c6c14241ac05b310e02201d19e1e0416ee2b9aa032961a10a73e92354fe2a3bc9686941a72"
    "18f291a75c10b2f18753b2b1a5260d8c28b0c6d30e982815ea6787b9a36855374a828a92752bcc3194bd9b901a9b048a"
    "63f50579d8277d994e0c8b0ad847688aa337ffd6abf5a2be192b4d6b8664ab747ece790bf3d93383d837e5f90e809677"
    "4514a38810c262b04dc4c5628ec2bff925aa4c05cd3e592a054977a4672560ba690ae62f2b0c18f7f561005a8fda93ab"
    "8098919c066e29f5a6d613a00c414e72435177f14e13194cad999d94091479f16e98840c9866c024ac56ed923c10b47b"
    "4e0a726f4a68faa34a8eb0824008a20a4b449e9171be59150d2401fa26b080042c900117b6a9a8dfb9c25617cd0de410"
    "1c1297f3509bed062271b52bc0b60984710d1db0901ea97ca0d74dfc7a95eb860ed7218a83bacfcbdb1eaf823d5b03a1"
    "aac011352c70dec47a9dea1fd47353594aafcc49828c9271d6d176cf67c935568514ea3f58f1a1d3c542024aa761fab5"
    "bd3752744584109683716a82ce266d3efc78486bc976625cc7eaa2cb16c78ed64cf9d5665187180f53b97511005f287c"
    "5c6c10ea530e258b86137b021d264aa9754247a0c029685ed2a5b8c67cb7b342c8333644bb145e93e51724849eaf268e"
    "62884e06634ba3a9b071b7b27e18b7c9aa577f7853477367c2e79135c56a81d5caeb869461306393641e33622ccaa8ac"
    "2a318d02de4a80ac1fad5d30de6bcb68e6577a997a09c871aa3b693eed0ef7ea17038a79bb458f7957864f97dc74e56c"
    "28aac2a2b224317241f047a9db5f2359001d00205e11f556e82c9a50a494ae5c47b11be6b11206ad96ac40f0e4e66de8"
    "9e110a68"
)
OPENSSL_TLS13_CH = bytes.fromhex(
    "16030105b6010005b20303cc5700410d61116445bd52db0aef3848668e6907d732dea421265c17b40db95020c7db89df"
    "197a3ebebf316a2a26e2a73ed663ee8e7cf573eda168fb350f8743340006130213031301010005630000000e000c0000"
    "09762e6578616d706c65000b00020100000a0012001011ec001d0017001e001800190100010100230000001600000017"
    "0000000d002a002809050906090404030503060308070808081a081b081c0809080a080b080408050806040105010601"
    "002b0003020304002d00020101003304ea04e811ec04c0c9c5266283113c0c43f0d00cbc1928d8f2b1421c79e2666217"
    "67bbcad135d3e18d38c808d378c0dd3c3272e3cf9c8098838a694bb35063661429114ddcb7c20cc3c32a5185a843a0ed"
    "34639a796c48b96de32858bac113b6d2bca9a342baf898248975adf5be9a951930618d2cdcc994055749a0783819b1f8"
    "79c79d480da408a778158bddd353d9ac2f7e2c3b2b7c8092c4226095aa518b95b00899beea29851a28e23493180120b7"
    "c5ca9df642fb633883758589e0b51a34381b77451fc92b95f24fa759be9ce1b35ac8088a0c1d04a39daae7b88f200cfd"
    "b8cb99f8a2bf077b3dab7bbdf2975c11c777b7b09f0325d430c624dc4fc4924c30cc6657fb6dd1874e0b17630b63ad9a"
    "c021b4c6637ac03bd907098d54cf48111d14f0570ba18f2df413ec203d1a696d9e08acc7250efb1a664c294bd963bc99"
    "a2581d055bab214fb39a74bab5a5c4b7c08c702abd4c6c03f698335463f9d24e6e98761ee4a2f5712ead5c37ef2a9645"
    "c3519bd56c77c9a53d308036d8019a65ad9ecb8b577b95f206754c878b905246ef1b62d99386e437b66989ca7135acf8"
    "e73ddffb6f9fc14eafe1adf8e4acd310b0aad27554706bfa917fe8caaca36834f4ec0d20c3423b975ceb55aa66310741"
    "7bac01961ed62824f83102e81662abbb76e9968135598a5e77a69f4449a1e2b3d7e68bcb919d7fe33c3f0a92dd621a63"
    "dac21f0947f68ca583dc4bd72c04ac059532f7854785026ddc75fdd60ef0604f7c67759baa7518d20421a51fe529cb64"
    "65923bf8be26c9b3acd2add8d0c7447b9552d502769a573d16c7b940c6d1271648b844e9050a15c01f28b414d316a0d0"
    "b411652406dd16149fa41607fa5aca1aa259971a84480dbee06bf536aad7d40612d21655f51952458df5407d057a8e5b"
    "42557c121d92d08d3478c684a78198394f29f382558a8d7373a4dd7000ac6a0b92cb632a8a99105b96838459b91bbdb4"
    "1a296a1b75323072fa145158817074f6aa44c077a80496575a32d022b3ba78bf8c015c6c454e8ffa5e0dc8bcfba04ea2"
    "c9594b9896abfc86115313b321a12443c8d3c159c8ccc8eb43c808e836b7ac55bc080788179a7e3198092330c2692081"
    "9b2e83466823d491a4f6ce3a927b6d8c2d77a503bc98965cd7436f9cb1de22c229926dfc2bc0254baa2a916992849616"
    "6724dccaaec50bcdfa84574651a9ab98b6982498cf60c67e74a728eb99ea119bb5e02bb383b77b2602be6988507868ec"
    "0a7c30619135dcb6260551b05329c39c5fafec0981ac5181479b1e5855e1a35de363781bb50db425374b6c003ff171fd"
    "86430634506cd483b22489ce503751fb68110cc638675055471519b9206a05196b382286389343424b2baa8658c7129f"
    "851cc4676a970997268c74485708903ab38a5a2d631862e42811478b66afe51ae9f3983f21806aa4a50d384134e9b9a6"
    "58572da51d0424a82258a6306b3d8fd313c6f11599691c0f9788d7269fc5dcc3f9f04222ea5bd90c77bd77cb9a695ce9"
    "c139eec29001cb44fb7857fb8b82d325a7c9f38ff265a47fa229ca761fa3102955c7309722cde72b10e3db0e6010bb7e"
    "1c7759c0374a870083d678669386355899e2235a1f4013efe0890b6da3004e4a2831eefb481e1959feae01bb0ecfaddf"
    "42ed828b048796ab09e9b70e90b61401759954b4bbf35595dc623f46b7a962b8feea2b33114335001d00201e1c822644"
    "6d98a67c5667089d0b212bca06bc1fe116c4c71edc25c99f503e1e"
)


# ---------------------------------------------------------------------------
# Deterministic builders
# ---------------------------------------------------------------------------
def ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def u16list(values: Sequence[int]) -> bytes:
    return b"".join(struct.pack("!H", v) for v in values)


def client_hello(
    versions: Sequence[int] = (0x0304, 0x0303),
    ciphers: Sequence[int] = (0x1302, 0x1303, 0x1301),
    groups: Sequence[int] = (0x11EC, 0x001D),
    shares: Sequence[Tuple[int, int]] = ((0x11EC, 1216), (0x001D, 32)),
    extra_exts: Sequence[Tuple[int, bytes]] = (),
    sid: bytes = b"",
    pre_exts: Sequence[Tuple[int, bytes]] = (),
) -> bytes:
    """Return a ClientHello handshake message (no record header)."""
    exts = b"".join(ext(t, b) for t, b in pre_exts)
    exts += ext(0x000A, struct.pack("!H", 2 * len(groups)) + u16list(groups))
    ks = b"".join(struct.pack("!HH", g, n) + bytes([0x42]) * n for g, n in shares)
    exts += ext(0x0033, struct.pack("!H", len(ks)) + ks)
    exts += ext(0x002B, bytes([2 * len(versions)]) + u16list(versions))
    exts += b"".join(ext(t, b) for t, b in extra_exts)
    cs = u16list(ciphers)
    body = (
        struct.pack("!H", 0x0303) + b"\x11" * 32 + bytes([len(sid)]) + sid
        + struct.pack("!H", len(cs)) + cs + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    )
    return b"\x01" + len(body).to_bytes(3, "big") + body


def server_hello(group: int, key_len: int, cipher: int = 0x1302, hrr: bool = False) -> bytes:
    exts = ext(0x002B, struct.pack("!H", 0x0304))
    if hrr:
        exts += ext(0x0033, struct.pack("!H", group))
        rnd = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
    else:
        exts += ext(0x0033, struct.pack("!HH", group, key_len) + b"\x24" * key_len)
        rnd = b"\x22" * 32
    body = struct.pack("!H", 0x0303) + rnd + b"\x20" + b"\x33" * 32 + struct.pack("!HB", cipher, 0)
    body += struct.pack("!H", len(exts)) + exts
    return b"\x02" + len(body).to_bytes(3, "big") + body


def records(hs: bytes, n: int = 1) -> bytes:
    step = -(-len(hs) // n)
    return b"".join(
        struct.pack("!BHH", 0x16, 0x0301, len(hs[i : i + step])) + hs[i : i + step]
        for i in range(0, len(hs), step)
    )


# OpenSSL 3.5+ default offer (TLS 1.2 + 1.3), as in OPENSSL_DEFAULT_CH
OPENSSL_CIPHERS = (
    0x1302, 0x1303, 0x1301, 0xC02C, 0xC030, 0x009F, 0xCCA9, 0xCCA8, 0xCCAA, 0xC02B, 0xC02F,
    0x009E, 0xC024, 0xC028, 0x006B, 0xC023, 0xC027, 0x0067, 0xC00A, 0xC014, 0x0039, 0xC009,
    0xC013, 0x0033, 0x009D, 0x009C, 0x003D, 0x003C, 0x0035, 0x002F, 0x00FF,
)
OPENSSL_GROUPS = (0x11EC, 0x001D, 0x0017, 0x001E, 0x0018, 0x0019, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104)
# OpenSSL 3.0..3.4 default: no hybrid group
OPENSSL30_GROUPS = (0x001D, 0x0017, 0x001E, 0x0019, 0x0018, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104)

SERVER_NAME = ext(0x0000, struct.pack("!HBH", 12, 0, 9) + b"v.example")
SIG_ALGS = ext(0x000D, struct.pack("!H", 16) + u16list((0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601)))
ALPN = ext(0x0010, struct.pack("!H", 12) + b"\x02h2\x08http/1.1")
# Chrome-style GREASE ECH: outer type 0, HPKE suite (HKDF-SHA256, AES-128-GCM), config id,
# 32-byte enc, 144-byte payload (RFC 9849 §6.2)
GREASE_ECH = (0xFE0D, b"\x00\x00\x01\x00\x01\x7f" + struct.pack("!H", 32) + b"\x5c" * 32 + struct.pack("!H", 144) + b"\x6d" * 144)
CHROME_CIPHERS = (0x5A5A, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035)


def chrome_like(ech: bool = True) -> bytes:
    pre = [
        (0x8A8A, b""),  # GREASE extension
        (0x0000, SERVER_NAME[4:]),
        (0x0017, b""),  # extended_master_secret
        (0xFF01, b"\x00"),  # renegotiation_info
        (0x000B, b"\x01\x00"),  # ec_point_formats
        (0x0023, b""),  # session_ticket
        (0x0010, ALPN[4:]),
        (0x0005, b"\x01\x00\x00\x00\x00"),  # status_request
        (0x000D, SIG_ALGS[4:]),
        (0x0012, b""),  # signed_certificate_timestamp
        (0x002D, b"\x01\x01"),  # psk_key_exchange_modes
        (0x001B, b"\x02\x00\x02"),  # compress_certificate (brotli)
    ]
    extra = [(0x44CD, b"\x00\x03\x02h2")]  # application_settings
    if ech:
        extra.append(GREASE_ECH)
    extra.append((0x1A1A, b"\x00"))  # trailing GREASE extension
    return client_hello(
        versions=(0x3A3A, 0x0304, 0x0303),
        ciphers=CHROME_CIPHERS,
        groups=(0x4A4A, 0x11EC, 0x001D, 0x0017, 0x0018),
        shares=((0x4A4A, 1), (0x11EC, 1216), (0x001D, 32)),
        pre_exts=pre,
        extra_exts=extra,
        sid=b"\x5e" * 32,
    )


def openssl_like(groups: Sequence[int] = OPENSSL_GROUPS, shares=((0x11EC, 1216), (0x001D, 32))) -> bytes:
    return client_hello(
        versions=(0x0304, 0x0303), ciphers=OPENSSL_CIPHERS, groups=groups, shares=shares,
        pre_exts=[(0x0000, SERVER_NAME[4:]), (0x000B, b"\x03\x00\x01\x02"), (0x0023, b""), (0x0016, b""), (0x0017, b""), (0x000D, SIG_ALGS[4:])],
        extra_exts=[(0x002D, b"\x01\x01")],
        sid=b"\x5e" * 32,
    )


def ike(exch: int, payloads: Sequence[Tuple[int, bytes]], flags: int = 0x08, next_override: Dict[int, int] = None) -> bytes:
    body = b""
    for idx, (ptype, pdata) in enumerate(payloads):
        nxt = payloads[idx + 1][0] if idx + 1 < len(payloads) else 0
        if next_override and idx in next_override:
            nxt = next_override[idx]
        body += struct.pack("!BBH", nxt, 0, 4 + len(pdata)) + pdata
    first = payloads[0][0] if payloads else 0
    return struct.pack("!8s8sBBBBII", b"\x01" * 8, b"\x02" * 8, first, 0x20, exch, flags, 1, 28 + len(body)) + body


def notify(ntype: int, data: bytes = b"") -> Tuple[int, bytes]:
    return (41, struct.pack("!BBH", 0, 0, ntype) + data)


def sa(transforms: Sequence[Tuple[int, int]]) -> Tuple[int, bytes]:
    tr = b""
    for idx, (ttype, tid) in enumerate(transforms):
        more = 3 if idx < len(transforms) - 1 else 0
        tr += struct.pack("!BBHBBH", more, 0, 8, ttype, 0, tid)
    return (33, struct.pack("!BBHBBBB", 0, 0, 8 + len(tr), 1, 1, 0, len(transforms)) + tr)


KE20 = (34, struct.pack("!HH", 20, 0) + b"\x33" * 96)
USE_PPK = notify(16435)
NONCE = (40, b"\x44" * 32)
SK = (46, b"\xaa" * 48)
BASE_TRANSFORMS = [(1, 20), (2, 7), (4, 20)]  # ENCR_AES_GCM_16, PRF_HMAC_SHA2_384, ECP-384


def sa_init(transforms=BASE_TRANSFORMS) -> bytes:
    return ike(34, [sa(transforms), KE20, NONCE, USE_PPK])


def skf(num: int, total: int, nxt: int) -> bytes:
    return ike(35, [(53, struct.pack("!HH", num, total) + b"\xbb" * 40)], next_override={0: nxt})


# (name, kind, bytes, python_action, python_reason, rust_reason)
Vector = Tuple[str, str, bytes, str, str, str]


def build_vectors() -> List[Vector]:
    allow = ("ALLOW", "-", "None")
    v: List[Vector] = []

    def add(name: str, kind: str, data: bytes, exp: Tuple[str, str, str]) -> None:
        v.append((name, kind, data) + exp)

    # --- W1/W2: real-shaped clients offering X25519MLKEM768 must be allowed -------------------
    add("openssl36_default_captured", "tls", OPENSSL_DEFAULT_CH, allow)
    add("openssl36_tls13_captured", "tls", OPENSSL_TLS13_CH, allow)
    add("openssl_default_synthetic", "tls", records(openssl_like()), allow)
    add("openssl_default_synthetic_2_records", "tls", records(openssl_like(), 2), allow)
    add("chrome_like_grease_ech", "tls", records(chrome_like()), allow)
    add("chrome_like_no_ech", "tls", records(chrome_like(ech=False)), allow)
    # Explicit lab options keep their meaning
    add("openssl36_default_strict_ciphers", "tls_strict_ciphers", OPENSSL_DEFAULT_CH,
        ("DROP", "STRICT_LEGACY_CIPHER_SUITE_OFFERED", "StrictLegacyCipherOffered"))
    add("openssl36_default_strict_groups", "tls_strict_groups", OPENSSL_DEFAULT_CH,
        ("DROP", "PP26_4956_STRICT_DISALLOWED_CLIENT_GROUP", "DisallowedGroupOrMissingAllowlist"))
    add("chrome_like_strict_groups", "tls_strict_groups", records(chrome_like()),
        ("DROP", "PP26_4956_STRICT_DISALLOWED_CLIENT_GROUP", "DisallowedGroupOrMissingAllowlist"))
    add("chrome_like_block_ech", "tls_block_ech", records(chrome_like()),
        ("DROP", "ENCRYPTED_CLIENT_HELLO_BYPASS", "EncryptedClientHelloBypass"))
    # Clients without any hybrid group (OpenSSL 3.0..3.4): no allowlisted option under hybrid policy
    add("openssl30_no_hybrid", "tls", records(openssl_like(OPENSSL30_GROUPS, ((0x001D, 32),))),
        ("DROP", "PP26_4956_NO_ALLOWLISTED_GROUP", "DisallowedGroupOrMissingAllowlist"))
    add("openssl30_no_hybrid_interim", "tls_interim", records(openssl_like(OPENSSL30_GROUPS, ((0x001D, 32),))), allow)
    add("key_share_needs_hrr", "tls", records(client_hello(groups=(0x001D, 0x11EC), shares=((0x001D, 32),))), allow)
    add("early_data_0rtt", "tls", records(client_hello(extra_exts=[(0x002A, b"")])),
        ("DROP", "FORBIDDEN_EARLY_DATA_0RTT", "ForbiddenEarlyData0Rtt"))

    # --- W6: structural checks -----------------------------------------------------------------
    add("x25519mlkem768_share_32_bytes", "tls", records(client_hello(shares=((0x11EC, 32),))),
        ("DROP", "INVALID_KEY_SHARE_LENGTH", "MalformedKeyShare"))
    add("p384_share_wrong_length", "tls_interim", records(client_hello(groups=(0x0018,), shares=((0x0018, 65),))),
        ("DROP", "INVALID_KEY_SHARE_LENGTH", "MalformedKeyShare"))
    add("key_share_not_in_supported_groups", "tls", records(client_hello(groups=(0x0018, 0x11ED), shares=((0x11EC, 1216),))),
        ("DROP", "KEY_SHARE_GROUP_NOT_IN_SUPPORTED_GROUPS", "KeyShareNotInSupportedGroups"))
    add("session_id_33_bytes", "tls", records(client_hello(sid=b"\x01" * 33)),
        ("DROP", "MALFORMED_SESSION_ID_LENGTH", "MalformedPacket"))
    add("session_id_255_bytes", "tls", records(client_hello(sid=b"\x01" * 255)),
        ("DROP", "MALFORMED_SESSION_ID_LENGTH", "MalformedPacket"))
    add("seventeen_key_shares", "tls", records(client_hello(groups=(0x001D, 0x11EC), shares=((0x001D, 32),) * 17)),
        ("DROP", "EXCESSIVE_KEY_SHARES", "MalformedPacket"))

    # --- W1: the server's selection decides -----------------------------------------------------
    add("sh_x25519mlkem768", "tls", records(server_hello(0x11EC, 1120)), allow)
    add("sh_secp384r1mlkem1024", "tls", records(server_hello(0x11ED, 1665)), allow)
    add("sh_mlkem1024", "tls", records(server_hello(0x0202, 1568)), allow)
    add("sh_x25519mlkem768_bad_length", "tls", records(server_hello(0x11EC, 32)),
        ("DROP", "INVALID_KEY_SHARE_LENGTH", "MalformedKeyShare"))
    add("sh_x25519", "tls", records(server_hello(0x001D, 32)),
        ("DROP", "PP26_4956_DISALLOWED_SERVER_GROUP", "DisallowedGroupOrMissingAllowlist"))
    add("sh_ffdhe2048", "tls_interim", records(server_hello(0x0100, 256)),
        ("DROP", "PP26_4956_DISALLOWED_SERVER_GROUP", "DisallowedGroupOrMissingAllowlist"))
    add("sh_p384_interim", "tls_interim", records(server_hello(0x0018, 97)), allow)
    add("sh_tls12_dhe_suite", "tls", records(server_hello(0x11EC, 1120, cipher=0x009E)),
        ("DROP", "FORBIDDEN_TLS_CIPHER_SUITE", "ForbiddenCipherSuite"))
    add("hrr_x25519mlkem768", "tls", records(server_hello(0x11EC, 0, hrr=True)), allow)
    add("hrr_ffdhe2048", "tls", records(server_hello(0x0100, 0, hrr=True)),
        ("DROP", "PP26_4956_DISALLOWED_SERVER_GROUP", "DisallowedGroupOrMissingAllowlist"))

    # --- W5: IKEv2 ------------------------------------------------------------------------------
    add("ike_sa_init_ok", "ike", sa_init(), allow)
    add("ike_sa_init_missing_use_ppk", "ike", ike(34, [sa(BASE_TRANSFORMS), KE20, NONCE]),
        ("DROP", "RFC8784_MISSING_USE_PPK_NOTIFY", "MissingRfc8784Ppk"))
    add("ike_auth_sk", "ike", ike(35, [SK]), allow)
    add("ike_create_child_sa_36", "ike", ike(36, [SK]), allow)
    add("ike_informational_37", "ike", ike(37, [SK]), allow)
    add("ike_intermediate_43", "ike", ike(43, [SK]), allow)
    add("ike_followup_ke_44", "ike", ike(44, [SK]), allow)
    add("ike_informational_cleartext_notify_before_sk", "ike", ike(37, [notify(16435), SK]),
        ("DROP", "ENCRYPTED_EXCHANGE_MUST_BE_SOLE_SK_PAYLOAD", "MalformedPacket"))
    add("ike_create_child_sa_cleartext", "ike", ike(36, [sa(BASE_TRANSFORMS), KE20, NONCE]),
        ("DROP", "ENCRYPTED_EXCHANGE_MUST_BE_SOLE_SK_PAYLOAD", "MalformedPacket"))
    add("ike_unknown_exchange_38", "ike", ike(38, [SK]),
        ("DROP", "UNSUPPORTED_IKE_EXCHANGE", "UnsupportedIkeExchange"))
    add("ike_auth_skf_1_of_2", "ike", skf(1, 2, 35), allow)
    add("ike_auth_skf_2_of_2", "ike", skf(2, 2, 0), allow)
    add("ike_auth_skf_2_of_2_nonzero_next", "ike", skf(2, 2, 35),
        ("DROP", "MALFORMED_SKF_FRAGMENT", "MalformedPacket"))
    add("ike_auth_skf_3_of_2", "ike", skf(3, 2, 0), ("DROP", "MALFORMED_SKF_FRAGMENT", "MalformedPacket"))
    add("ike_auth_skf_number_0", "ike", skf(0, 2, 35), ("DROP", "MALFORMED_SKF_FRAGMENT", "MalformedPacket"))
    add("ike_sa_init_with_skf", "ike", ike(34, [(53, struct.pack("!HH", 1, 1) + b"\xbb" * 40)]),
        ("DROP", "UNEXPECTED_SK_IN_SA_INIT", "MalformedPacket"))
    add("ike_resp_invalid_ke_group20", "ike", ike(34, [notify(17, struct.pack("!H", 20))], flags=0x20), allow)
    add("ike_resp_invalid_ke_group14", "ike", ike(34, [notify(17, struct.pack("!H", 14))], flags=0x20),
        ("DROP", "PP26_4956_DISALLOWED_DH_GROUP", "ForbiddenIkeDhGroup"))
    add("ike_resp_invalid_ke_bad_length", "ike", ike(34, [notify(17, b"\x00")], flags=0x20),
        ("DROP", "MALFORMED_INVALID_KE_PAYLOAD_NOTIFY", "MalformedPacket"))
    add("ike_req_invalid_ke_without_response_flag", "ike", ike(34, [notify(17, struct.pack("!H", 20))], flags=0x08),
        ("DROP", "MISSING_SA_OR_KE_PAYLOAD", "MalformedPacket"))
    add("ike_resp_cookie", "ike", ike(34, [notify(16390, b"\xc0" * 16)], flags=0x20), allow)
    add("ike_resp_cookie_65_bytes", "ike", ike(34, [notify(16390, b"\xc0" * 65)], flags=0x20),
        ("DROP", "MALFORMED_COOKIE_NOTIFY", "MalformedPacket"))
    add("ike_resp_cookie_with_nonce", "ike", ike(34, [notify(16390, b"\xc0" * 16), NONCE], flags=0x20),
        ("DROP", "MISSING_SA_OR_KE_PAYLOAD", "MalformedPacket"))
    add("ike_req_with_cookie_retry", "ike", ike(34, [notify(16390, b"\xc0" * 16), sa(BASE_TRANSFORMS), KE20, NONCE, USE_PPK]), allow)
    add("ike_addke1_modp2048", "ike", sa_init(BASE_TRANSFORMS + [(6, 14)]),
        ("DROP", "PP26_4956_DISALLOWED_ADDKE_TRANSFORM", "ForbiddenIkeAddKe"))
    add("ike_addke1_mlkem512", "ike", sa_init(BASE_TRANSFORMS + [(6, 35)]),
        ("DROP", "PP26_4956_DISALLOWED_ADDKE_TRANSFORM", "ForbiddenIkeAddKe"))
    add("ike_addke1_mlkem768", "ike", sa_init(BASE_TRANSFORMS + [(6, 36)]), allow)
    add("ike_addke1_mlkem1024_addke2_none", "ike", sa_init(BASE_TRANSFORMS + [(6, 37), (7, 0)]), allow)
    add("ike_addke7_ecp384", "ike", sa_init(BASE_TRANSFORMS + [(12, 20)]),
        ("DROP", "PP26_4956_DISALLOWED_ADDKE_TRANSFORM", "ForbiddenIkeAddKe"))
    add("ike_plain_with_non_esp_marker", "ike", b"\x00\x00\x00\x00" + sa_init(),
        ("DROP", "NOT_IKEV2_VERSION", "MalformedPacket"))
    add("udp4500_marker_sa_init", "ike_encap", b"\x00\x00\x00\x00" + sa_init(), allow)
    add("udp4500_marker_informational", "ike_encap", b"\x00\x00\x00\x00" + ike(37, [SK]), allow)
    add("udp4500_marker_bad_group", "ike_encap", b"\x00\x00\x00\x00" + sa_init([(1, 20), (2, 7), (4, 14)]),
        ("DROP", "PP26_4956_ACTION2_FORBIDDEN_DH_GROUP", "ForbiddenIkeDhGroup"))
    add("udp4500_esp", "ike_encap", struct.pack("!II", 0x1234, 7) + b"\xee" * 40,
        ("DROP", "ESP_IN_UDP_NOT_RELAYED", "EspInUdpNotRelayed"))
    add("udp4500_keepalive", "ike_encap", b"\xff", ("DROP", "NAT_KEEPALIVE", "NatKeepalive"))
    return v


def run_python(kind: str, data: bytes) -> dict:
    tls: Dict[str, Callable[[bytes], dict]] = {
        "tls": lambda d: inspect_tls_handshake_pp26_4956(d),
        "tls_interim": lambda d: inspect_tls_handshake_pp26_4956(d, require_hybrid_pqc=False),
        "tls_strict_groups": lambda d: inspect_tls_handshake_pp26_4956(d, strict_client_groups=True),
        "tls_strict_ciphers": lambda d: inspect_tls_handshake_pp26_4956(d, strict_client_ciphers=True),
        "tls_block_ech": lambda d: inspect_tls_handshake_pp26_4956(d, allow_ech=False),
        "ike": lambda d: inspect_ikev2_pp26_4956(d),
        "ike_encap": lambda d: inspect_ikev2_udp_encap_pp26_4956(d),
    }
    return tls[kind](data)


def render_vectors(vectors: List[Vector]) -> str:
    lines = [
        "# Generated by tests/test_validation_wire_vectors.py --write; do not edit by hand.",
        "# name kind python_action python_reason rust_reason hex",
    ]
    for name, kind, data, act, py_reason, rs_reason in vectors:
        lines.append(f"{name} {kind} {act} {py_reason} {rs_reason} {data.hex()}")
    return "\n".join(lines) + "\n"


class TestWireVectorsPythonRustParity(unittest.TestCase):
    """W1, W2, W5, W6: the same wire vectors give the same verdicts in Python and Rust."""

    def test_python_verdicts_match_expected(self) -> None:
        for name, kind, data, act, py_reason, _rs in build_vectors():
            with self.subTest(vector=name):
                res = run_python(kind, data)
                self.assertEqual(res["action"], act, f"{name}: {res}")
                if act == "DROP":
                    self.assertEqual(res["reason"], py_reason, f"{name}: {res}")

    def test_committed_vector_file_is_current(self) -> None:
        self.assertTrue(VECTORS_PATH.is_file(), "run: python3 tests/test_validation_wire_vectors.py --write")
        self.assertEqual(VECTORS_PATH.read_text(encoding="utf-8"), render_vectors(build_vectors()))

    def test_captured_clients_are_real_openssl_shape(self) -> None:
        # The captured default ClientHello really offers DHE + static RSA suites and ffdhe2048,
        # which the old policy dropped although X25519MLKEM768 was offered.
        res = inspect_tls_handshake_pp26_4956(OPENSSL_DEFAULT_CH)
        obs = res["observations"]
        self.assertIn("0x9e", obs["dhe_cipher_suites_offered"])
        self.assertIn("0x2f", obs["legacy_cipher_suites_offered"])
        self.assertEqual(obs["legacy_groups_offered"], ["ffdhe2048"])
        self.assertTrue(res["hybrid_pqc_offered"])
        self.assertEqual(inspect_tls_handshake_pp26_4956(OPENSSL_TLS13_CH)["observations"]["legacy_groups_offered"], ["ffdhe2048"])
        chrome = inspect_tls_handshake_pp26_4956(records(chrome_like()))
        self.assertTrue(chrome["observations"]["ech_present"])


if __name__ == "__main__":
    if "--write" in sys.argv:
        VECTORS_PATH.parent.mkdir(parents=True, exist_ok=True)
        VECTORS_PATH.write_text(render_vectors(build_vectors()), encoding="utf-8")
        print(f"wrote {VECTORS_PATH}")
    else:
        unittest.main()
