// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Plan B [P0.2 / Wave B2.2] — Hardened Ethereum Pectra EIP-2537 BLS12-381 Groth16 Verifier
/// @notice Uses live EIP-2537 precompiles (`0x0b` G1ADD, `0x0c` G1MSM, `0x0f` PAIRING_CHECK) for +25 bits STNFS
///         security margin (120.4b vs legacy 95.4b, Botrel ePrint 2026/2831).
///         - Constructor-pins the Groth16 Verifying Key (`vkAlpha`, `vkBeta`, `vkGamma`, `vkDelta`, `ic[]`),
///           rejecting all-zero/identity VK elements and validating canonical Fp (< p) bounds at deployment.
///         - Enforces canonical Fp (< p) and Fr (< r) bounds on proofs & public inputs, rejects identity proof points,
///           and relies on EIP-2537 `0x0c` (G1MSM) & `0x0f` (PAIRING_CHECK) for G1/G2 subgroup membership checks.
///         - Keeps subgroup-unchecked `0x0b` (G1ADD) strictly `internal` on already-validated VK/MSM points.
/// @dev Interim classical bridge ONLY — pair with a hash-based STARK/FRI permanent exit (StarkBridgeSettlementAdapter.sol).
///      EIP-2537 Fp2 ordering: `x = c0 || c1` (real component FIRST, imaginary SECOND — opposite to legacy EIP-197).
contract EIP2537BLS12381Groth16Verifier {
    // EIP-2537 Pectra precompile addresses
    address internal constant BLS12_G1ADD = address(0x0b);
    address internal constant BLS12_G1MSM = address(0x0c);
    address internal constant BLS12_PAIRING_CHECK = address(0x0f);

    // Canonical BLS12-381 base field modulus p (381-bit, EIP-2537 64-byte big-endian (hi, lo)):
    // p = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
    uint256 internal constant BLS12_381_P_HI = 0x000000000000000000000000000000001a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 internal constant BLS12_381_P_LO = 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;

    // Canonical BLS12-381 prime subgroup order r (255-bit)
    uint256 internal constant BLS12_381_R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    struct Fp {
        bytes32 hi; // Upper 16 bytes MUST be zero per EIP-2537 canonical 64-byte encoding
        bytes32 lo;
    }

    struct G1Point {
        Fp x;
        Fp y;
    }

    /// @dev EIP-2537 Fp2 encoding: `c0` (real part) BEFORE `c1` (imaginary part).
    struct G2Point {
        Fp xC0;
        Fp xC1;
        Fp yC0;
        Fp yC1;
    }

    // Constructor-pinned immutable/storage Groth16 Verifying Key (never caller-supplied at verify time)
    G1Point internal vkAlpha;
    G2Point internal vkBeta;
    G2Point internal vkGamma;
    G2Point internal vkDelta;
    G1Point[] internal ic;

    error NonCanonicalFpElement();
    error IdentityPointForbidden();
    error ScalarOutOfField();
    error InvalidInputCount();
    error InvalidVerifyingKey();
    error PrecompileCallFailed(address precompile);

    constructor(
        G1Point memory _vkAlpha,
        G2Point memory _vkBeta,
        G2Point memory _vkGamma,
        G2Point memory _vkDelta,
        G1Point[] memory _ic
    ) {
        if (_ic.length == 0) revert InvalidVerifyingKey();
        _checkNonZeroG1(_vkAlpha);
        _checkNonZeroG2(_vkBeta);
        _checkNonZeroG2(_vkGamma);
        _checkNonZeroG2(_vkDelta);
        vkAlpha = _vkAlpha;
        vkBeta = _vkBeta;
        vkGamma = _vkGamma;
        vkDelta = _vkDelta;
        for (uint256 i = 0; i < _ic.length; ++i) {
            _checkNonZeroG1(_ic[i]);
            ic.push(_ic[i]);
        }
    }

    function icLength() external view returns (uint256) {
        return ic.length;
    }

    function _isZeroFp(Fp memory el) internal pure returns (bool) {
        return el.hi == bytes32(0) && el.lo == bytes32(0);
    }

    function _checkFp(Fp memory el) internal pure {
        uint256 hi = uint256(el.hi);
        uint256 lo = uint256(el.lo);
        if ((hi >> 128) != 0) revert NonCanonicalFpElement();
        if (hi > BLS12_381_P_HI || (hi == BLS12_381_P_HI && lo >= BLS12_381_P_LO)) {
            revert NonCanonicalFpElement();
        }
    }

    function _checkG1(G1Point memory pt) internal pure {
        _checkFp(pt.x);
        _checkFp(pt.y);
    }

    function _checkNonZeroG1(G1Point memory pt) internal pure {
        _checkG1(pt);
        if (_isZeroFp(pt.x) && _isZeroFp(pt.y)) revert IdentityPointForbidden();
    }

    function _checkNonZeroG2(G2Point memory pt) internal pure {
        _checkFp(pt.xC0);
        _checkFp(pt.xC1);
        _checkFp(pt.yC0);
        _checkFp(pt.yC1);
        if (_isZeroFp(pt.xC0) && _isZeroFp(pt.xC1) && _isZeroFp(pt.yC0) && _isZeroFp(pt.yC1)) {
            revert IdentityPointForbidden();
        }
    }

    function _negateG1(G1Point memory pt) internal pure returns (G1Point memory out) {
        _checkG1(pt);
        out.x = pt.x;
        uint256 yHi = uint256(pt.y.hi);
        uint256 yLo = uint256(pt.y.lo);
        if (yHi == 0 && yLo == 0) {
            return out;
        }
        uint256 resLo;
        uint256 borrow;
        unchecked {
            if (BLS12_381_P_LO >= yLo) {
                resLo = BLS12_381_P_LO - yLo;
                borrow = 0;
            } else {
                resLo = type(uint256).max - yLo + BLS12_381_P_LO + 1;
                borrow = 1;
            }
            uint256 resHi = BLS12_381_P_HI - yHi - borrow;
            out.y = Fp(bytes32(resHi), bytes32(resLo));
        }
    }

    /// @dev Write 128-byte EIP-2537 G1 point at `off` inside `buf` (<= 8 EVM stack slots; legacy solc DUP16-safe).
    function _writeG1(bytes memory buf, uint256 off, G1Point memory pt) internal pure {
        bytes32 xh = pt.x.hi;
        bytes32 xl = pt.x.lo;
        bytes32 yh = pt.y.hi;
        bytes32 yl = pt.y.lo;
        assembly {
            mstore(add(buf, off), xh)
            mstore(add(buf, add(off, 32)), xl)
            mstore(add(buf, add(off, 64)), yh)
            mstore(add(buf, add(off, 96)), yl)
        }
    }

    /// @dev Write 128-byte EIP-2537 Fp2 element (`c0 || c1`) at `off` inside `buf` (<= 8 EVM stack slots; DUP16-safe).
    function _writeFp2(bytes memory buf, uint256 off, Fp memory c0, Fp memory c1) internal pure {
        bytes32 c0h = c0.hi;
        bytes32 c0l = c0.lo;
        bytes32 c1h = c1.hi;
        bytes32 c1l = c1.lo;
        assembly {
            mstore(add(buf, off), c0h)
            mstore(add(buf, add(off, 32)), c0l)
            mstore(add(buf, add(off, 64)), c1h)
            mstore(add(buf, add(off, 96)), c1l)
        }
    }

    /// @dev Strictly internal: EIP-2537 G1ADD (`0x0b`) omits subgroup check; called only on pinned VK + `0x0c` G1MSM outputs.
    function _g1Add(G1Point memory a, G1Point memory b) internal view returns (G1Point memory out) {
        _checkG1(a);
        _checkG1(b);
        bytes memory input = new bytes(256);
        _writeG1(input, 32, a);
        _writeG1(input, 160, b);
        (bool ok, bytes memory ret) = BLS12_G1ADD.staticcall(input);
        if (!ok || ret.length != 128) revert PrecompileCallFailed(BLS12_G1ADD);
        (bytes32 xh, bytes32 xl, bytes32 yh, bytes32 yl) = abi.decode(ret, (bytes32, bytes32, bytes32, bytes32));
        out = G1Point(Fp(xh, xl), Fp(yh, yl));
    }

    /// @dev Compute EIP-2537 G1MSM (`0x0c`, enforces G1 subgroup check on every point) for public inputs.
    function _g1Msm(G1Point[] memory points, uint256[] calldata scalars) internal view returns (G1Point memory out) {
        uint256 k = points.length;
        if (k == 0 || k != scalars.length) revert InvalidInputCount();
        bytes memory input = new bytes(160 * k);
        for (uint256 i = 0; i < k; ++i) {
            _checkG1(points[i]);
            uint256 sc = scalars[i];
            if (sc >= BLS12_381_R) revert ScalarOutOfField();
            uint256 off = 32 + i * 160;
            _writeG1(input, off, points[i]);
            assembly {
                mstore(add(input, add(off, 128)), sc)
            }
        }
        (bool ok, bytes memory ret) = BLS12_G1MSM.staticcall(input);
        if (!ok || ret.length != 128) revert PrecompileCallFailed(BLS12_G1MSM);
        (bytes32 rxHi, bytes32 rxLo, bytes32 ryHi, bytes32 ryLo) = abi.decode(ret, (bytes32, bytes32, bytes32, bytes32));
        out = G1Point(Fp(rxHi, rxLo), Fp(ryHi, ryLo));
    }

    /// @dev Write one 384-byte `(G1, G2)` pair into a pre-allocated 1536-byte EIP-2537 `0x0f` payload (<= 6 stack slots; DUP16-safe).
    function _writePairingPair(bytes memory payload, uint256 pairIdx, G1Point memory g1, G2Point memory g2) internal pure {
        uint256 base = 32 + pairIdx * 384;
        _writeG1(payload, base, g1);
        _writeFp2(payload, base + 128, g2.xC0, g2.xC1);
        _writeFp2(payload, base + 256, g2.yC0, g2.yC1);
    }

    /// @notice Verify a Groth16 proof against the constructor-pinned Verifying Key using EIP-2537 (`0x0c` & `0x0f`).
    /// @dev Checks e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1 with G1/G2 subgroup verification.
    function verifyGroth16Proof(
        G1Point calldata proofA,
        G2Point calldata proofB,
        G1Point calldata proofC,
        uint256[] calldata publicInputs
    ) external view returns (bool valid) {
        uint256 nInputs = publicInputs.length;
        if (nInputs + 1 != ic.length) revert InvalidInputCount();

        G1Point memory pA = proofA;
        G2Point memory pB = proofB;
        G1Point memory pC = proofC;
        _checkNonZeroG1(pA);
        _checkNonZeroG2(pB);
        _checkNonZeroG1(pC);

        G1Point memory vkX = ic[0];
        if (nInputs > 0) {
            G1Point[] memory icTail = new G1Point[](nInputs);
            for (uint256 i = 0; i < nInputs; ++i) {
                icTail[i] = ic[i + 1];
            }
            G1Point memory msmAcc = _g1Msm(icTail, publicInputs);
            vkX = _g1Add(vkX, msmAcc);
        }

        bytes memory payload = new bytes(1536);
        _writePairingPair(payload, 0, _negateG1(pA), pB);
        _writePairingPair(payload, 1, vkAlpha, vkBeta);
        _writePairingPair(payload, 2, vkX, vkGamma);
        _writePairingPair(payload, 3, pC, vkDelta);

        (bool ok, bytes memory ret) = BLS12_PAIRING_CHECK.staticcall(payload);
        if (!ok || ret.length != 32) return false;
        return abi.decode(ret, (uint256)) == 1;
    }
}
