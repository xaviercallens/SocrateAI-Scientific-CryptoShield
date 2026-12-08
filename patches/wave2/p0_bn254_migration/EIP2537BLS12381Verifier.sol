// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title EIP2537BLS12381Verifier — Hardened Ethereum Pectra BLS12-381 Precompile Wrapper [Wave 2]
/// @notice Drop-in replacement for legacy BN254 (0x06/0x07/0x08) pairing verification, upgrading
///         classical STNFS security from 2^95.4 (BN254) to 2^120.4 (BLS12-381, Botrel ePrint 2026/2831).
/// @dev Enforces strict bounds-checked pre-call input length & Fp canonical encoding checks
///      (top 16 bytes zero, strictly < BLS12_P) BEFORE staticcall so malformed calldata cannot burn
///      forwarded gas, verifies exact returndatasize, and exposes both G1 and G2 subgroup checks
///      via BLS12_G1MSM (0x0c) / BLS12_G2MSM (0x0e) (since 0x0b/0x0d omit subgroup checks).
contract EIP2537BLS12381Verifier {
    address public constant BLS12_G1ADD = address(0x0b);
    address public constant BLS12_G1MSM = address(0x0c);
    address public constant BLS12_G2ADD = address(0x0d);
    address public constant BLS12_G2MSM = address(0x0e);
    address public constant BLS12_PAIRING_CHECK = address(0x0f);
    address public constant BLS12_MAP_FP_TO_G1 = address(0x10);
    address public constant BLS12_MAP_FP2_TO_G2 = address(0x11);

    // BLS12-381 base field modulus p (381 bits, split into big-endian 64-byte padded Fp limbs):
    // hi256 (bytes 0..31): top 16 bytes MUST be zero, lower 16 bytes = 0x1a0111ea397fe69a4b1ba7b6434bacd7
    // lo256 (bytes 32..63): 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
    uint256 internal constant BLS12_P_HI = 0x000000000000000000000000000000001a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 internal constant BLS12_P_LO = 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;

    error InvalidInputLength();
    error InvalidFpEncoding();
    error PrecompileCallFailed(address precompile);
    error UnexpectedReturnSize(uint256 expected, uint256 actual);

    /// @notice Validate that a 64-byte big-endian Fp limb is in-bounds, has top 16 bytes zero, and is < p.
    function _validateFpAt(bytes calldata data, uint256 offset) internal pure {
        if (offset + 64 > data.length) revert InvalidInputLength();
        uint256 hi;
        uint256 lo;
        assembly {
            hi := calldataload(add(data.offset, offset))
            lo := calldataload(add(data.offset, add(offset, 32)))
        }
        if ((hi >> 128) != 0) revert InvalidFpEncoding();
        if (hi > BLS12_P_HI || (hi == BLS12_P_HI && lo >= BLS12_P_LO)) revert InvalidFpEncoding();
    }

    /// @notice Validate a 128-byte G1 point encoding (two canonical Fp limbs).
    function _validateG1At(bytes calldata data, uint256 offset) internal pure {
        _validateFpAt(data, offset);
        _validateFpAt(data, offset + 64);
    }

    /// @notice Validate a 256-byte G2 point encoding (four canonical Fp limbs).
    function _validateG2At(bytes calldata data, uint256 offset) internal pure {
        _validateFpAt(data, offset);
        _validateFpAt(data, offset + 64);
        _validateFpAt(data, offset + 128);
        _validateFpAt(data, offset + 192);
    }

    /// @notice Verify that a 128-byte G1 point lies in the prime-order-q subgroup via BLS12_G1MSM (k=1, s=1).
    /// @dev Required before trusting external G1 points fed into BLS12_G1ADD (0x0b), which omits subgroup checks.
    ///      Note: per EIP-2537, the 128-byte all-zero infinity point is valid; callers requiring non-identity must check separately.
    function verifyG1Subgroup(bytes calldata g1Point) public view returns (bytes memory result) {
        if (g1Point.length != 128) revert InvalidInputLength();
        _validateG1At(g1Point, 0);
        bytes memory msmInput = abi.encodePacked(g1Point, uint256(1));
        (bool ok, bytes memory ret) = BLS12_G1MSM.staticcall(msmInput);
        if (!ok) revert PrecompileCallFailed(BLS12_G1MSM);
        if (ret.length != 128) revert UnexpectedReturnSize(128, ret.length);
        return ret;
    }

    /// @notice Verify that a 256-byte G2 point lies in the prime-order-q subgroup via BLS12_G2MSM (k=1, s=1).
    /// @dev Required before trusting external G2 points fed into BLS12_G2ADD (0x0d), which omits subgroup checks.
    ///      Note: per EIP-2537, the 256-byte all-zero infinity point is valid; callers requiring non-identity must check separately.
    function verifyG2Subgroup(bytes calldata g2Point) public view returns (bytes memory result) {
        if (g2Point.length != 256) revert InvalidInputLength();
        _validateG2At(g2Point, 0);
        bytes memory msmInput = abi.encodePacked(g2Point, uint256(1));
        (bool ok, bytes memory ret) = BLS12_G2MSM.staticcall(msmInput);
        if (!ok) revert PrecompileCallFailed(BLS12_G2MSM);
        if (ret.length != 256) revert UnexpectedReturnSize(256, ret.length);
        return ret;
    }

    /// @notice Perform BLS12-381 G1 multi-scalar multiplication (160*k bytes, k >= 1).
    /// @dev EIP-2537 BLS12_G1MSM enforces on-curve AND prime-order-q subgroup checks for every G1 input.
    function g1Msm(bytes calldata input) external view returns (bytes memory result) {
        if (input.length == 0 || input.length % 160 != 0) revert InvalidInputLength();
        uint256 k = input.length / 160;
        for (uint256 i = 0; i < k; i++) {
            _validateG1At(input, i * 160);
        }
        (bool ok, bytes memory ret) = BLS12_G1MSM.staticcall(input);
        if (!ok) revert PrecompileCallFailed(BLS12_G1MSM);
        if (ret.length != 128) revert UnexpectedReturnSize(128, ret.length);
        return ret;
    }

    /// @notice Perform BLS12-381 multi-pairing check e(P1, Q1) * ... * e(Pk, Qk) == 1 (384*k bytes, k >= 1).
    /// @dev EIP-2537 BLS12_PAIRING_CHECK enforces on-curve AND prime-order-q subgroup checks on all pairs.
    function pairingCheck(bytes calldata input) external view returns (bool valid) {
        if (input.length == 0 || input.length % 384 != 0) revert InvalidInputLength();
        uint256 k = input.length / 384;
        for (uint256 i = 0; i < k; i++) {
            uint256 base = i * 384;
            _validateG1At(input, base);
            _validateG2At(input, base + 128);
        }
        (bool ok, bytes memory ret) = BLS12_PAIRING_CHECK.staticcall(input);
        if (!ok) revert PrecompileCallFailed(BLS12_PAIRING_CHECK);
        if (ret.length != 32) revert UnexpectedReturnSize(32, ret.length);
        uint256 flag = abi.decode(ret, (uint256));
        if (flag > 1) revert PrecompileCallFailed(BLS12_PAIRING_CHECK);
        return flag == 1;
    }
}
