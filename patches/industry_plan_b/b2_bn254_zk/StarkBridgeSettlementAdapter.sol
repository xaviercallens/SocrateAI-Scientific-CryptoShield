// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title Plan B [P0.2] — Hash-Based STARK / FRI Bridge Verifier Adapter (Zero Pairing Exposure)
/// @notice Drop-in settlement adapter migrating bridges onto hash-based STARK/FRI verifiers
///         (SP1 / Plonky3 / RISC0) with domain-separated deterministic nullifier binding.
interface IHashStarkVerifier {
    /// @notice Must return `true` strictly for valid proofs (and revert or return `false` otherwise).
    function verifyProof(
        bytes32 programVKey,
        bytes calldata publicValues,
        bytes calldata proofBytes
    ) external view returns (bool);
}

contract StarkBridgeSettlementAdapter {
    address public immutable governance;
    IHashStarkVerifier public immutable starkVerifier;
    bytes32 public immutable allowedProgramVKey;
    bool public paused;
    mapping(bytes32 => bool) public consumedNullifiers;

    error Unauthorized();
    error ContractPaused();
    error InvalidVerifierContract();
    error ProofVerificationFailed();
    error NullifierAlreadyConsumed();

    event PauseStateChanged(bool paused, address indexed caller);
    event StarkSettlementVerified(bytes32 indexed nullifier, bytes32 indexed programVKey, address indexed caller);

    constructor(address _governance, address _starkVerifier, bytes32 _allowedProgramVKey) {
        require(
            _governance != address(0)
                && _governance != address(this)
                && _starkVerifier != address(0)
                && _allowedProgramVKey != bytes32(0),
            "INVALID_CONSTRUCTOR_ARG"
        );
        if (_starkVerifier.code.length == 0) revert InvalidVerifierContract();
        governance = _governance;
        starkVerifier = IHashStarkVerifier(_starkVerifier);
        allowedProgramVKey = _allowedProgramVKey;
    }

    function setPaused(bool _paused) external {
        if (msg.sender != governance) revert Unauthorized();
        paused = _paused;
        emit PauseStateChanged(_paused, msg.sender);
    }

    /// @notice Verify a hash-based STARK proof and consume its domain-bound deterministic nullifier.
    /// @dev Binds nullifier to (chainid, contract, programVKey, publicValues) so valid proofs
    ///      cannot be replayed under alternate caller-supplied nullifiers or front-run griefed.
    function settleWithStarkProof(
        bytes calldata publicValues,
        bytes calldata proofBytes
    ) external returns (bytes32 nullifier) {
        if (paused) revert ContractPaused();
        require(publicValues.length > 0 && proofBytes.length > 0, "EMPTY_INPUT");
        nullifier = keccak256(abi.encode(block.chainid, address(this), allowedProgramVKey, publicValues));
        if (consumedNullifiers[nullifier]) revert NullifierAlreadyConsumed();
        consumedNullifiers[nullifier] = true;
        bool ok = starkVerifier.verifyProof(allowedProgramVKey, publicValues, proofBytes);
        if (!ok) revert ProofVerificationFailed();
        emit StarkSettlementVerified(nullifier, allowedProgramVKey, msg.sender);
    }
}
