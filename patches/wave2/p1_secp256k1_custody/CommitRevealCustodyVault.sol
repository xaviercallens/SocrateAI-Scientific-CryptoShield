// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title CommitRevealCustodyVault — Standalone Contract-Only secp256k1 Hash-Commit Vault [Wave 2]
/// @notice Neutralizes mempool pubkey-exposure & rapid key-recovery front-running (arXiv:2603.28846)
///         by requiring M-of-N distinct guardian approval of a domain-separated keccak256 commitment
///         PLUS a mandatory reveal delay BEFORE (to, value, data, salt) ever touch the public mempool.
/// @dev SECURITY ARCHITECTURE:
///      1. Deploy ONLY as a standalone smart contract (e.g. holding Safe/ERC-4337 treasury funds) —
///         NEVER as an EIP-7702 delegation target (an EIP-7702 EOA retains its underlying secp256k1
///         master key and can re-delegate away from this vault).
///      2. Eliminates 1-of-N permanent treasury freeze:
///         - Each guardian holds a SINGLE-USE emergency pause token (`hasPausePrivilege`) consumed on
///           `emergencyPause()` and only re-armed by M-of-N governance (`approveRearmPause`).
///         - Cancelling a commitment requires `>= 2` distinct guardians (`approveCancelCommit`).
///      3. Supports M-of-N guardian key rotation (`approveRotateGuardian`) & removal (`approveRemoveGuardian`)
///         so guardians can rotate keys after on-chain exposure or evict a compromised key.
///      4. Uses 0 = unlocked / 1 = locked reentrancy guard so zero-initialized storage cannot brick.
contract CommitRevealCustodyVault {
    bytes32 public constant DOMAIN_TAG = keccak256("SOCRATEAI_COMMIT_REVEAL_VAULT_V2");
    bytes32 public constant GOV_ROTATE_TAG = keccak256("GOV_ROTATE_GUARDIAN");
    bytes32 public constant GOV_REMOVE_TAG = keccak256("GOV_REMOVE_GUARDIAN");
    bytes32 public constant GOV_REARM_PAUSE_TAG = keccak256("GOV_REARM_PAUSE");

    uint256 public constant MIN_REVEAL_DELAY = 1 hours;
    uint256 public constant REVEAL_WINDOW = 24 hours;
    uint256 public constant UNPAUSE_GRACE_PERIOD = 6 hours;

    mapping(address => bool) public isGuardian;
    mapping(address => bool) public hasPausePrivilege;
    uint256 public guardianCount;
    uint256 public threshold;

    uint256 public nonce;
    uint256 public govNonce;
    uint256 public guardianEpoch;
    bool public paused;
    uint256 public unpausedAt;
    uint256 private locked; // 0 = unlocked, 1 = locked

    struct Commitment {
        uint256 boundNonce;
        uint256 boundEpoch;
        uint256 approvalCount;
        uint256 cancelApprovalCount;
        uint256 readyAt;
        uint256 expiresAt;
        bool executed;
        bool cancelled;
    }

    mapping(bytes32 => Commitment) public commitments;
    mapping(bytes32 => mapping(address => bool)) public commitApprovedBy;
    mapping(bytes32 => mapping(address => bool)) public commitCancelApprovedBy;

    // M-of-N unpause round counter
    uint256 public unpauseRound;
    mapping(uint256 => uint256) public unpauseApprovalCount;
    mapping(uint256 => mapping(address => bool)) public unpauseApprovedBy;

    // M-of-N guardian governance actions (keyed by actionHash bound to govNonce)
    mapping(bytes32 => uint256) public govApprovalCount;
    mapping(bytes32 => mapping(address => bool)) public govApprovedBy;
    mapping(bytes32 => bool) public govExecuted;

    event CommitApproved(bytes32 indexed commitHash, address indexed guardian, uint256 approvals, uint256 readyAt);
    event CommitCancelApproved(bytes32 indexed commitHash, address indexed guardian, uint256 cancelApprovals);
    event CommitCancelled(bytes32 indexed commitHash);
    event RevealExecuted(bytes32 indexed commitHash, uint256 indexed usedNonce, address indexed to, uint256 value);
    event EmergencyPaused(address indexed guardian);
    event UnpauseApproved(uint256 indexed round, address indexed guardian, uint256 approvals);
    event VaultUnpaused(uint256 indexed round, uint256 unpausedAt);
    event GuardianRotated(address indexed oldGuardian, address indexed newGuardian);
    event GuardianRemoved(address indexed removedGuardian, uint256 newGuardianCount);
    event PausePrivilegeRearmed(address indexed guardian);

    error NotGuardian();
    error PausePrivilegeExhausted();
    error VaultPaused();
    error Reentrancy();
    error InvalidThreshold();
    error DuplicateOrZeroGuardian();
    error InvalidCommitment();
    error AlreadyApproved();
    error NonceMismatch();
    error CommitNotReady();
    error CommitExpired();
    error UnpauseGraceActive();
    error InvalidTargetOrSalt();
    error ExecutionFailed();
    error InvalidGovernanceAction();

    modifier onlyGuardian() {
        if (!isGuardian[msg.sender]) revert NotGuardian();
        _;
    }

    modifier notPaused() {
        if (paused) revert VaultPaused();
        _;
    }

    modifier nonReentrant() {
        if (locked != 0) revert Reentrancy();
        locked = 1;
        _;
        locked = 0;
    }

    constructor(address[] memory _guardians, uint256 _threshold) {
        if (_threshold < 2 || _threshold > _guardians.length) revert InvalidThreshold();
        for (uint256 i = 0; i < _guardians.length; i++) {
            address g = _guardians[i];
            if (g == address(0) || g == address(this) || isGuardian[g]) revert DuplicateOrZeroGuardian();
            isGuardian[g] = true;
            hasPausePrivilege[g] = true;
        }
        guardianCount = _guardians.length;
        threshold = _threshold;
    }

    receive() external payable {}

    /// @notice Compute the canonical domain-separated hash commitment for a reveal payload.
    function computeCommitHash(
        uint256 _nonce,
        address _to,
        uint256 _value,
        bytes calldata _data,
        bytes32 _salt
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                DOMAIN_TAG, block.chainid, address(this), guardianEpoch, _nonce, _to, _value, keccak256(_data), _salt
            )
        );
    }

    /// @notice Phase 1 (Commit): M-of-N distinct guardians approve a hash commitment bound to current `nonce`.
    ///         The destination, value, calldata, and 256-bit salt stay OFF-CHAIN until Phase 2.
    function approveCommit(bytes32 commitHash, uint256 expectedNonce) external onlyGuardian notPaused {
        if (commitHash == bytes32(0)) revert InvalidCommitment();
        if (expectedNonce != nonce) revert NonceMismatch();

        Commitment storage c = commitments[commitHash];
        if (c.executed || c.cancelled) revert InvalidCommitment();
        if (c.approvalCount == 0) {
            c.boundNonce = expectedNonce;
            c.boundEpoch = guardianEpoch;
        } else if (c.boundNonce != expectedNonce || c.boundEpoch != guardianEpoch) {
            revert NonceMismatch();
        }
        if (commitApprovedBy[commitHash][msg.sender]) revert AlreadyApproved();

        commitApprovedBy[commitHash][msg.sender] = true;
        c.approvalCount += 1;

        if (c.approvalCount == threshold) {
            c.readyAt = block.timestamp + MIN_REVEAL_DELAY;
            c.expiresAt = c.readyAt + REVEAL_WINDOW;
        }
        emit CommitApproved(commitHash, msg.sender, c.approvalCount, c.readyAt);
    }

    /// @notice Requires >= 2 distinct guardians to cancel an unexecuted commitment (blocks 1-of-N censorship DoS).
    function approveCancelCommit(bytes32 commitHash) external onlyGuardian {
        Commitment storage c = commitments[commitHash];
        if (c.approvalCount == 0 || c.executed || c.cancelled) revert InvalidCommitment();
        if (commitCancelApprovedBy[commitHash][msg.sender]) revert AlreadyApproved();

        commitCancelApprovedBy[commitHash][msg.sender] = true;
        c.cancelApprovalCount += 1;
        emit CommitCancelApproved(commitHash, msg.sender, c.cancelApprovalCount);

        if (c.cancelApprovalCount >= 2) {
            c.cancelled = true;
            emit CommitCancelled(commitHash);
        }
    }

    /// @notice Single-use per-guardian emergency circuit breaker (prevents 1-of-N infinite re-pause bricking).
    /// @dev Reverts with VaultPaused() if already paused so concurrent responders never burn their pause token.
    function emergencyPause() external onlyGuardian notPaused {
        if (!hasPausePrivilege[msg.sender]) revert PausePrivilegeExhausted();
        hasPausePrivilege[msg.sender] = false;
        paused = true;
        unpauseRound += 1;
        emit EmergencyPaused(msg.sender);
    }

    /// @notice M-of-N guardian approval required to unpause, starting a 6h grace period before execution.
    function approveUnpause() external onlyGuardian {
        if (!paused) revert InvalidCommitment();
        uint256 round = unpauseRound;
        if (unpauseApprovedBy[round][msg.sender]) revert AlreadyApproved();
        unpauseApprovedBy[round][msg.sender] = true;
        unpauseApprovalCount[round] += 1;
        emit UnpauseApproved(round, msg.sender, unpauseApprovalCount[round]);

        if (unpauseApprovalCount[round] >= threshold) {
            paused = false;
            unpausedAt = block.timestamp;
            emit VaultUnpaused(round, unpausedAt);
        }
    }

    /// @notice M-of-N governance: rotate an exposed or compromised guardian key to a fresh address.
    function approveRotateGuardian(
        address oldGuardian,
        address newGuardian,
        uint256 expectedGovNonce
    ) external onlyGuardian {
        if (expectedGovNonce != govNonce) revert NonceMismatch();
        if (
            !isGuardian[oldGuardian] || newGuardian == address(0) || newGuardian == address(this)
                || isGuardian[newGuardian]
        ) {
            revert InvalidGovernanceAction();
        }
        bytes32 actionHash = keccak256(
            abi.encode(GOV_ROTATE_TAG, block.chainid, address(this), expectedGovNonce, oldGuardian, newGuardian)
        );
        if (govExecuted[actionHash] || govApprovedBy[actionHash][msg.sender]) revert AlreadyApproved();
        govApprovedBy[actionHash][msg.sender] = true;
        govApprovalCount[actionHash] += 1;

        if (govApprovalCount[actionHash] >= threshold) {
            govExecuted[actionHash] = true;
            govNonce = expectedGovNonce + 1;
            guardianEpoch += 1;
            if (paused) unpauseRound += 1;
            isGuardian[oldGuardian] = false;
            hasPausePrivilege[oldGuardian] = false;
            isGuardian[newGuardian] = true;
            hasPausePrivilege[newGuardian] = true;
            emit GuardianRotated(oldGuardian, newGuardian);
        }
    }

    /// @notice M-of-N governance: remove a compromised guardian while maintaining guardianCount >= threshold.
    function approveRemoveGuardian(address oldGuardian, uint256 expectedGovNonce) external onlyGuardian {
        if (expectedGovNonce != govNonce) revert NonceMismatch();
        if (!isGuardian[oldGuardian] || guardianCount <= threshold) revert InvalidGovernanceAction();
        bytes32 actionHash = keccak256(
            abi.encode(GOV_REMOVE_TAG, block.chainid, address(this), expectedGovNonce, oldGuardian)
        );
        if (govExecuted[actionHash] || govApprovedBy[actionHash][msg.sender]) revert AlreadyApproved();
        govApprovedBy[actionHash][msg.sender] = true;
        govApprovalCount[actionHash] += 1;

        if (govApprovalCount[actionHash] >= threshold) {
            govExecuted[actionHash] = true;
            govNonce = expectedGovNonce + 1;
            guardianEpoch += 1;
            if (paused) unpauseRound += 1;
            isGuardian[oldGuardian] = false;
            hasPausePrivilege[oldGuardian] = false;
            guardianCount -= 1;
            emit GuardianRemoved(oldGuardian, guardianCount);
        }
    }

    /// @notice M-of-N governance: re-arm a guardian's single-use emergency pause token after an incident review.
    function approveRearmPause(address targetGuardian, uint256 expectedGovNonce) external onlyGuardian {
        if (expectedGovNonce != govNonce) revert NonceMismatch();
        if (!isGuardian[targetGuardian] || hasPausePrivilege[targetGuardian]) revert InvalidGovernanceAction();
        bytes32 actionHash = keccak256(
            abi.encode(GOV_REARM_PAUSE_TAG, block.chainid, address(this), expectedGovNonce, targetGuardian)
        );
        if (govExecuted[actionHash] || govApprovedBy[actionHash][msg.sender]) revert AlreadyApproved();
        govApprovedBy[actionHash][msg.sender] = true;
        govApprovalCount[actionHash] += 1;

        if (govApprovalCount[actionHash] >= threshold) {
            govExecuted[actionHash] = true;
            govNonce = expectedGovNonce + 1;
            hasPausePrivilege[targetGuardian] = true;
            emit PausePrivilegeRearmed(targetGuardian);
        }
    }

    /// @notice Phase 2 (Reveal & Execute): Reveals the secret preimage after MIN_REVEAL_DELAY.
    ///         Any attacker who observes the reveal tx in the mempool cannot redirect funds because
    ///         changing (to, value, data, salt) breaks the already-mined M-of-N commitHash.
    function executeReveal(
        address to,
        uint256 value,
        bytes calldata data,
        bytes32 salt
    ) external onlyGuardian notPaused nonReentrant returns (bytes memory ret) {
        if (to == address(0) || to == address(this) || salt == bytes32(0)) revert InvalidTargetOrSalt();
        if (unpausedAt != 0 && block.timestamp < unpausedAt + UNPAUSE_GRACE_PERIOD) {
            revert UnpauseGraceActive();
        }

        uint256 currentNonce = nonce;
        bytes32 commitHash = computeCommitHash(currentNonce, to, value, data, salt);
        Commitment storage c = commitments[commitHash];

        if (c.approvalCount < threshold || c.executed || c.cancelled || c.readyAt == 0) {
            revert InvalidCommitment();
        }
        if (c.boundNonce != currentNonce || c.boundEpoch != guardianEpoch) revert NonceMismatch();
        if (block.timestamp < c.readyAt) revert CommitNotReady();
        if (block.timestamp > c.expiresAt) revert CommitExpired();

        // Strict Checks-Effects-Interactions: finalize state & increment nonce BEFORE external call
        c.executed = true;
        nonce = currentNonce + 1;

        (bool ok, bytes memory result) = to.call{value: value}(data);
        if (!ok) revert ExecutionFailed();

        emit RevealExecuted(commitHash, currentNonce, to, value);
        return result;
    }
}
