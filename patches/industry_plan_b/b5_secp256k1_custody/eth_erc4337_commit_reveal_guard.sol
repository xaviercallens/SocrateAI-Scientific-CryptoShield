// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title CommitRevealCustodyGuard — Standalone Commit-Reveal Authorization Module (Wave B5.2)
/// @notice Enforces M-of-N hash-commit + mandatory post-quorum reveal delay (arXiv:2603.28846 mempool defense)
///         and explicitly rejects EIP-7702 delegated EOAs (`0xef0100` 23-byte code designator).
/// @dev SECURITY ARCHITECTURE:
///      - Standalone commit-reveal authorization module invoked by a Safe `TransactionGuard.checkTransaction`
///        adapter or ERC-4337 smart-account execution hook (does NOT claim direct Safe/EntryPoint ABI inheritance).
///      - Rejects `delegatecall` via `SELF` immutable guard; never delegate an EOA via EIP-7702 to this contract.
///      - `readyAt` starts ONLY when `st.approvals == guardianThreshold` (eliminates 0-second pre-aging bypass).
///      - `onlyGuardian` enforces `!_isEip7702Delegated(msg.sender)` on EVERY call (blocks post-deploy EIP-7702).
///      - `_isEip7702Delegated` zeroes scratch memory (`mstore(0, 0)`) and casts from `bytes32` to remain
///        `--via-ir --optimize` clean.
contract CommitRevealCustodyGuard {
    bytes32 public constant DOMAIN_TAG = keccak256("SOCRATEAI_PLANB_B52_COMMIT_REVEAL_GUARD_V2");
    bytes32 public constant ROTATE_TAG = keccak256("SOCRATEAI_PLANB_B52_ROTATE_GUARDIAN");
    bytes32 public constant REMOVE_TAG = keccak256("SOCRATEAI_PLANB_B52_REMOVE_GUARDIAN");
    bytes32 public constant UNPAUSE_TAG = keccak256("SOCRATEAI_PLANB_B52_UNPAUSE");
    bytes32 public constant REARM_PAUSE_TAG = keccak256("SOCRATEAI_PLANB_B52_REARM_PAUSE");

    uint256 public constant MIN_ALLOWED_DELAY = 1 hours;
    uint256 public constant MAX_ALLOWED_DELAY = 30 days;
    uint256 public constant REVEAL_WINDOW = 24 hours;
    uint256 public constant UNPAUSE_GRACE_PERIOD = 6 hours;

    address private immutable SELF;

    mapping(address => bool) public isGuardian;
    mapping(address => bool) public hasPauseToken;
    uint256 public guardianCount;
    uint256 public guardianThreshold;
    uint256 public minRevealDelay;

    mapping(address => uint256) public executionNonce; // per-vault monotonic nonce (prevents cross-vault griefing)
    uint256 public governanceNonce;
    uint256 public guardianEpoch;
    bool public paused;
    uint256 public unpausedAt;

    struct CommitState {
        uint256 boundEpoch;
        uint256 readyAt;
        uint256 expiresAt;
        uint256 approvals;
        uint256 cancelApprovals;
        bool consumed;
        bool cancelled;
    }

    mapping(bytes32 => CommitState) public commits;
    mapping(bytes32 => mapping(address => bool)) public commitApprovedBy;
    mapping(bytes32 => mapping(address => bool)) public commitCancelApprovedBy;
    mapping(bytes32 => uint256) public govApprovals;
    mapping(bytes32 => mapping(address => bool)) public govApprovedBy;

    error NotGuardian();
    error DelegatecallForbidden();
    error GuardPaused();
    error GuardNotPaused();
    error UnpauseGraceActive();
    error InvalidThreshold();
    error InvalidDelay();
    error InvalidAddress();
    error InvalidSalt();
    error DuplicateGuardian();
    error Eip7702DelegatedAccountForbidden(address account);
    error StandaloneContractRequired(address vault);
    error CommitmentInvalidOrUsed();
    error AlreadyApproved();
    error RevealNotReadyOrExpired();
    error InsufficientApprovals();
    error PauseTokenSpent();

    event IntentCommitted(bytes32 indexed commitment, uint256 readyAt, uint256 expiresAt);
    event IntentCancelled(bytes32 indexed commitment);
    event IntentConsumed(bytes32 indexed commitment, address indexed vault, uint256 executionNonce);
    event GuardianRotated(address indexed oldGuardian, address indexed newGuardian, uint256 newEpoch);
    event GuardianRemoved(address indexed removedGuardian, uint256 newGuardianCount, uint256 newEpoch);
    event PauseTokenRearmed(address indexed guardian);
    event GuardPauseChanged(bool paused);

    modifier noDelegatecall() {
        if (address(this) != SELF) revert DelegatecallForbidden();
        _;
    }

    modifier onlyGuardian() {
        if (!isGuardian[msg.sender]) revert NotGuardian();
        if (_isEip7702Delegated(msg.sender)) revert Eip7702DelegatedAccountForbidden(msg.sender);
        _;
    }

    constructor(address[] memory guardians, uint256 threshold, uint256 delaySeconds) {
        SELF = address(this);
        if (threshold < 2 || threshold > guardians.length) revert InvalidThreshold();
        if (delaySeconds < MIN_ALLOWED_DELAY || delaySeconds > MAX_ALLOWED_DELAY) revert InvalidDelay();
        for (uint256 i = 0; i < guardians.length; i++) {
            address g = guardians[i];
            if (g == address(0) || g == address(this)) revert InvalidAddress();
            if (_isEip7702Delegated(g)) revert Eip7702DelegatedAccountForbidden(g);
            if (isGuardian[g]) revert DuplicateGuardian();
            isGuardian[g] = true;
            hasPauseToken[g] = true;
        }
        guardianCount = guardians.length;
        guardianThreshold = threshold;
        minRevealDelay = delaySeconds;
    }

    /// @notice Returns true if `account` carries the 23-byte EIP-7702 delegation designator (`0xef0100 || addr`).
    function isEip7702Delegated(address account) external view returns (bool) {
        return _isEip7702Delegated(account);
    }

    function _isEip7702Delegated(address account) internal view returns (bool) {
        if (account.code.length != 23) return false;
        bytes32 word;
        assembly {
            mstore(0, 0)
            extcodecopy(account, 0, 0, 3)
            word := mload(0)
        }
        return bytes3(word) == bytes3(0xef0100);
    }

    /// @notice Verifies `vault` is a deployed standalone smart contract and NOT an EIP-7702 delegated EOA.
    function requireStandaloneVault(address vault) public view {
        if (vault == address(0) || vault == address(this) || vault.code.length == 0) {
            revert StandaloneContractRequired(vault);
        }
        if (_isEip7702Delegated(vault)) revert Eip7702DelegatedAccountForbidden(vault);
    }

    function computeCommitment(
        address vault,
        address target,
        uint256 value,
        bytes calldata data,
        uint256 nonceVal,
        bytes32 salt
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(DOMAIN_TAG, block.chainid, address(this), vault, target, value, keccak256(data), nonceVal, salt)
        );
    }

    /// @notice Step 1: Guardian submits or co-approves an opaque hash commitment; delay starts ONLY upon reaching quorum.
    function approveCommit(bytes32 commitment) external noDelegatecall onlyGuardian {
        if (paused) revert GuardPaused();
        if (commitment == bytes32(0)) revert CommitmentInvalidOrUsed();
        CommitState storage st = commits[commitment];
        if (st.consumed || st.cancelled) revert CommitmentInvalidOrUsed();
        if (st.approvals == 0) {
            st.boundEpoch = guardianEpoch;
        } else if (st.boundEpoch != guardianEpoch) {
            revert CommitmentInvalidOrUsed();
        }
        if (commitApprovedBy[commitment][msg.sender]) revert AlreadyApproved();
        commitApprovedBy[commitment][msg.sender] = true;
        st.approvals += 1;
        // Start mandatory reveal delay ONLY once M-of-N quorum is reached (prevents pre-aging delay bypass)
        if (st.approvals == guardianThreshold && st.readyAt == 0) {
            st.readyAt = block.timestamp + minRevealDelay;
            st.expiresAt = st.readyAt + REVEAL_WINDOW;
            emit IntentCommitted(commitment, st.readyAt, st.expiresAt);
        }
    }

    /// @notice Cancels a pending commitment once `>= 2` distinct guardians approve cancellation.
    function approveCancelCommit(bytes32 commitment) external noDelegatecall onlyGuardian {
        CommitState storage st = commits[commitment];
        if (st.approvals == 0 || st.consumed || st.cancelled || st.boundEpoch != guardianEpoch) {
            revert CommitmentInvalidOrUsed();
        }
        if (commitCancelApprovedBy[commitment][msg.sender]) revert AlreadyApproved();
        commitCancelApprovedBy[commitment][msg.sender] = true;
        st.cancelApprovals += 1;
        if (st.cancelApprovals >= 2) {
            st.cancelled = true;
            emit IntentCancelled(commitment);
        }
    }

    /// @notice Step 2: Standalone Safe/ERC-4337 vault verifies & consumes a delayed commitment before execution.
    function verifyAndConsumeReveal(
        address target,
        uint256 value,
        bytes calldata data,
        bytes32 salt
    ) external noDelegatecall returns (bytes32 commitment) {
        if (paused) revert GuardPaused();
        if (unpausedAt != 0 && block.timestamp < unpausedAt + UNPAUSE_GRACE_PERIOD) revert UnpauseGraceActive();
        if (target == address(0) || target == address(this)) revert InvalidAddress();
        if (salt == bytes32(0)) revert InvalidSalt();
        requireStandaloneVault(msg.sender);
        uint256 usedNonce = executionNonce[msg.sender];
        commitment = computeCommitment(msg.sender, target, value, data, usedNonce, salt);
        CommitState storage st = commits[commitment];
        if (st.consumed || st.cancelled || st.readyAt == 0 || st.boundEpoch != guardianEpoch) {
            revert CommitmentInvalidOrUsed();
        }
        if (st.approvals < guardianThreshold) revert InsufficientApprovals();
        if (block.timestamp < st.readyAt || block.timestamp > st.expiresAt) revert RevealNotReadyOrExpired();
        st.consumed = true;
        executionNonce[msg.sender] = usedNonce + 1;
        emit IntentConsumed(commitment, msg.sender, usedNonce);
    }

    /// @notice Single-use emergency pause prevents 1-of-N permanent treasury freeze.
    function emergencyPause() external noDelegatecall onlyGuardian {
        if (paused) revert GuardPaused();
        if (!hasPauseToken[msg.sender]) revert PauseTokenSpent();
        hasPauseToken[msg.sender] = false;
        paused = true;
        emit GuardPauseChanged(true);
    }

    function approveUnpause() external noDelegatecall onlyGuardian {
        if (!paused) revert GuardNotPaused();
        bytes32 actionHash = keccak256(abi.encode(UNPAUSE_TAG, block.chainid, address(this), governanceNonce));
        if (govApprovedBy[actionHash][msg.sender]) revert AlreadyApproved();
        govApprovedBy[actionHash][msg.sender] = true;
        govApprovals[actionHash] += 1;
        if (govApprovals[actionHash] >= guardianThreshold) {
            governanceNonce += 1;
            paused = false;
            unpausedAt = block.timestamp;
            emit GuardPauseChanged(false);
        }
    }

    function approveRearmPause(address guardian) external noDelegatecall onlyGuardian {
        if (!isGuardian[guardian] || _isEip7702Delegated(guardian)) revert InvalidAddress();
        bytes32 actionHash = keccak256(
            abi.encode(REARM_PAUSE_TAG, block.chainid, address(this), governanceNonce, guardian)
        );
        if (govApprovedBy[actionHash][msg.sender]) revert AlreadyApproved();
        govApprovedBy[actionHash][msg.sender] = true;
        govApprovals[actionHash] += 1;
        if (govApprovals[actionHash] >= guardianThreshold) {
            governanceNonce += 1;
            hasPauseToken[guardian] = true;
            emit PauseTokenRearmed(guardian);
        }
    }

    function approveRotateGuardian(address oldGuardian, address newGuardian) external noDelegatecall onlyGuardian {
        if (!isGuardian[oldGuardian] || newGuardian == address(0) || newGuardian == address(this) || isGuardian[newGuardian]) {
            revert InvalidAddress();
        }
        if (_isEip7702Delegated(newGuardian)) revert Eip7702DelegatedAccountForbidden(newGuardian);
        bytes32 actionHash = keccak256(
            abi.encode(ROTATE_TAG, block.chainid, address(this), governanceNonce, oldGuardian, newGuardian)
        );
        if (govApprovedBy[actionHash][msg.sender]) revert AlreadyApproved();
        govApprovedBy[actionHash][msg.sender] = true;
        govApprovals[actionHash] += 1;
        if (govApprovals[actionHash] >= guardianThreshold) {
            governanceNonce += 1;
            guardianEpoch += 1;
            isGuardian[oldGuardian] = false;
            hasPauseToken[oldGuardian] = false;
            isGuardian[newGuardian] = true;
            hasPauseToken[newGuardian] = true;
            emit GuardianRotated(oldGuardian, newGuardian, guardianEpoch);
        }
    }

    function approveRemoveGuardian(address targetGuardian) external noDelegatecall onlyGuardian {
        if (!isGuardian[targetGuardian]) revert InvalidAddress();
        if (guardianCount - 1 < guardianThreshold || guardianCount - 1 < 2) revert InvalidThreshold();
        bytes32 actionHash = keccak256(
            abi.encode(REMOVE_TAG, block.chainid, address(this), governanceNonce, targetGuardian)
        );
        if (govApprovedBy[actionHash][msg.sender]) revert AlreadyApproved();
        govApprovedBy[actionHash][msg.sender] = true;
        govApprovals[actionHash] += 1;
        if (govApprovals[actionHash] >= guardianThreshold) {
            governanceNonce += 1;
            guardianEpoch += 1;
            isGuardian[targetGuardian] = false;
            hasPauseToken[targetGuardian] = false;
            guardianCount -= 1;
            emit GuardianRemoved(targetGuardian, guardianCount, guardianEpoch);
        }
    }
}
