// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IBridgeVault {
    function releaseFunds(address recipient, uint256 amount, bytes32 exitId) external;
}

/// @title BN254TimelockGuard — Emergency Optimistic Delay & Rolling 24h Sliding-Window Cap Guard [P0.2]
/// @notice Mitigates Botrel ePrint 2026/2831 STNFS erosion via separated proposer/guardian roles,
///         48h challenge window, strict per-tx AND rolling 24-hour sliding-window TVL cap
///         (25 x 1h buckets spanning [24h, 25h), eliminating midnight 2x boundary bursts and cap-splitting),
///         2-step guardian rotation, 6h unpause grace period, reentrancy lock, and fail-closed vault hook.
contract BN254TimelockGuard {
    uint256 public constant CHALLENGE_DELAY = 48 hours;
    uint256 public constant BUCKET_DURATION = 1 hours;
    uint256 public constant WINDOW_BUCKETS = 24;
    uint256 public constant UNPAUSE_GRACE_PERIOD = 6 hours;

    address public proposer;         // Bridge verifier contract (queues exits ONLY)
    address public guardian;         // Independent multisig (vetoes, pauses, rotates proposer)
    address public pendingGuardian;  // 2-step guardian rotation
    IBridgeVault public immutable vault;

    bool public paused;
    uint256 public unpausedAt;
    uint256 private locked = 1;
    uint256 public immutable maxSingleWithdrawal;
    uint256 public immutable maxRolling24hWithdrawal;

    struct PendingExit {
        address recipient;
        uint256 amount;
        bytes32 proofCommitment;
        uint256 unlockTime;
        uint256 hourBucket;
        bool executed;
        bool vetoed;
    }

    mapping(bytes32 => PendingExit) public pendingExits;
    mapping(uint256 => uint256) public hourlyQueuedAmount;

    event ExitQueued(bytes32 indexed exitId, address indexed recipient, uint256 amount, uint256 unlockTime, uint256 hourBucket);
    event ExitVetoed(bytes32 indexed exitId, address indexed guardian);
    event ExitExecuted(bytes32 indexed exitId, address indexed recipient, uint256 amount);
    event PausedStateChanged(bool paused, uint256 unpausedAt);
    event ProposerUpdated(address indexed oldProposer, address indexed newProposer);
    event GuardianTransferProposed(address indexed currentGuardian, address indexed proposedGuardian);
    event GuardianTransferCancelled(address indexed guardian, address indexed cancelledPending);
    event GuardianTransferred(address indexed oldGuardian, address indexed newGuardian);

    modifier onlyProposer() {
        require(msg.sender == proposer, "NOT_PROPOSER");
        _;
    }

    modifier onlyGuardian() {
        require(msg.sender == guardian, "NOT_GUARDIAN");
        _;
    }

    modifier notPaused() {
        require(!paused, "GUARD_PAUSED");
        _;
    }

    modifier nonReentrant() {
        require(locked == 1, "REENTRANCY");
        locked = 2;
        _;
        locked = 1;
    }

    constructor(
        address _proposer,
        address _guardian,
        address _vault,
        uint256 _maxSingleWithdrawal,
        uint256 _maxRolling24hWithdrawal
    ) {
        require(_proposer != address(0) && _guardian != address(0) && _vault != address(0), "ZERO_ADDRESS");
        require(_proposer != _guardian, "ROLES_MUST_BE_SEPARATE");
        require(_maxSingleWithdrawal > 0 && _maxRolling24hWithdrawal >= _maxSingleWithdrawal, "INVALID_CAPS");
        proposer = _proposer;
        guardian = _guardian;
        vault = IBridgeVault(_vault);
        maxSingleWithdrawal = _maxSingleWithdrawal;
        maxRolling24hWithdrawal = _maxRolling24hWithdrawal;
    }

    /// @notice Conservative rolling window summing the current hour plus the prior 24 full hours
    ///         (25 buckets spanning [24h, 25h)) so NO strict 24-hour interval can ever exceed the cap.
    function rolling24hQueued() public view returns (uint256 total) {
        uint256 currentHour = block.timestamp / BUCKET_DURATION;
        uint256 startHour = currentHour >= WINDOW_BUCKETS ? currentHour - WINDOW_BUCKETS : 0;
        for (uint256 h = startHour; h <= currentHour; h++) {
            total += hourlyQueuedAmount[h];
        }
    }

    function setPaused(bool _paused) external onlyGuardian {
        if (paused && !_paused) {
            unpausedAt = block.timestamp;
        }
        paused = _paused;
        emit PausedStateChanged(_paused, unpausedAt);
    }

    function updateProposer(address _newProposer) external onlyGuardian {
        require(_newProposer != address(0), "ZERO_PROPOSER");
        require(_newProposer != guardian && _newProposer != pendingGuardian, "ROLES_MUST_BE_SEPARATE");
        address old = proposer;
        proposer = _newProposer;
        emit ProposerUpdated(old, _newProposer);
    }

    function proposeGuardian(address _newGuardian) external onlyGuardian {
        require(_newGuardian != address(0) && _newGuardian != proposer, "INVALID_NEW_GUARDIAN");
        pendingGuardian = _newGuardian;
        emit GuardianTransferProposed(guardian, _newGuardian);
    }

    function cancelPendingGuardian() external onlyGuardian {
        require(pendingGuardian != address(0), "NO_PENDING_GUARDIAN");
        address cancelled = pendingGuardian;
        pendingGuardian = address(0);
        emit GuardianTransferCancelled(guardian, cancelled);
    }

    function acceptGuardian() external {
        require(msg.sender == pendingGuardian, "NOT_PENDING_GUARDIAN");
        require(pendingGuardian != proposer, "ROLES_MUST_BE_SEPARATE");
        address old = guardian;
        guardian = pendingGuardian;
        pendingGuardian = address(0);
        emit GuardianTransferred(old, guardian);
    }

    function queueVerifiedExit(
        bytes32 exitId,
        address recipient,
        uint256 amount,
        bytes32 proofCommitment
    ) external onlyProposer notPaused {
        require(exitId != bytes32(0), "ZERO_EXIT_ID");
        require(recipient != address(0), "ZERO_RECIPIENT");
        require(amount > 0 && amount <= maxSingleWithdrawal, "INVALID_AMOUNT");
        require(proofCommitment != bytes32(0), "ZERO_COMMITMENT");
        require(pendingExits[exitId].unlockTime == 0, "ALREADY_QUEUED");

        uint256 hourBucket = block.timestamp / BUCKET_DURATION;
        require(rolling24hQueued() + amount <= maxRolling24hWithdrawal, "EXCEEDS_ROLLING_24H_CAP");
        hourlyQueuedAmount[hourBucket] += amount;

        uint256 unlockTime = block.timestamp + CHALLENGE_DELAY;
        pendingExits[exitId] = PendingExit({
            recipient: recipient,
            amount: amount,
            proofCommitment: proofCommitment,
            unlockTime: unlockTime,
            hourBucket: hourBucket,
            executed: false,
            vetoed: false
        });
        emit ExitQueued(exitId, recipient, amount, unlockTime, hourBucket);
    }

    function _veto(bytes32 exitId) internal {
        PendingExit storage ex = pendingExits[exitId];
        require(ex.unlockTime != 0 && !ex.executed && !ex.vetoed, "INVALID_EXIT");
        ex.vetoed = true;
        hourlyQueuedAmount[ex.hourBucket] -= ex.amount;
        emit ExitVetoed(exitId, msg.sender);
    }

    function vetoExit(bytes32 exitId) external onlyGuardian {
        _veto(exitId);
    }

    /// @notice Non-reverting batch veto: skips already-executed or already-vetoed exits so a
    ///         front-run finalizeExit on one ID cannot DoS the rest of the batch.
    function vetoExitBatch(bytes32[] calldata exitIds) external onlyGuardian returns (uint256 vetoedCount) {
        for (uint256 i = 0; i < exitIds.length; i++) {
            PendingExit storage ex = pendingExits[exitIds[i]];
            if (ex.unlockTime != 0 && !ex.executed && !ex.vetoed) {
                _veto(exitIds[i]);
                vetoedCount += 1;
            }
        }
    }

    /// @notice Atomic pause + non-reverting batch veto for emergency incident response.
    function pauseAndVetoBatch(bytes32[] calldata exitIds) external onlyGuardian returns (uint256 vetoedCount) {
        if (!paused) {
            paused = true;
            emit PausedStateChanged(true, unpausedAt);
        }
        for (uint256 i = 0; i < exitIds.length; i++) {
            PendingExit storage ex = pendingExits[exitIds[i]];
            if (ex.unlockTime != 0 && !ex.executed && !ex.vetoed) {
                _veto(exitIds[i]);
                vetoedCount += 1;
            }
        }
    }

    function finalizeExit(bytes32 exitId) external notPaused nonReentrant {
        PendingExit storage ex = pendingExits[exitId];
        require(ex.unlockTime != 0 && !ex.executed && !ex.vetoed, "UNFINALIZABLE");
        require(block.timestamp >= ex.unlockTime, "CHALLENGE_WINDOW_ACTIVE");
        require(unpausedAt == 0 || block.timestamp >= unpausedAt + UNPAUSE_GRACE_PERIOD, "UNPAUSE_GRACE_ACTIVE");
        ex.executed = true;
        vault.releaseFunds(ex.recipient, ex.amount, exitId);
        emit ExitExecuted(exitId, ex.recipient, ex.amount);
    }
}
