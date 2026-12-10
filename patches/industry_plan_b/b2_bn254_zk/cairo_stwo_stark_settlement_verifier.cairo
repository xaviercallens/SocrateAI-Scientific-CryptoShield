// Plan B [P0.2 / Wave B2.3] — Starknet / Cairo 2.x Native Hash-Based STARK (Stwo) Settlement Gate
// Zero elliptic-curve pairings; zero 254-bit pairing SNARK wrappers.
// Enforces:
//   - Immutable pinned `verifier_contract` (hash-based STARK / Circle-STARK Stwo verifier) & `allowed_program_hash`
//   - Domain-separated Poseidon nullifier binding (version tag, chain_id, contract_address, program_hash, public_inputs_hash)
//   - Checks-Effects-Interactions (CEI) nullifier write prior to external verifier dispatch (atomic revert on false)
//   - 2-step governance transfer (`propose_governance` -> `accept_governance`) + emergency `pause` circuit-breaker

use starknet::ContractAddress;

#[starknet::interface]
pub trait IHashStarkVerifier<TContractState> {
    fn verify_stark_proof(
        self: @TContractState,
        program_hash: felt252,
        public_inputs_hash: felt252,
        proof: Span<felt252>,
    ) -> bool;
}

#[starknet::interface]
pub trait IStarkSettlementGate<TContractState> {
    fn settle_stark_proof(
        ref self: TContractState,
        public_inputs: Span<felt252>,
        proof: Span<felt252>,
    ) -> felt252;
    fn pause(ref self: TContractState);
    fn unpause(ref self: TContractState);
    fn propose_governance(ref self: TContractState, new_governance: ContractAddress);
    fn cancel_governance_proposal(ref self: TContractState);
    fn accept_governance(ref self: TContractState);
    fn get_governance(self: @TContractState) -> ContractAddress;
    fn get_pending_governance(self: @TContractState) -> ContractAddress;
    fn get_verifier_contract(self: @TContractState) -> ContractAddress;
    fn get_allowed_program_hash(self: @TContractState) -> felt252;
    fn get_min_proof_felts(self: @TContractState) -> u32;
    fn is_nullifier_consumed(self: @TContractState, nullifier: felt252) -> bool;
    fn is_paused(self: @TContractState) -> bool;
}

#[starknet::contract]
pub mod CairoStwoStarkSettlementGate {
    use core::num::traits::Zero;
    use core::poseidon::poseidon_hash_span;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::{ContractAddress, get_caller_address, get_contract_address, get_tx_info};
    use super::{IHashStarkVerifierDispatcher, IHashStarkVerifierDispatcherTrait};

    const DOMAIN_TAG: felt252 = 'SOCRATE_STARK_SETTLE_V1';
    const MIN_ALLOWED_PROOF_FELTS: u32 = 32;
    const MAX_ALLOWED_PROOF_FELTS: u32 = 16384;
    const MAX_PUBLIC_INPUTS_FELTS: u32 = 1024;

    #[storage]
    struct Storage {
        governance: ContractAddress,
        pending_governance: ContractAddress,
        verifier_contract: ContractAddress,
        allowed_program_hash: felt252,
        min_proof_felts: u32,
        paused: bool,
        consumed_nullifiers: Map<felt252, bool>,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        PauseStateChanged: PauseStateChanged,
        GovernanceProposed: GovernanceProposed,
        GovernanceProposalCancelled: GovernanceProposalCancelled,
        GovernanceAccepted: GovernanceAccepted,
        StarkSettlementVerified: StarkSettlementVerified,
    }

    #[derive(Drop, starknet::Event)]
    pub struct PauseStateChanged {
        pub paused: bool,
        #[key]
        pub caller: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct GovernanceProposed {
        #[key]
        pub current_governance: ContractAddress,
        #[key]
        pub proposed_governance: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct GovernanceProposalCancelled {
        #[key]
        pub current_governance: ContractAddress,
        #[key]
        pub cancelled_governance: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct GovernanceAccepted {
        #[key]
        pub previous_governance: ContractAddress,
        #[key]
        pub new_governance: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct StarkSettlementVerified {
        #[key]
        pub nullifier: felt252,
        #[key]
        pub program_hash: felt252,
        pub public_inputs_hash: felt252,
        #[key]
        pub caller: ContractAddress,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        governance: ContractAddress,
        verifier_contract: ContractAddress,
        allowed_program_hash: felt252,
        min_proof_felts: u32,
    ) {
        let this_contract = get_contract_address();
        assert(!governance.is_zero(), 'ZERO_GOVERNANCE');
        assert(governance != this_contract, 'SELF_GOVERNANCE');
        assert(!verifier_contract.is_zero(), 'ZERO_VERIFIER');
        assert(verifier_contract != this_contract, 'SELF_VERIFIER');
        assert(governance != verifier_contract, 'GOV_EQUALS_VERIFIER');
        assert(allowed_program_hash != 0, 'ZERO_PROGRAM_HASH');
        assert(min_proof_felts >= MIN_ALLOWED_PROOF_FELTS, 'PROOF_FLOOR_TOO_SMALL');
        assert(min_proof_felts <= MAX_ALLOWED_PROOF_FELTS, 'PROOF_FLOOR_TOO_LARGE');

        self.governance.write(governance);
        self.pending_governance.write(Zero::zero());
        self.verifier_contract.write(verifier_contract);
        self.allowed_program_hash.write(allowed_program_hash);
        self.min_proof_felts.write(min_proof_felts);
        self.paused.write(false);
    }

    #[abi(embed_v0)]
    impl StarkSettlementGateImpl of super::IStarkSettlementGate<ContractState> {
        fn settle_stark_proof(
            ref self: ContractState,
            public_inputs: Span<felt252>,
            proof: Span<felt252>,
        ) -> felt252 {
            assert(!self.paused.read(), 'SETTLEMENT_PAUSED');
            assert(public_inputs.len() > 0, 'EMPTY_PUBLIC_INPUTS');
            assert(public_inputs.len() <= MAX_PUBLIC_INPUTS_FELTS, 'TOO_MANY_PUBLIC_INPUTS');
            assert(proof.len() >= self.min_proof_felts.read(), 'PROOF_TOO_SHORT');
            assert(proof.len() <= MAX_ALLOWED_PROOF_FELTS, 'PROOF_TOO_LARGE');

            let program_hash = self.allowed_program_hash.read();
            let public_inputs_hash = poseidon_hash_span(public_inputs);
            assert(public_inputs_hash != 0, 'ZERO_PUBLIC_INPUTS_HASH');
            let chain_id = get_tx_info().unbox().chain_id;
            assert(chain_id != 0, 'ZERO_CHAIN_ID');
            let this_addr: felt252 = get_contract_address().into();

            let nullifier = poseidon_hash_span(
                array![DOMAIN_TAG, chain_id, this_addr, program_hash, public_inputs_hash].span(),
            );
            assert(!self.consumed_nullifiers.read(nullifier), 'NULLIFIER_ALREADY_CONSUMED');

            // Checks-Effects-Interactions: mark nullifier consumed before external verifier call;
            // Starknet reverts all state changes atomically if verification fails.
            self.consumed_nullifiers.write(nullifier, true);

            let verifier = IHashStarkVerifierDispatcher {
                contract_address: self.verifier_contract.read(),
            };
            let ok = verifier.verify_stark_proof(program_hash, public_inputs_hash, proof);
            assert(ok, 'STARK_PROOF_INVALID');

            self.emit(StarkSettlementVerified {
                nullifier,
                program_hash,
                public_inputs_hash,
                caller: get_caller_address(),
            });
            nullifier
        }

        fn pause(ref self: ContractState) {
            assert(get_caller_address() == self.governance.read(), 'ONLY_GOVERNANCE');
            assert(!self.paused.read(), 'ALREADY_PAUSED');
            self.paused.write(true);
            self.emit(PauseStateChanged { paused: true, caller: get_caller_address() });
        }

        fn unpause(ref self: ContractState) {
            assert(get_caller_address() == self.governance.read(), 'ONLY_GOVERNANCE');
            assert(self.paused.read(), 'NOT_PAUSED');
            self.paused.write(false);
            self.emit(PauseStateChanged { paused: false, caller: get_caller_address() });
        }

        fn propose_governance(ref self: ContractState, new_governance: ContractAddress) {
            let caller = get_caller_address();
            assert(caller == self.governance.read(), 'ONLY_GOVERNANCE');
            assert(!new_governance.is_zero(), 'ZERO_GOVERNANCE');
            assert(new_governance != caller, 'ALREADY_GOVERNANCE');
            assert(new_governance != get_contract_address(), 'SELF_GOVERNANCE');
            assert(new_governance != self.verifier_contract.read(), 'GOV_EQUALS_VERIFIER');
            self.pending_governance.write(new_governance);
            self.emit(GovernanceProposed {
                current_governance: caller,
                proposed_governance: new_governance,
            });
        }

        fn cancel_governance_proposal(ref self: ContractState) {
            let caller = get_caller_address();
            assert(caller == self.governance.read(), 'ONLY_GOVERNANCE');
            let pending = self.pending_governance.read();
            assert(!pending.is_zero(), 'NO_PENDING_GOVERNANCE');
            self.pending_governance.write(Zero::zero());
            self.emit(GovernanceProposalCancelled {
                current_governance: caller,
                cancelled_governance: pending,
            });
        }

        fn accept_governance(ref self: ContractState) {
            let caller = get_caller_address();
            let pending = self.pending_governance.read();
            assert(!pending.is_zero() && caller == pending, 'ONLY_PENDING_GOVERNANCE');
            let prev = self.governance.read();
            self.governance.write(pending);
            self.pending_governance.write(Zero::zero());
            self.emit(GovernanceAccepted {
                previous_governance: prev,
                new_governance: pending,
            });
        }

        fn get_governance(self: @ContractState) -> ContractAddress {
            self.governance.read()
        }

        fn get_pending_governance(self: @ContractState) -> ContractAddress {
            self.pending_governance.read()
        }

        fn get_verifier_contract(self: @ContractState) -> ContractAddress {
            self.verifier_contract.read()
        }

        fn get_allowed_program_hash(self: @ContractState) -> felt252 {
            self.allowed_program_hash.read()
        }

        fn get_min_proof_felts(self: @ContractState) -> u32 {
            self.min_proof_felts.read()
        }

        fn is_nullifier_consumed(self: @ContractState, nullifier: felt252) -> bool {
            self.consumed_nullifiers.read(nullifier)
        }

        fn is_paused(self: @ContractState) -> bool {
            self.paused.read()
        }
    }
}
