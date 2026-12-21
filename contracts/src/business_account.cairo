#[starknet::contract]
pub mod ObibaBusinessAccount {
    use core::num::traits::Zero;
    use core::poseidon::poseidon_hash_span;
    use starknet::account::Call;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::syscalls::call_contract_syscall;
    use starknet::{
        ContractAddress, SyscallResultTrait, get_block_timestamp, get_caller_address,
        get_contract_address, get_tx_info,
    };
    use super::super::interfaces::{ITokenDispatcher, ITokenDispatcherTrait};
    use super::super::roles::{ACTION_GRACE_PERIOD, MAX_TIMELOCK_DELAY, MIN_TIMELOCK_DELAY};

    pub const ROLE_ADMIN: u8 = 1;
    pub const ROLE_MAKER: u8 = 2;
    pub const ROLE_CHECKER: u8 = 4;
    pub const ROLE_VIEWER: u8 = 8;
    pub const ROLE_PAUSER: u8 = 16;
    const MAX_ROLE_MASK: u8 = 31;
    const CLASS_BUSINESS: u8 = 2;
    const SECONDS_PER_DAY: u64 = 86400;

    #[derive(Copy, Drop, Serde, starknet::Store)]
    pub struct Proposal {
        pub maker: ContractAddress,
        pub to: ContractAddress,
        pub selector: felt252,
        pub calldata_hash: felt252,
        pub public_amount: u256,
        pub expires_at: u64,
        pub policy_epoch: u64,
        pub approvals: u32,
        pub executed: bool,
        pub cancelled: bool,
    }

    #[derive(Copy, Drop, Serde, starknet::Store)]
    pub struct PolicyAction {
        pub proposer: ContractAddress,
        pub approver: ContractAddress,
        pub eta: u64,
        pub expires_at: u64,
        pub executed: bool,
        pub cancelled: bool,
    }

    #[storage]
    struct Storage {
        roles: Map<ContractAddress, u8>,
        admin_count: u32,
        checker_count: u32,
        checker_threshold: u32,
        policy_delay: u64,
        policy_epoch: u64,
        policy_actions: Map<felt252, PolicyAction>,
        bound_asset: ContractAddress,
        bound_gateway: ContractAddress,
        bound_ledger: ContractAddress,
        allowlisted_pool: ContractAddress,
        daily_public_cap: u256,
        daily_public_used: Map<u64, u256>,
        next_proposal_id: u64,
        proposals: Map<u64, Proposal>,
        approved_by: Map<(u64, ContractAddress), bool>,
        paused: bool,
        busy: bool,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        RoleUpdated: RoleUpdated,
        MemberRevoked: MemberRevoked,
        ThresholdUpdated: ThresholdUpdated,
        DailyCapUpdated: DailyCapUpdated,
        PolicyEpochBumped: PolicyEpochBumped,
        PolicyActionProposed: PolicyActionProposed,
        PolicyActionApproved: PolicyActionApproved,
        PolicyActionCancelled: PolicyActionCancelled,
        ProposalCreated: ProposalCreated,
        ProposalApproved: ProposalApproved,
        ProposalCancelled: ProposalCancelled,
        ProposalExecuted: ProposalExecuted,
        Paused: Paused,
    }

    #[derive(Drop, starknet::Event)]
    pub struct RoleUpdated {
        #[key]
        pub member: ContractAddress,
        pub role_mask: u8,
    }

    #[derive(Drop, starknet::Event)]
    pub struct MemberRevoked {
        #[key]
        pub member: ContractAddress,
        pub by: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ThresholdUpdated {
        pub threshold: u32,
    }

    #[derive(Drop, starknet::Event)]
    pub struct DailyCapUpdated {
        pub cap: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct PolicyEpochBumped {
        pub epoch: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct PolicyActionProposed {
        #[key]
        pub action_hash: felt252,
        pub proposer: ContractAddress,
        pub eta: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct PolicyActionApproved {
        #[key]
        pub action_hash: felt252,
        pub approver: ContractAddress,
        pub eta: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct PolicyActionCancelled {
        #[key]
        pub action_hash: felt252,
        pub actor: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ProposalCreated {
        #[key]
        pub proposal_id: u64,
        #[key]
        pub maker: ContractAddress,
        pub to: ContractAddress,
        pub selector: felt252,
        pub calldata_hash: felt252,
        pub public_amount: u256,
        pub expires_at: u64,
        pub policy_epoch: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ProposalApproved {
        #[key]
        pub proposal_id: u64,
        #[key]
        pub checker: ContractAddress,
        pub approvals: u32,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ProposalCancelled {
        #[key]
        pub proposal_id: u64,
        pub actor: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ProposalExecuted {
        #[key]
        pub proposal_id: u64,
        pub executor: ContractAddress,
        pub effective_outflow: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Paused {
        pub paused: bool,
        pub actor: ContractAddress,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        admin: ContractAddress,
        maker: ContractAddress,
        checker: ContractAddress,
        checker_threshold: u32,
        bound_asset: ContractAddress,
        bound_gateway: ContractAddress,
        bound_ledger: ContractAddress,
        daily_public_cap: u256,
        policy_delay: u64,
    ) {
        assert(
            !admin.is_zero()
                && !maker.is_zero()
                && !checker.is_zero()
                && maker != checker
                && checker_threshold == 1
                && !bound_asset.is_zero()
                && !bound_gateway.is_zero()
                && !bound_ledger.is_zero()
                && bound_gateway != bound_ledger
                && bound_asset != bound_gateway
                && bound_asset != bound_ledger
                && daily_public_cap > 0
                && policy_delay >= MIN_TIMELOCK_DELAY
                && policy_delay <= MAX_TIMELOCK_DELAY,
            'config',
        );
        self.roles.write(admin, ROLE_ADMIN);
        self.admin_count.write(1);
        let maker_role = self.roles.read(maker) | ROLE_MAKER;
        self.roles.write(maker, maker_role);
        let checker_role = self.roles.read(checker) | ROLE_CHECKER;
        self.roles.write(checker, checker_role);
        self.checker_count.write(1);
        self.checker_threshold.write(checker_threshold);
        self.policy_delay.write(policy_delay);
        self.policy_epoch.write(1);
        self.bound_asset.write(bound_asset);
        self.bound_gateway.write(bound_gateway);
        self.bound_ledger.write(bound_ledger);
        self.daily_public_cap.write(daily_public_cap);
        self.next_proposal_id.write(1);
    }

    fn has_role(self: @ContractState, actor: ContractAddress, role: u8) -> bool {
        (self.roles.read(actor) & role) != 0
    }

    fn only_admin(self: @ContractState) {
        assert(has_role(self, get_caller_address(), ROLE_ADMIN), 'admin');
    }

    fn bump_epoch(ref self: ContractState) {
        let next = self.policy_epoch.read() + 1;
        self.policy_epoch.write(next);
        self.emit(PolicyEpochBumped { epoch: next });
    }

    fn policy_hash(tag: felt252, nonce: u64, mut params: Array<felt252>) -> felt252 {
        let mut data: Array<felt252> = array![
            'OBIBA_BIZ_V1',
            tag,
            get_tx_info().unbox().chain_id,
            get_contract_address().into(),
            nonce.into(),
        ];
        let mut i = 0;
        while i < params.len() {
            data.append(*params.at(i));
            i += 1;
        };
        poseidon_hash_span(data.span())
    }

    fn consume_policy_action(ref self: ContractState, action_hash: felt252) {
        let mut a = self.policy_actions.read(action_hash);
        let now = get_block_timestamp();
        assert(!a.proposer.is_zero() && !a.executed && !a.cancelled, 'unapproved');
        if self.admin_count.read() >= 2 {
            assert(!a.approver.is_zero() && a.approver != a.proposer, 'second admin');
        }
        assert(a.eta != 0 && now >= a.eta && now <= a.expires_at, 'timelock');
        a.executed = true;
        self.policy_actions.write(action_hash, a);
    }

    #[external(v0)]
    fn propose_policy_action(ref self: ContractState, action_hash: felt252) {
        only_admin(@self);
        assert(action_hash != 0, 'action');
        let existing = self.policy_actions.read(action_hash);
        assert(existing.proposer.is_zero(), 'exists');
        let proposer = get_caller_address();
        let now = get_block_timestamp();
        let (eta, expires_at) = if self.admin_count.read() == 1 {
            let e = now + self.policy_delay.read();
            (e, e + ACTION_GRACE_PERIOD)
        } else {
            (0_u64, 0_u64)
        };
        self.policy_actions.write(
            action_hash,
            PolicyAction {
                proposer, approver: Zero::zero(), eta, expires_at, executed: false, cancelled: false,
            },
        );
        self.emit(PolicyActionProposed { action_hash, proposer, eta });
    }

    #[external(v0)]
    fn approve_policy_action(ref self: ContractState, action_hash: felt252) {
        only_admin(@self);
        let approver = get_caller_address();
        let mut a = self.policy_actions.read(action_hash);
        assert(
            !a.proposer.is_zero()
                && a.approver.is_zero()
                && a.proposer != approver
                && !a.executed
                && !a.cancelled,
            'action',
        );
        let eta = get_block_timestamp() + self.policy_delay.read();
        a.approver = approver;
        a.eta = eta;
        a.expires_at = eta + ACTION_GRACE_PERIOD;
        self.policy_actions.write(action_hash, a);
        self.emit(PolicyActionApproved { action_hash, approver, eta });
    }

    #[external(v0)]
    fn cancel_policy_action(ref self: ContractState, action_hash: felt252) {
        let caller = get_caller_address();
        assert(has_role(@self, caller, ROLE_ADMIN | ROLE_PAUSER), 'auth');
        let mut a = self.policy_actions.read(action_hash);
        assert(!a.proposer.is_zero() && !a.executed && !a.cancelled, 'action');
        a.cancelled = true;
        self.policy_actions.write(action_hash, a);
        self.emit(PolicyActionCancelled { action_hash, actor: caller });
    }

    #[external(v0)]
    fn execute_set_role(
        ref self: ContractState, nonce: u64, member: ContractAddress, role_mask: u8,
    ) {
        only_admin(@self);
        assert(
            !member.is_zero()
                && member != get_contract_address()
                && role_mask <= MAX_ROLE_MASK
                && ((role_mask & ROLE_MAKER) == 0 || (role_mask & ROLE_CHECKER) == 0),
            'role',
        );
        let h = policy_hash('SET_ROLE', nonce, array![member.into(), role_mask.into()]);
        consume_policy_action(ref self, h);
        let prev = self.roles.read(member);
        let was_admin = (prev & ROLE_ADMIN) != 0;
        let is_admin = (role_mask & ROLE_ADMIN) != 0;
        if was_admin && !is_admin {
            let count = self.admin_count.read();
            assert(count > 1, 'last admin');
            self.admin_count.write(count - 1);
        } else if !was_admin && is_admin {
            self.admin_count.write(self.admin_count.read() + 1);
        }
        let was_checker = (prev & ROLE_CHECKER) != 0;
        let is_checker = (role_mask & ROLE_CHECKER) != 0;
        if was_checker && !is_checker {
            let count = self.checker_count.read();
            assert(count > self.checker_threshold.read(), 'threshold');
            self.checker_count.write(count - 1);
        } else if !was_checker && is_checker {
            self.checker_count.write(self.checker_count.read() + 1);
        }
        let was_maker = (prev & ROLE_MAKER) != 0;
        let is_maker = (role_mask & ROLE_MAKER) != 0;
        self.roles.write(member, role_mask);
        if (was_checker && !is_checker) || (was_maker && !is_maker) {
            bump_epoch(ref self);
        }
        self.emit(RoleUpdated { member, role_mask });
    }

    #[external(v0)]
    fn revoke_member(ref self: ContractState, member: ContractAddress) {
        only_admin(@self);
        assert(!member.is_zero(), 'member');
        let prev = self.roles.read(member);
        let revocable = ROLE_MAKER | ROLE_CHECKER | ROLE_VIEWER | ROLE_PAUSER;
        let cleared = prev & revocable;
        assert(cleared != 0, 'none');
        if (cleared & ROLE_CHECKER) != 0 {
            let count = self.checker_count.read();
            if count > 0 {
                self.checker_count.write(count - 1);
            }
        }
        let next = prev & (~revocable);
        self.roles.write(member, next);
        if (cleared & (ROLE_MAKER | ROLE_CHECKER)) != 0 {
            bump_epoch(ref self);
        }
        self.emit(MemberRevoked { member, by: get_caller_address() });
        self.emit(RoleUpdated { member, role_mask: next });
    }

    #[external(v0)]
    fn execute_set_threshold(ref self: ContractState, nonce: u64, threshold: u32) {
        only_admin(@self);
        assert(threshold >= 1 && threshold <= self.checker_count.read(), 'threshold');
        let h = policy_hash('SET_THRESHOLD', nonce, array![threshold.into()]);
        consume_policy_action(ref self, h);
        self.checker_threshold.write(threshold);
        self.emit(ThresholdUpdated { threshold });
    }

    #[external(v0)]
    fn lower_daily_public_cap(ref self: ContractState, new_cap: u256) {
        only_admin(@self);
        assert(new_cap > 0 && new_cap < self.daily_public_cap.read(), 'cap');
        self.daily_public_cap.write(new_cap);
        self.emit(DailyCapUpdated { cap: new_cap });
    }

    #[external(v0)]
    fn execute_set_daily_public_cap(ref self: ContractState, nonce: u64, cap: u256) {
        only_admin(@self);
        assert(cap > 0, 'cap');
        let h = policy_hash('SET_CAP', nonce, array![cap.low.into(), cap.high.into()]);
        consume_policy_action(ref self, h);
        self.daily_public_cap.write(cap);
        self.emit(DailyCapUpdated { cap });
    }

    #[external(v0)]
    fn pause(ref self: ContractState) {
        let caller = get_caller_address();
        assert(has_role(@self, caller, ROLE_ADMIN | ROLE_PAUSER), 'auth');
        self.paused.write(true);
        self.emit(Paused { paused: true, actor: caller });
    }

    #[external(v0)]
    fn execute_unpause(ref self: ContractState, nonce: u64) {
        only_admin(@self);
        let h = policy_hash('UNPAUSE', nonce, array![]);
        consume_policy_action(ref self, h);
        self.paused.write(false);
        self.emit(Paused { paused: false, actor: get_caller_address() });
    }

    #[external(v0)]
    fn execute_set_allowlisted_pool(
        ref self: ContractState, nonce: u64, pool: ContractAddress,
    ) {
        only_admin(@self);
        assert(
            pool != get_contract_address()
                && pool != self.bound_asset.read()
                && pool != self.bound_ledger.read(),
            'pool',
        );
        let h = policy_hash('SET_POOL', nonce, array![pool.into()]);
        consume_policy_action(ref self, h);
        self.allowlisted_pool.write(pool);
    }

    #[external(v0)]
    fn invalidate_pending_proposals(ref self: ContractState) {
        let caller = get_caller_address();
        assert(has_role(@self, caller, ROLE_ADMIN | ROLE_PAUSER), 'auth');
        bump_epoch(ref self);
    }

    #[external(v0)]
    fn propose_payment(
        ref self: ContractState,
        to: ContractAddress,
        selector: felt252,
        calldata_hash: felt252,
        public_amount: u256,
        expires_at: u64,
    ) -> u64 {
        let maker = get_caller_address();
        assert(!self.paused.read(), 'paused');
        assert(has_role(@self, maker, ROLE_MAKER), 'maker');
        assert(
            !to.is_zero()
                && to != get_contract_address()
                && to != self.bound_ledger.read()
                && selector != 0
                && expires_at > get_block_timestamp(),
            'proposal',
        );
        let id = self.next_proposal_id.read();
        let epoch = self.policy_epoch.read();
        self.next_proposal_id.write(id + 1);
        self.proposals.write(
            id,
            Proposal {
                maker,
                to,
                selector,
                calldata_hash,
                public_amount,
                expires_at,
                policy_epoch: epoch,
                approvals: 0,
                executed: false,
                cancelled: false,
            },
        );
        self.emit(
            ProposalCreated {
                proposal_id: id,
                maker,
                to,
                selector,
                calldata_hash,
                public_amount,
                expires_at,
                policy_epoch: epoch,
            },
        );
        id
    }

    #[external(v0)]
    fn approve_payment(ref self: ContractState, proposal_id: u64) {
        let checker = get_caller_address();
        assert(!self.paused.read(), 'paused');
        assert(has_role(@self, checker, ROLE_CHECKER), 'checker');
        let mut p = self.proposals.read(proposal_id);
        assert(
            !p.maker.is_zero()
                && !p.executed
                && !p.cancelled
                && p.policy_epoch == self.policy_epoch.read()
                && has_role(@self, p.maker, ROLE_MAKER)
                && get_block_timestamp() <= p.expires_at,
            'state',
        );
        assert(checker != p.maker, 'same actor');
        assert(!self.approved_by.read((proposal_id, checker)), 'approved');
        self.approved_by.write((proposal_id, checker), true);
        p.approvals += 1;
        self.proposals.write(proposal_id, p);
        self.emit(ProposalApproved { proposal_id, checker, approvals: p.approvals });
    }

    #[external(v0)]
    fn cancel_payment(ref self: ContractState, proposal_id: u64) {
        let actor = get_caller_address();
        let mut p = self.proposals.read(proposal_id);
        assert(!p.maker.is_zero() && !p.executed && !p.cancelled, 'state');
        assert(actor == p.maker || has_role(@self, actor, ROLE_ADMIN | ROLE_PAUSER), 'auth');
        p.cancelled = true;
        self.proposals.write(proposal_id, p);
        self.emit(ProposalCancelled { proposal_id, actor });
    }

    #[external(v0)]
    fn execute_payment(ref self: ContractState, proposal_id: u64, call: Call) -> Span<felt252> {
        let executor = get_caller_address();
        assert(!self.paused.read() && !self.busy.read(), 'closed');
        assert(has_role(@self, executor, ROLE_ADMIN | ROLE_MAKER | ROLE_CHECKER), 'auth');
        let mut p = self.proposals.read(proposal_id);
        assert(
            !p.maker.is_zero()
                && !p.executed
                && !p.cancelled
                && p.policy_epoch == self.policy_epoch.read()
                && has_role(@self, p.maker, ROLE_MAKER)
                && get_block_timestamp() <= p.expires_at
                && p.approvals >= self.checker_threshold.read(),
            'unapproved',
        );
        assert(
            call.to == p.to
                && call.to != get_contract_address()
                && call.to != self.bound_ledger.read()
                && call.selector == p.selector
                && poseidon_hash_span(call.calldata) == p.calldata_hash,
            'mismatch',
        );
        if call.to == self.bound_asset.read() && call.selector == selector!("approve") {
            assert(call.calldata.len() >= 1, 'spender');
            let spender: ContractAddress = (*call.calldata.at(0)).try_into().expect('spender');
            let pool = self.allowlisted_pool.read();
            assert(
                spender == self.bound_gateway.read() || (!pool.is_zero() && spender == pool),
                'spender',
            );
        }
        self.busy.write(true);
        let me = get_contract_address();
        let tok = ITokenDispatcher { contract_address: self.bound_asset.read() };
        let asset_before = tok.balance_of(me);
        p.executed = true;
        self.proposals.write(proposal_id, p);
        let res = call_contract_syscall(call.to, call.selector, call.calldata).unwrap_syscall();
        let asset_after = tok.balance_of(me);
        let actual_outflow = if asset_before > asset_after {
            asset_before - asset_after
        } else {
            0
        };
        let effective = if actual_outflow > p.public_amount {
            actual_outflow
        } else {
            p.public_amount
        };
        if effective > 0 {
            let day = get_block_timestamp() / SECONDS_PER_DAY;
            let cap = self.daily_public_cap.read();
            let used = self.daily_public_used.read(day);
            assert(effective <= cap && cap - used >= effective, 'daily cap');
            self.daily_public_used.write(day, used + effective);
        }
        self.emit(ProposalExecuted { proposal_id, executor, effective_outflow: effective });
        self.busy.write(false);
        res
    }

    #[external(v0)]
    fn account_class(self: @ContractState) -> u8 {
        CLASS_BUSINESS
    }

    #[external(v0)]
    fn get_role(self: @ContractState, member: ContractAddress) -> u8 {
        self.roles.read(member)
    }

    #[external(v0)]
    fn is_viewer(self: @ContractState, member: ContractAddress) -> bool {
        has_role(self, member, ROLE_VIEWER)
    }

    #[external(v0)]
    fn get_proposal(self: @ContractState, proposal_id: u64) -> Proposal {
        self.proposals.read(proposal_id)
    }

    #[external(v0)]
    fn get_policy_action(self: @ContractState, action_hash: felt252) -> PolicyAction {
        self.policy_actions.read(action_hash)
    }

    #[external(v0)]
    fn get_policy(
        self: @ContractState,
    ) -> (ContractAddress, ContractAddress, ContractAddress, u32, u32, u256, u64, u64, bool) {
        (
            self.bound_asset.read(),
            self.bound_gateway.read(),
            self.bound_ledger.read(),
            self.checker_threshold.read(),
            self.checker_count.read(),
            self.daily_public_cap.read(),
            self.policy_delay.read(),
            self.policy_epoch.read(),
            self.paused.read(),
        )
    }
}
