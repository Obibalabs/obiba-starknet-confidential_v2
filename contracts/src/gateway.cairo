#[starknet::contract]
pub mod ObibaPrivacyGateway {
    use core::num::traits::Zero;
    use core::poseidon::poseidon_hash_span;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::syscalls::{call_contract_syscall, replace_class_syscall};
    use starknet::{
        ClassHash, ContractAddress, SyscallResultTrait, get_block_timestamp, get_caller_address,
        get_contract_address, get_tx_info,
    };
    use super::super::interfaces::{
        ILedgerDispatcher, ILedgerDispatcherTrait, IObibaAccountClassDispatcher,
        IObibaAccountClassDispatcherTrait, ITokenDispatcher, ITokenDispatcherTrait,
        ITokenMetadataDispatcher, ITokenMetadataDispatcherTrait, OutsideFund, PubKey,
    };
    use super::super::roles::{
        ACTION_GRACE_PERIOD, KEY_ROTATION_WINDOW, MASK_EMERGENCY_REVOCABLE, MAX_TIMELOCK_DELAY,
        MIN_TIMELOCK_DELAY, PAUSE_ALL, PAUSE_DEPOSITS, PAUSE_KEY_OPS, PAUSE_PUBLIC_TRANSFERS,
        PAUSE_TRANSFERS, PAUSE_WITHDRAWALS, ROLE_GOV_CHECKER, ROLE_OPS_ADMIN, ROLE_OWNER,
        ROLE_RELAYER, ROLE_SECURITY_ADMIN, ROLE_SUPPORT, validate_role_combination,
    };
    use super::super::schnorr::{validate_stark_point, verify_key_possession};

    pub const CLASS_NONE: u8 = 0;
    pub const CLASS_PERSONAL: u8 = 1;
    pub const CLASS_BUSINESS: u8 = 2;
    const MAX_TONGO_UNITS: u128 = 0x100000000;
    const SECONDS_PER_DAY: u64 = 86400;

    #[derive(Copy, Drop, Serde, starknet::Store)]
    pub struct GovAction {
        pub proposer: ContractAddress,
        pub approver: ContractAddress,
        pub eta: u64,
        pub expires_at: u64,
        pub immediate: bool,
        pub executed: bool,
        pub cancelled: bool,
    }

    #[storage]
    struct Storage {
        roles: Map<ContractAddress, u8>,
        owner_count: u32,
        checker_count: u32,
        security_count: u32,
        asset: ContractAddress,
        asset_decimals: u8,
        ledger: ContractAddress,
        vault: ContractAddress,
        rate: u256,
        timelock_delay: u64,
        upgrades_frozen: bool,
        pause_mask: u8,
        personal_daily_exit_cap: u256,
        business_daily_exit_cap: u256,
        global_daily_exit_cap: u256,
        daily_account_exit: Map<(u64, ContractAddress), u256>,
        daily_global_exit: Map<u64, u256>,
        gov_actions: Map<felt252, GovAction>,
        account_class: Map<ContractAddress, u8>,
        can_shielded_fund: Map<ContractAddress, bool>,
        can_receive: Map<ContractAddress, bool>,
        blocked: Map<ContractAddress, bool>,
        owner: Map<(felt252, felt252), ContractAddress>,
        key_class: Map<(felt252, felt252), u8>,
        key_retired: Map<(felt252, felt252), bool>,
        account_key: Map<ContractAddress, PubKey>,
        registered: Map<ContractAddress, bool>,
        key_nonce: Map<ContractAddress, u64>,
        pending_key: Map<ContractAddress, PubKey>,
        rotation_eta: Map<ContractAddress, u64>,
        rotation_expires_at: Map<ContractAddress, u64>,
        op_settled: Map<(ContractAddress, felt252), bool>,
        busy: bool,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        RoleUpdated: RoleUpdated,
        EmergencyRoleRevoked: EmergencyRoleRevoked,
        AccountAdmitted: AccountAdmitted,
        AccountFrozen: AccountFrozen,
        PauseUpdated: PauseUpdated,
        SupportEscalation: SupportEscalation,
        KeyRegistered: KeyRegistered,
        KeyRotationProposed: KeyRotationProposed,
        KeyRotationCancelled: KeyRotationCancelled,
        KeyRotated: KeyRotated,
        PublicToConfidential: PublicToConfidential,
        ConfidentialTransferRouted: ConfidentialTransferRouted,
        ConfidentialRolloverRouted: ConfidentialRolloverRouted,
        ConfidentialToPublic: ConfidentialToPublic,
        PublicTransferExternal: PublicTransferExternal,
        OperationSettled: OperationSettled,
        ActionProposed: ActionProposed,
        ActionApproved: ActionApproved,
        ActionCancelled: ActionCancelled,
        CapsUpdated: CapsUpdated,
        TimelockUpdated: TimelockUpdated,
        LedgerAuditorRotated: LedgerAuditorRotated,
        ExternalTongoRevoked: ExternalTongoRevoked,
        AuthorizedPoolUpdated: AuthorizedPoolUpdated,
        Upgraded: Upgraded,
        UpgradesFrozen: UpgradesFrozen,
    }

    #[derive(Drop, starknet::Event)]
    pub struct RoleUpdated {
        #[key]
        pub actor: ContractAddress,
        pub role_mask: u8,
    }

    #[derive(Drop, starknet::Event)]
    pub struct EmergencyRoleRevoked {
        #[key]
        pub actor: ContractAddress,
        pub revoked_bits: u8,
        pub by: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct AccountAdmitted {
        #[key]
        pub account: ContractAddress,
        pub account_class: u8,
        pub can_shielded_fund: bool,
        pub can_receive: bool,
    }

    #[derive(Drop, starknet::Event)]
    pub struct AccountFrozen {
        #[key]
        pub account: ContractAddress,
        pub frozen: bool,
        pub actor: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct PauseUpdated {
        pub pause_mask: u8,
        pub actor: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct SupportEscalation {
        #[key]
        pub account: ContractAddress,
        #[key]
        pub case_id_hash: felt252,
        pub reason_hash: felt252,
        pub actor: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct KeyRegistered {
        #[key]
        pub account: ContractAddress,
        pub account_class: u8,
        pub x: felt252,
        pub y: felt252,
    }

    #[derive(Drop, starknet::Event)]
    pub struct KeyRotationProposed {
        #[key]
        pub account: ContractAddress,
        pub eta: u64,
        pub expires_at: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct KeyRotationCancelled {
        #[key]
        pub account: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct KeyRotated {
        #[key]
        pub account: ContractAddress,
        pub x: felt252,
        pub y: felt252,
    }

    #[derive(Drop, starknet::Event)]
    pub struct PublicToConfidential {
        #[key]
        pub depositor: ContractAddress,
        pub recipient_class: u8,
        pub erc20_amount: u256,
        pub tongo_units: u128,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ConfidentialTransferRouted {
        pub sender_class: u8,
        pub recipient_class: u8,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ConfidentialRolloverRouted {
        pub account_class: u8,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ConfidentialToPublic {
        #[key]
        pub account: ContractAddress,
        pub account_class: u8,
        #[key]
        pub recipient: ContractAddress,
        pub erc20_amount: u256,
        pub tongo_units: u128,
        pub full_exit: bool,
    }

    #[derive(Drop, starknet::Event)]
    pub struct PublicTransferExternal {
        #[key]
        pub sender: ContractAddress,
        pub sender_class: u8,
        #[key]
        pub recipient: ContractAddress,
        pub amount: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct OperationSettled {
        #[key]
        pub actor: ContractAddress,
        #[key]
        pub op_id: felt252,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ActionProposed {
        #[key]
        pub action_hash: felt252,
        pub proposer: ContractAddress,
        pub immediate: bool,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ActionApproved {
        #[key]
        pub action_hash: felt252,
        pub approver: ContractAddress,
        pub eta: u64,
        pub expires_at: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ActionCancelled {
        #[key]
        pub action_hash: felt252,
        pub actor: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct CapsUpdated {
        pub personal_cap: u256,
        pub business_cap: u256,
        pub global_cap: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct TimelockUpdated {
        pub delay: u64,
    }

    #[derive(Drop, starknet::Event)]
    pub struct LedgerAuditorRotated {
        pub x: felt252,
        pub y: felt252,
    }

    #[derive(Drop, starknet::Event)]
    pub struct ExternalTongoRevoked {
        pub external_tongo: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct AuthorizedPoolUpdated {
        #[key]
        pub pool: ContractAddress,
        pub allowed: bool,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Upgraded {
        pub class_hash: ClassHash,
    }

    #[derive(Drop, starknet::Event)]
    pub struct UpgradesFrozen {
        pub actor: ContractAddress,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        owner: ContractAddress,
        gov_checker: ContractAddress,
        security_admin: ContractAddress,
        ops_admin: ContractAddress,
        asset: ContractAddress,
        expected_decimals: u8,
        ledger: ContractAddress,
        vault: ContractAddress,
        timelock_delay: u64,
        personal_daily_exit_cap: u256,
        business_daily_exit_cap: u256,
        global_daily_exit_cap: u256,
    ) {
        assert(get_tx_info().unbox().chain_id == 'SN_SEPOLIA', 'testnet only');
        assert(
            !owner.is_zero()
                && !gov_checker.is_zero()
                && !security_admin.is_zero()
                && !ops_admin.is_zero()
                && owner != gov_checker
                && owner != security_admin
                && owner != ops_admin
                && gov_checker != security_admin
                && gov_checker != ops_admin
                && security_admin != ops_admin,
            'roles',
        );
        assert(
            !asset.is_zero()
                && !ledger.is_zero()
                && !vault.is_zero()
                && asset != ledger
                && asset != vault
                && ledger != vault
                && expected_decimals >= 6
                && expected_decimals <= 18
                && timelock_delay >= MIN_TIMELOCK_DELAY
                && timelock_delay <= MAX_TIMELOCK_DELAY,
            'config',
        );
        assert(
            personal_daily_exit_cap > 0
                && business_daily_exit_cap > 0
                && global_daily_exit_cap >= personal_daily_exit_cap
                && global_daily_exit_cap >= business_daily_exit_cap,
            'caps',
        );
        let actual_decimals = ITokenMetadataDispatcher { contract_address: asset }.decimals();
        assert(actual_decimals == expected_decimals, 'decimals');
        let t = ILedgerDispatcher { contract_address: ledger };
        let rate = t.get_rate();
        assert(
            t.ERC20() == asset && t.get_vault() == vault && rate > 0 && rate.high == 0, 'ledger',
        );
        self.roles.write(owner, ROLE_OWNER);
        self.roles.write(gov_checker, ROLE_GOV_CHECKER);
        self.roles.write(security_admin, ROLE_SECURITY_ADMIN);
        self.roles.write(ops_admin, ROLE_OPS_ADMIN);
        self.owner_count.write(1);
        self.checker_count.write(1);
        self.security_count.write(1);
        self.asset.write(asset);
        self.asset_decimals.write(expected_decimals);
        self.ledger.write(ledger);
        self.vault.write(vault);
        self.rate.write(rate);
        self.timelock_delay.write(timelock_delay);
        self.personal_daily_exit_cap.write(personal_daily_exit_cap);
        self.business_daily_exit_cap.write(business_daily_exit_cap);
        self.global_daily_exit_cap.write(global_daily_exit_cap);
    }

    fn has_role_internal(self: @ContractState, actor: ContractAddress, role: u8) -> bool {
        (self.roles.read(actor) & role) != 0
    }

    #[inline(never)]
    fn require_role(self: @ContractState, role_mask: u8) {
        assert((self.roles.read(get_caller_address()) & role_mask) != 0, 'auth');
    }

    #[inline(never)]
    fn require_bound_ledger(self: @ContractState) -> ILedgerDispatcher {
        let ledger = ILedgerDispatcher { contract_address: self.ledger.read() };
        assert(
            ledger.get_owner() == get_contract_address() && ledger.is_gateway_locked(),
            'ledger owner',
        );
        ledger
    }

    #[inline(never)]
    fn claim_op_id(ref self: ContractState, actor: ContractAddress, op_id: felt252) {
        assert(op_id != 0 && !self.op_settled.read((actor, op_id)), 'duplicate');
        self.op_settled.write((actor, op_id), true);
        self.emit(OperationSettled { actor, op_id });
    }

    #[inline(never)]
    fn enter_lock(ref self: ContractState) {
        assert(!self.busy.read(), 'reentrant');
        self.busy.write(true);
    }

    #[inline(never)]
    fn exit_lock(ref self: ContractState) {
        self.busy.write(false);
    }

    #[inline(never)]
    fn assert_not_system_addr(self: @ContractState, addr: ContractAddress) {
        assert(
            !addr.is_zero()
                && addr != get_contract_address()
                && addr != self.asset.read()
                && addr != self.ledger.read()
                && addr != self.vault.read(),
            'addr',
        );
    }

    #[inline(never)]
    fn domain_action_hash(tag: felt252, nonce: u64, params: Span<felt252>) -> felt252 {
        let mut data: Array<felt252> = array![
            'OBIBA_GOV_V1',
            tag,
            get_tx_info().unbox().chain_id,
            get_contract_address().into(),
            nonce.into(),
        ];
        data.append_span(params);
        poseidon_hash_span(data.span())
    }

    #[inline(never)]
    fn consume_gov_action(ref self: ContractState, action_hash: felt252, require_timelock: bool) {
        let mut a = self.gov_actions.read(action_hash);
        let now = get_block_timestamp();
        assert(
            !a.proposer.is_zero()
                && !a.approver.is_zero()
                && a.proposer != a.approver
                && !a.executed
                && !a.cancelled,
            'unapproved',
        );
        if require_timelock {
            assert(!a.immediate, 'timelock');
        }
        assert(now >= a.eta && now <= a.expires_at, 'timelock');
        a.executed = true;
        self.gov_actions.write(action_hash, a);
    }

    #[inline(never)]
    fn gov_gate(
        ref self: ContractState,
        tag: felt252,
        nonce: u64,
        params: Span<felt252>,
        require_timelock: bool,
    ) {
        require_role(@self, ROLE_OWNER | ROLE_GOV_CHECKER);
        let h = domain_action_hash(tag, nonce, params);
        consume_gov_action(ref self, h, require_timelock);
    }

    #[inline(never)]
    fn enforce_daily_exit_cap(ref self: ContractState, account: ContractAddress, amount: u256) {
        let cls = self.account_class.read(account);
        assert(cls == CLASS_PERSONAL || cls == CLASS_BUSINESS, 'class');
        let day = get_block_timestamp() / SECONDS_PER_DAY;
        let acc_cap = if cls == CLASS_BUSINESS {
            self.business_daily_exit_cap.read()
        } else {
            self.personal_daily_exit_cap.read()
        };
        let used_acc = self.daily_account_exit.read((day, account));
        assert(amount <= acc_cap && acc_cap - used_acc >= amount, 'account cap');
        let global_cap = self.global_daily_exit_cap.read();
        let used_global = self.daily_global_exit.read(day);
        assert(amount <= global_cap && global_cap - used_global >= amount, 'global cap');
        self.daily_account_exit.write((day, account), used_acc + amount);
        self.daily_global_exit.write(day, used_global + amount);
    }

    #[inline(never)]
    fn check_dest(self: @ContractState, to: ContractAddress) {
        assert_not_system_addr(self, to);
        assert(!self.blocked.read(to), 'dest');
    }

    #[inline(never)]
    fn apply_role_mask(ref self: ContractState, actor: ContractAddress, new_mask: u8) {
        assert_not_system_addr(@self, actor);
        validate_role_combination(new_mask);
        let prev = self.roles.read(actor);
        let was_owner = (prev & ROLE_OWNER) != 0;
        let is_owner = (new_mask & ROLE_OWNER) != 0;
        if was_owner && !is_owner {
            let c = self.owner_count.read();
            assert(c > 1, 'last owner');
            self.owner_count.write(c - 1);
        } else if !was_owner && is_owner {
            self.owner_count.write(self.owner_count.read() + 1);
        }
        let was_checker = (prev & ROLE_GOV_CHECKER) != 0;
        let is_checker = (new_mask & ROLE_GOV_CHECKER) != 0;
        if was_checker && !is_checker {
            let c = self.checker_count.read();
            assert(c > 1, 'last checker');
            self.checker_count.write(c - 1);
        } else if !was_checker && is_checker {
            self.checker_count.write(self.checker_count.read() + 1);
        }
        let was_sec = (prev & ROLE_SECURITY_ADMIN) != 0;
        let is_sec = (new_mask & ROLE_SECURITY_ADMIN) != 0;
        if was_sec && !is_sec {
            let c = self.security_count.read();
            assert(c > 1, 'last security');
            self.security_count.write(c - 1);
        } else if !was_sec && is_sec {
            self.security_count.write(self.security_count.read() + 1);
        }
        self.roles.write(actor, new_mask);
        self.emit(RoleUpdated { actor, role_mask: new_mask });
    }

    #[external(v0)]
    fn propose_action(ref self: ContractState, action_hash: felt252, immediate: bool) {
        require_role(@self, ROLE_OWNER);
        assert(action_hash != 0, 'action');
        let existing = self.gov_actions.read(action_hash);
        assert(existing.proposer.is_zero(), 'exists');
        let proposer = get_caller_address();
        self.gov_actions.write(
            action_hash,
            GovAction {
                proposer,
                approver: Zero::zero(),
                eta: 0,
                expires_at: 0,
                immediate,
                executed: false,
                cancelled: false,
            },
        );
        self.emit(ActionProposed { action_hash, proposer, immediate });
    }

    #[external(v0)]
    fn approve_action(ref self: ContractState, action_hash: felt252) {
        require_role(@self, ROLE_GOV_CHECKER);
        let approver = get_caller_address();
        let mut a = self.gov_actions.read(action_hash);
        assert(
            !a.proposer.is_zero()
                && a.approver.is_zero()
                && a.proposer != approver
                && !a.executed
                && !a.cancelled,
            'action',
        );
        let now = get_block_timestamp();
        let eta = if a.immediate {
            now
        } else {
            now + self.timelock_delay.read()
        };
        let expires_at = eta + ACTION_GRACE_PERIOD;
        a.approver = approver;
        a.eta = eta;
        a.expires_at = expires_at;
        self.gov_actions.write(action_hash, a);
        self.emit(ActionApproved { action_hash, approver, eta, expires_at });
    }

    #[external(v0)]
    fn cancel_action(ref self: ContractState, action_hash: felt252) {
        require_role(@self, ROLE_OWNER | ROLE_GOV_CHECKER | ROLE_SECURITY_ADMIN);
        let mut a = self.gov_actions.read(action_hash);
        assert(!a.proposer.is_zero() && !a.executed && !a.cancelled, 'action');
        a.cancelled = true;
        self.gov_actions.write(action_hash, a);
        self.emit(ActionCancelled { action_hash, actor: get_caller_address() });
    }

    #[external(v0)]
    fn execute_set_role(
        ref self: ContractState, nonce: u64, actor: ContractAddress, new_mask: u8,
    ) {
        gov_gate(ref self, 'SET_ROLE', nonce, array![actor.into(), new_mask.into()].span(), true);
        apply_role_mask(ref self, actor, new_mask);
    }

    #[external(v0)]
    fn emergency_revoke_role(ref self: ContractState, actor: ContractAddress, revoke_bits: u8) {
        require_role(@self, ROLE_SECURITY_ADMIN | ROLE_OWNER);
        let safe_bits = revoke_bits & MASK_EMERGENCY_REVOCABLE;
        assert(!actor.is_zero() && safe_bits != 0, 'role');
        let prev = self.roles.read(actor);
        let cleared = prev & safe_bits;
        assert(cleared != 0, 'none');
        let next = prev & (~safe_bits);
        self.roles.write(actor, next);
        self.emit(EmergencyRoleRevoked { actor, revoked_bits: cleared, by: get_caller_address() });
        self.emit(RoleUpdated { actor, role_mask: next });
    }

    #[external(v0)]
    fn set_relayer(ref self: ContractState, relayer: ContractAddress, allowed: bool) {
        require_role(@self, ROLE_OPS_ADMIN | ROLE_OWNER);
        assert_not_system_addr(@self, relayer);
        let prev = self.roles.read(relayer);
        if allowed {
            assert(prev == 0 || prev == ROLE_RELAYER, 'relayer sod');
            self.roles.write(relayer, ROLE_RELAYER);
            self.emit(RoleUpdated { actor: relayer, role_mask: ROLE_RELAYER });
        } else {
            assert((prev & ROLE_RELAYER) != 0, 'none');
            let next = prev & (~ROLE_RELAYER);
            self.roles.write(relayer, next);
            self.emit(RoleUpdated { actor: relayer, role_mask: next });
        }
    }

    #[external(v0)]
    fn pause(ref self: ContractState, mask: u8) {
        require_role(@self, ROLE_SECURITY_ADMIN | ROLE_OWNER);
        let add = mask & PAUSE_ALL;
        assert(add != 0, 'mask');
        let next = self.pause_mask.read() | add;
        self.pause_mask.write(next);
        self.emit(PauseUpdated { pause_mask: next, actor: get_caller_address() });
    }

    #[external(v0)]
    fn execute_unpause(ref self: ContractState, nonce: u64, clear_mask: u8) {
        let clear = clear_mask & PAUSE_ALL;
        assert(clear != 0, 'mask');
        gov_gate(ref self, 'UNPAUSE', nonce, array![clear.into()].span(), false);
        let next = self.pause_mask.read() & (~clear);
        self.pause_mask.write(next);
        self.emit(PauseUpdated { pause_mask: next, actor: get_caller_address() });
    }

    #[external(v0)]
    fn freeze(ref self: ContractState, who: ContractAddress) {
        require_role(@self, ROLE_SECURITY_ADMIN | ROLE_OWNER);
        assert_not_system_addr(@self, who);
        self.blocked.write(who, true);
        self.emit(AccountFrozen { account: who, frozen: true, actor: get_caller_address() });
    }

    #[external(v0)]
    fn execute_unfreeze(ref self: ContractState, nonce: u64, who: ContractAddress) {
        assert(!who.is_zero(), 'account');
        gov_gate(ref self, 'UNFREEZE', nonce, array![who.into()].span(), false);
        self.blocked.write(who, false);
        self.emit(AccountFrozen { account: who, frozen: false, actor: get_caller_address() });
    }

    #[external(v0)]
    fn execute_set_caps(
        ref self: ContractState,
        nonce: u64,
        personal_cap: u256,
        business_cap: u256,
        global_cap: u256,
    ) {
        assert(
            personal_cap > 0
                && business_cap > 0
                && global_cap >= personal_cap
                && global_cap >= business_cap,
            'caps',
        );
        gov_gate(
            ref self,
            'SET_CAPS',
            nonce,
            array![
                personal_cap.low.into(),
                personal_cap.high.into(),
                business_cap.low.into(),
                business_cap.high.into(),
                global_cap.low.into(),
                global_cap.high.into(),
            ]
                .span(),
            true,
        );
        self.personal_daily_exit_cap.write(personal_cap);
        self.business_daily_exit_cap.write(business_cap);
        self.global_daily_exit_cap.write(global_cap);
        self.emit(CapsUpdated { personal_cap, business_cap, global_cap });
    }

    #[external(v0)]
    fn execute_set_timelock_delay(ref self: ContractState, nonce: u64, new_delay: u64) {
        assert(new_delay >= MIN_TIMELOCK_DELAY && new_delay <= MAX_TIMELOCK_DELAY, 'delay');
        gov_gate(ref self, 'SET_DELAY', nonce, array![new_delay.into()].span(), true);
        self.timelock_delay.write(new_delay);
        self.emit(TimelockUpdated { delay: new_delay });
    }

    #[external(v0)]
    fn execute_rotate_ledger_auditor(
        ref self: ContractState, nonce: u64, x: felt252, y: felt252,
    ) {
        enter_lock(ref self);
        let _ = validate_stark_point(x, y);
        gov_gate(ref self, 'ROTATE_AUDITOR', nonce, array![x, y].span(), true);
        let ledger = require_bound_ledger(@self);
        ledger.change_auditor_key(PubKey { x, y });
        self.emit(LedgerAuditorRotated { x, y });
        exit_lock(ref self);
    }

    #[external(v0)]
    fn execute_set_authorized_pool(
        ref self: ContractState, nonce: u64, pool: ContractAddress, allowed: bool,
    ) {
        enter_lock(ref self);
        assert_not_system_addr(@self, pool);
        gov_gate(
            ref self,
            'SET_POOL',
            nonce,
            array![pool.into(), if allowed { 1 } else { 0 }].span(),
            true,
        );
        let ledger = require_bound_ledger(@self);
        ledger.set_authorized_pool(pool, allowed);
        self.emit(AuthorizedPoolUpdated { pool, allowed });
        exit_lock(ref self);
    }

    #[external(v0)]
    fn execute_set_pool_relayer_mode(
        ref self: ContractState, nonce: u64, pool: ContractAddress, enabled: bool,
    ) {
        enter_lock(ref self);
        assert_not_system_addr(@self, pool);
        gov_gate(
            ref self,
            'POOL_RELAYER',
            nonce,
            array![pool.into(), if enabled { 1 } else { 0 }].span(),
            true,
        );
        call_contract_syscall(
            pool, selector!("set_relayer_only_claims"), array![if enabled { 1 } else { 0 }].span(),
        )
            .unwrap_syscall();
        exit_lock(ref self);
    }

    #[external(v0)]
    fn execute_revoke_external_tongo(
        ref self: ContractState, nonce: u64, external_tongo: ContractAddress,
    ) {
        enter_lock(ref self);
        assert(!external_tongo.is_zero(), 'addr');
        gov_gate(ref self, 'REVOKE_TONGO', nonce, array![external_tongo.into()].span(), true);
        let ledger = require_bound_ledger(@self);
        ledger.revokeTongo(external_tongo);
        self.emit(ExternalTongoRevoked { external_tongo });
        exit_lock(ref self);
    }

    #[external(v0)]
    fn execute_upgrade(ref self: ContractState, nonce: u64, new_class_hash: ClassHash) {
        assert(!self.upgrades_frozen.read() && !new_class_hash.is_zero(), 'upgrade');
        gov_gate(ref self, 'UPGRADE', nonce, array![new_class_hash.into()].span(), true);
        replace_class_syscall(new_class_hash).unwrap_syscall();
        self.emit(Upgraded { class_hash: new_class_hash });
    }

    #[external(v0)]
    fn execute_freeze_upgrades(ref self: ContractState, nonce: u64) {
        assert(!self.upgrades_frozen.read(), 'frozen');
        gov_gate(ref self, 'FREEZE_UPGRADES', nonce, array![].span(), true);
        self.upgrades_frozen.write(true);
        self.emit(UpgradesFrozen { actor: get_caller_address() });
    }

    #[external(v0)]
    fn escalate_incident(
        ref self: ContractState,
        account: ContractAddress,
        case_id_hash: felt252,
        reason_hash: felt252,
    ) {
        require_role(@self, ROLE_SUPPORT | ROLE_OPS_ADMIN);
        assert(!account.is_zero() && case_id_hash != 0 && reason_hash != 0, 'case');
        self.emit(
            SupportEscalation { account, case_id_hash, reason_hash, actor: get_caller_address() },
        );
    }

    #[inline(never)]
    fn admit_internal(
        ref self: ContractState,
        account: ContractAddress,
        account_class: u8,
        can_shielded_fund: bool,
        can_receive: bool,
    ) {
        assert_not_system_addr(@self, account);
        assert(account_class == CLASS_PERSONAL || account_class == CLASS_BUSINESS, 'class');
        let existing = self.account_class.read(account);
        assert(existing == CLASS_NONE || existing == account_class, 'class locked');
        self.account_class.write(account, account_class);
        self.can_shielded_fund.write(account, can_shielded_fund);
        self.can_receive.write(account, can_receive);
        self.emit(AccountAdmitted { account, account_class, can_shielded_fund, can_receive });
    }

    #[external(v0)]
    fn admit_account(
        ref self: ContractState,
        account: ContractAddress,
        account_class: u8,
        can_shielded_fund: bool,
        can_receive: bool,
    ) {
        require_role(@self, ROLE_OPS_ADMIN | ROLE_OWNER);
        admit_internal(ref self, account, account_class, can_shielded_fund, can_receive);
    }

    #[external(v0)]
    fn admit_smart_account(
        ref self: ContractState,
        account: ContractAddress,
        expected_class: u8,
        can_shielded_fund: bool,
        can_receive: bool,
    ) {
        require_role(@self, ROLE_OPS_ADMIN | ROLE_OWNER);
        assert(expected_class == CLASS_PERSONAL || expected_class == CLASS_BUSINESS, 'class');
        let actual = IObibaAccountClassDispatcher { contract_address: account }.account_class();
        assert(actual == expected_class, 'class mismatch');
        admit_internal(ref self, account, expected_class, can_shielded_fund, can_receive);
    }

    #[external(v0)]
    fn register_confidential_key(
        ref self: ContractState,
        x: felt252,
        y: felt252,
        r_x: felt252,
        r_y: felt252,
        s: felt252,
    ) {
        let caller = get_caller_address();
        let cls = self.account_class.read(caller);
        assert(
            (cls == CLASS_PERSONAL || cls == CLASS_BUSINESS)
                && !self.blocked.read(caller)
                && (self.pause_mask.read() & PAUSE_KEY_OPS) == 0,
            'auth',
        );
        assert(
            self.owner.read((x, y)).is_zero()
                && !self.key_retired.read((x, y))
                && !self.registered.read(caller),
            'taken',
        );
        let nonce = self.key_nonce.read(caller);
        verify_key_possession(
            get_tx_info().unbox().chain_id,
            get_contract_address(),
            caller,
            nonce,
            x,
            y,
            r_x,
            r_y,
            s,
        );
        self.key_nonce.write(caller, nonce + 1);
        self.owner.write((x, y), caller);
        self.key_class.write((x, y), cls);
        self.account_key.write(caller, PubKey { x, y });
        self.registered.write(caller, true);
        self.emit(KeyRegistered { account: caller, account_class: cls, x, y });
    }

    #[external(v0)]
    fn propose_key_rotation(
        ref self: ContractState,
        new_x: felt252,
        new_y: felt252,
        r_x: felt252,
        r_y: felt252,
        s: felt252,
    ) {
        let caller = get_caller_address();
        assert(
            self.registered.read(caller)
                && !self.blocked.read(caller)
                && (self.pause_mask.read() & PAUSE_KEY_OPS) == 0,
            'auth',
        );
        assert(self.rotation_eta.read(caller) == 0, 'pending');
        assert(
            self.owner.read((new_x, new_y)).is_zero() && !self.key_retired.read((new_x, new_y)),
            'taken',
        );
        let nonce = self.key_nonce.read(caller);
        verify_key_possession(
            get_tx_info().unbox().chain_id,
            get_contract_address(),
            caller,
            nonce,
            new_x,
            new_y,
            r_x,
            r_y,
            s,
        );
        self.key_nonce.write(caller, nonce + 1);
        let eta = get_block_timestamp() + self.timelock_delay.read();
        let expires_at = eta + KEY_ROTATION_WINDOW;
        self.pending_key.write(caller, PubKey { x: new_x, y: new_y });
        self.rotation_eta.write(caller, eta);
        self.rotation_expires_at.write(caller, expires_at);
        self.emit(KeyRotationProposed { account: caller, eta, expires_at });
    }

    #[external(v0)]
    fn cancel_key_rotation(ref self: ContractState) {
        let caller = get_caller_address();
        assert(self.rotation_eta.read(caller) != 0, 'none');
        self.rotation_eta.write(caller, 0);
        self.rotation_expires_at.write(caller, 0);
        self.pending_key.write(caller, PubKey { x: 0, y: 0 });
        self.emit(KeyRotationCancelled { account: caller });
    }

    #[external(v0)]
    fn execute_key_rotation(ref self: ContractState) {
        let caller = get_caller_address();
        let eta = self.rotation_eta.read(caller);
        let exp = self.rotation_expires_at.read(caller);
        let now = get_block_timestamp();
        assert(
            eta != 0
                && now >= eta
                && now <= exp
                && !self.blocked.read(caller)
                && (self.pause_mask.read() & PAUSE_KEY_OPS) == 0,
            'rotation',
        );
        let next = self.pending_key.read(caller);
        assert(
            self.owner.read((next.x, next.y)).is_zero() && !self.key_retired.read((next.x, next.y)),
            'taken',
        );
        let old = self.account_key.read(caller);
        let cls = self.account_class.read(caller);
        self.key_retired.write((old.x, old.y), true);
        self.owner.write((next.x, next.y), caller);
        self.key_class.write((next.x, next.y), cls);
        self.account_key.write(caller, next);
        self.rotation_eta.write(caller, 0);
        self.rotation_expires_at.write(caller, 0);
        self.pending_key.write(caller, PubKey { x: 0, y: 0 });
        self.emit(KeyRotated { account: caller, x: next.x, y: next.y });
    }

    #[inline(never)]
    fn deposit_exec(
        ref self: ContractState, op_id: felt252, to_x: felt252, to_y: felt252, tongo_units: u128,
    ) {
        enter_lock(ref self);
        let depositor = get_caller_address();
        if op_id != 0 {
            claim_op_id(ref self, depositor, op_id);
        }
        assert_not_system_addr(@self, depositor);
        assert(
            (self.pause_mask.read() & PAUSE_DEPOSITS) == 0 && !self.blocked.read(depositor),
            'closed',
        );
        assert(tongo_units > 0 && tongo_units < MAX_TONGO_UNITS, 'amount');
        assert(!self.key_retired.read((to_x, to_y)), 'retired');
        let recipient = self.owner.read((to_x, to_y));
        assert(
            !recipient.is_zero() && self.can_receive.read(recipient) && !self.blocked.read(recipient),
            'recipient',
        );
        let erc20_amount = u256 { low: tongo_units, high: 0 } * self.rate.read();
        let addr = get_contract_address();
        let tok = ITokenDispatcher { contract_address: self.asset.read() };
        let ledger = self.ledger.read();
        let vault = self.vault.read();
        let dep_before = tok.balance_of(depositor);
        let gw_before = tok.balance_of(addr);
        let vault_before = tok.balance_of(vault);
        assert(
            tok.transfer_from(depositor, addr, erc20_amount)
                && tok.balance_of(addr) == gw_before + erc20_amount
                && tok.balance_of(depositor) + erc20_amount == dep_before,
            'transfer',
        );
        if tok.allowance(addr, ledger) != 0 {
            assert(tok.approve(ledger, 0), 'reset');
        }
        assert(tok.approve(ledger, erc20_amount), 'approve');
        ILedgerDispatcher { contract_address: ledger }
            .outside_fund(OutsideFund { to: PubKey { x: to_x, y: to_y }, amount: tongo_units });
        assert(tok.approve(ledger, 0), 'reset');
        assert(
            tok.balance_of(addr) == gw_before
                && tok.balance_of(vault) == vault_before + erc20_amount,
            'accounting',
        );
        self.emit(
            PublicToConfidential {
                depositor,
                recipient_class: self.key_class.read((to_x, to_y)),
                erc20_amount,
                tongo_units,
            },
        );
        exit_lock(ref self);
    }

    #[external(v0)]
    fn deposit_public_to_confidential(
        ref self: ContractState, to_x: felt252, to_y: felt252, tongo_units: u128,
    ) {
        deposit_exec(ref self, 0, to_x, to_y, tongo_units);
    }

    #[external(v0)]
    fn deposit_public_to_confidential_idempotent(
        ref self: ContractState, op_id: felt252, to_x: felt252, to_y: felt252, tongo_units: u128,
    ) {
        assert(op_id != 0, 'duplicate');
        deposit_exec(ref self, op_id, to_x, to_y, tongo_units);
    }

    #[inline(never)]
    fn confidential_transfer_exec(
        ref self: ContractState, caller: ContractAddress, payload: Span<felt252>,
    ) {
        assert(
            (self.pause_mask.read() & PAUSE_TRANSFERS) == 0 && !self.blocked.read(caller), 'closed',
        );
        assert(payload.len() >= 4, 'payload');
        let from_x = *payload.at(0);
        let from_y = *payload.at(1);
        let to_x = *payload.at(2);
        let to_y = *payload.at(3);
        assert(from_x != to_x || from_y != to_y, 'self');
        let sender = self.owner.read((from_x, from_y));
        assert(sender == caller, 'auth');
        assert(!self.key_retired.read((to_x, to_y)), 'retired');
        let recipient = self.owner.read((to_x, to_y));
        assert(
            !recipient.is_zero() && self.can_receive.read(recipient) && !self.blocked.read(recipient),
            'recipient',
        );
        let tok = ITokenDispatcher { contract_address: self.asset.read() };
        let gw_before = tok.balance_of(get_contract_address());
        let vault_before = tok.balance_of(self.vault.read());
        call_contract_syscall(self.ledger.read(), selector!("transfer"), payload).unwrap_syscall();
        assert(
            tok.balance_of(get_contract_address()) == gw_before
                && tok.balance_of(self.vault.read()) == vault_before,
            'accounting',
        );
        self.emit(
            ConfidentialTransferRouted {
                sender_class: self.account_class.read(caller),
                recipient_class: self.account_class.read(recipient),
            },
        );
    }

    #[inline(never)]
    fn confidential_rollover_exec(
        ref self: ContractState, caller: ContractAddress, payload: Span<felt252>,
    ) {
        assert(
            (self.pause_mask.read() & PAUSE_TRANSFERS) == 0 && !self.blocked.read(caller), 'closed',
        );
        assert(payload.len() >= 2, 'payload');
        let to_x = *payload.at(0);
        let to_y = *payload.at(1);
        assert(self.owner.read((to_x, to_y)) == caller, 'auth');
        let tok = ITokenDispatcher { contract_address: self.asset.read() };
        let gw_before = tok.balance_of(get_contract_address());
        let vault_before = tok.balance_of(self.vault.read());
        call_contract_syscall(self.ledger.read(), selector!("rollover"), payload).unwrap_syscall();
        assert(
            tok.balance_of(get_contract_address()) == gw_before
                && tok.balance_of(self.vault.read()) == vault_before,
            'accounting',
        );
        self.emit(ConfidentialRolloverRouted { account_class: self.account_class.read(caller) });
    }

    #[inline(never)]
    fn confidential_exit_exec(
        ref self: ContractState,
        caller: ContractAddress,
        payload: Span<felt252>,
        entry: felt252,
        full_exit: bool,
    ) {
        assert(
            (self.pause_mask.read() & PAUSE_WITHDRAWALS) == 0 && !self.blocked.read(caller),
            'closed',
        );
        assert(payload.len() >= 4, 'payload');
        let from_x = *payload.at(0);
        let from_y = *payload.at(1);
        let to: ContractAddress = (*payload.at(2)).try_into().expect('dest');
        let units: u128 = (*payload.at(3)).try_into().expect('amount');
        assert(self.owner.read((from_x, from_y)) == caller, 'auth');
        check_dest(@self, to);
        assert(units > 0 && units < MAX_TONGO_UNITS, 'amount');
        let erc20_amount = u256 { low: units, high: 0 } * self.rate.read();
        enforce_daily_exit_cap(ref self, caller, erc20_amount);
        let tok = ITokenDispatcher { contract_address: self.asset.read() };
        let gw_before = tok.balance_of(get_contract_address());
        let vault_before = tok.balance_of(self.vault.read());
        let dest_before = tok.balance_of(to);
        call_contract_syscall(self.ledger.read(), entry, payload).unwrap_syscall();
        assert(
            tok.balance_of(get_contract_address()) == gw_before
                && tok.balance_of(self.vault.read()) + erc20_amount == vault_before
                && tok.balance_of(to) == dest_before + erc20_amount,
            'accounting',
        );
        self.emit(
            ConfidentialToPublic {
                account: caller,
                account_class: self.account_class.read(caller),
                recipient: to,
                erc20_amount,
                tongo_units: units,
                full_exit,
            },
        );
    }

    #[inline(never)]
    fn dispatch_confidential_op(
        ref self: ContractState, op_id: felt252, op_kind: u8, payload: Span<felt252>,
    ) {
        enter_lock(ref self);
        let caller = get_caller_address();
        if op_id != 0 {
            claim_op_id(ref self, caller, op_id);
        }
        if op_kind == 1 {
            confidential_transfer_exec(ref self, caller, payload);
        } else if op_kind == 2 {
            confidential_rollover_exec(ref self, caller, payload);
        } else if op_kind == 3 {
            confidential_exit_exec(ref self, caller, payload, selector!("withdraw"), false);
        } else if op_kind == 4 {
            confidential_exit_exec(ref self, caller, payload, selector!("ragequit"), true);
        } else {
            assert(false, 'op');
        }
        exit_lock(ref self);
    }

    #[external(v0)]
    fn execute_confidential_op_idempotent(
        ref self: ContractState, op_id: felt252, op_kind: u8, payload: Span<felt252>,
    ) {
        assert(op_id != 0, 'duplicate');
        dispatch_confidential_op(ref self, op_id, op_kind, payload);
    }

    #[external(v0)]
    fn confidential_transfer(ref self: ContractState, payload: Span<felt252>) {
        dispatch_confidential_op(ref self, 0, 1, payload);
    }

    #[external(v0)]
    fn confidential_rollover(ref self: ContractState, payload: Span<felt252>) {
        dispatch_confidential_op(ref self, 0, 2, payload);
    }

    #[external(v0)]
    fn withdraw_confidential_to_public(ref self: ContractState, payload: Span<felt252>) {
        dispatch_confidential_op(ref self, 0, 3, payload);
    }

    #[external(v0)]
    fn ragequit_confidential_to_public(ref self: ContractState, payload: Span<felt252>) {
        dispatch_confidential_op(ref self, 0, 4, payload);
    }

    #[inline(never)]
    fn public_transfer_exec(
        ref self: ContractState, op_id: felt252, to: ContractAddress, amount: u256,
    ) {
        enter_lock(ref self);
        let caller = get_caller_address();
        if op_id != 0 {
            claim_op_id(ref self, caller, op_id);
        }
        let cls = self.account_class.read(caller);
        assert(
            (cls == CLASS_PERSONAL || cls == CLASS_BUSINESS)
                && (self.pause_mask.read() & PAUSE_PUBLIC_TRANSFERS) == 0
                && !self.blocked.read(caller),
            'closed',
        );
        check_dest(@self, to);
        assert(amount > 0 && to != caller, 'amount');
        enforce_daily_exit_cap(ref self, caller, amount);
        let tok = ITokenDispatcher { contract_address: self.asset.read() };
        let gw_before = tok.balance_of(get_contract_address());
        let caller_before = tok.balance_of(caller);
        let dest_before = tok.balance_of(to);
        assert(
            tok.transfer_from(caller, to, amount)
                && tok.balance_of(caller) + amount == caller_before
                && tok.balance_of(to) == dest_before + amount
                && tok.balance_of(get_contract_address()) == gw_before,
            'transfer',
        );
        self.emit(PublicTransferExternal { sender: caller, sender_class: cls, recipient: to, amount });
        exit_lock(ref self);
    }

    #[external(v0)]
    fn public_transfer_external(ref self: ContractState, to: ContractAddress, amount: u256) {
        public_transfer_exec(ref self, 0, to, amount);
    }

    #[external(v0)]
    fn public_transfer_external_idempotent(
        ref self: ContractState, op_id: felt252, to: ContractAddress, amount: u256,
    ) {
        assert(op_id != 0, 'duplicate');
        public_transfer_exec(ref self, op_id, to, amount);
    }

    #[external(v0)]
    fn authorized_recipient(self: @ContractState, actor: ContractAddress) -> bool {
        self.account_class.read(actor) != CLASS_NONE
            && self.can_receive.read(actor)
            && !self.blocked.read(actor)
            && self.pause_mask.read() != PAUSE_ALL
    }

    #[external(v0)]
    fn eligible(self: @ContractState, actor: ContractAddress) -> bool {
        self.account_class.read(actor) != CLASS_NONE
            && self.can_shielded_fund.read(actor)
            && !self.blocked.read(actor)
            && (self.pause_mask.read() & PAUSE_DEPOSITS) == 0
    }

    #[external(v0)]
    fn account_owner(self: @ContractState, x: felt252, y: felt252) -> ContractAddress {
        if self.key_retired.read((x, y)) {
            return Zero::zero();
        }
        let a = self.owner.read((x, y));
        if self.blocked.read(a) || self.pause_mask.read() == PAUSE_ALL {
            Zero::zero()
        } else {
            a
        }
    }

    #[external(v0)]
    fn account_owner_raw(self: @ContractState, x: felt252, y: felt252) -> ContractAddress {
        self.owner.read((x, y))
    }

    #[external(v0)]
    fn is_key_retired(self: @ContractState, x: felt252, y: felt252) -> bool {
        self.key_retired.read((x, y))
    }

    #[external(v0)]
    fn is_halted(self: @ContractState) -> bool {
        self.pause_mask.read() == PAUSE_ALL
    }

    #[external(v0)]
    fn is_paused(self: @ContractState, flag: u8) -> bool {
        (self.pause_mask.read() & flag) != 0
    }

    #[external(v0)]
    fn get_pause_mask(self: @ContractState) -> u8 {
        self.pause_mask.read()
    }

    #[external(v0)]
    fn has_role(self: @ContractState, actor: ContractAddress, role: u8) -> bool {
        has_role_internal(self, actor, role)
    }

    #[external(v0)]
    fn get_role(self: @ContractState, actor: ContractAddress) -> u8 {
        self.roles.read(actor)
    }

    #[external(v0)]
    fn get_account_status(
        self: @ContractState, actor: ContractAddress,
    ) -> (u8, bool, bool, bool, bool, u64) {
        (
            self.account_class.read(actor),
            self.can_shielded_fund.read(actor),
            self.can_receive.read(actor),
            self.blocked.read(actor),
            self.registered.read(actor),
            self.key_nonce.read(actor),
        )
    }

    #[external(v0)]
    fn get_account_class(self: @ContractState, actor: ContractAddress) -> u8 {
        self.account_class.read(actor)
    }

    #[external(v0)]
    fn get_account_key(self: @ContractState, actor: ContractAddress) -> PubKey {
        self.account_key.read(actor)
    }

    #[external(v0)]
    fn is_op_settled(self: @ContractState, actor: ContractAddress, op_id: felt252) -> bool {
        self.op_settled.read((actor, op_id))
    }

    #[external(v0)]
    fn get_gov_action(self: @ContractState, action_hash: felt252) -> GovAction {
        self.gov_actions.read(action_hash)
    }

    #[external(v0)]
    fn get_caps(self: @ContractState) -> (u256, u256, u256) {
        (
            self.personal_daily_exit_cap.read(),
            self.business_daily_exit_cap.read(),
            self.global_daily_exit_cap.read(),
        )
    }

    #[external(v0)]
    fn daily_exit_usage(self: @ContractState, day: u64, account: ContractAddress) -> (u256, u256) {
        (self.daily_account_exit.read((day, account)), self.daily_global_exit.read(day))
    }

    #[external(v0)]
    fn governance_state(self: @ContractState) -> (u32, u32, u32, u8, u64, bool) {
        (
            self.owner_count.read(),
            self.checker_count.read(),
            self.security_count.read(),
            self.pause_mask.read(),
            self.timelock_delay.read(),
            self.upgrades_frozen.read(),
        )
    }

    #[external(v0)]
    fn config(self: @ContractState) -> (ContractAddress, ContractAddress, ContractAddress, u256) {
        (self.asset.read(), self.ledger.read(), self.vault.read(), self.rate.read())
    }

    #[external(v0)]
    fn asset_decimals(self: @ContractState) -> u8 {
        self.asset_decimals.read()
    }

    #[external(v0)]
    fn verify_ledger_security(self: @ContractState) -> bool {
        let ledger = ILedgerDispatcher { contract_address: self.ledger.read() };
        ledger.get_owner() == get_contract_address() && ledger.is_gateway_locked()
    }
}
