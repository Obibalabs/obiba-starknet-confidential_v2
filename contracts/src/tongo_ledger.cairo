#[starknet::contract]
pub mod ObibaTongoLedger {
    use core::num::traits::Zero;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::{ContractAddress, get_caller_address, get_contract_address, get_tx_info};
    use super::super::interfaces::{
        ITokenDispatcher, ITokenDispatcherTrait, IVaultDispatcher, IVaultDispatcherTrait,
        OutsideFund, PubKey,
    };
    use super::super::tongo_types::{
        AEBalance, Audit, CipherBalance, ExternalTransfer, Fund, GeneralPrefixData, InputsAudit,
        InputsFund, InputsRagequit, InputsRollOver, InputsTransfer, InputsWithdraw, Ragequit,
        RagequitOptions, Rollover, StarkPoint, StoredAEBalance, TongoAccountState, TongoConfig,
        Transfer, TransferOptions, Withdraw, WithdrawOptions, pack_ae, unpack_ae,
    };
    use super::super::tongo_verifier::{
        cipher_add, cipher_sub, create_cipher_balance, gen_point, nz_to_stark, pubkey_to_nz,
        verify_audit, verify_fund, verify_ragequit, verify_rollover, verify_transfer,
        verify_withdraw,
    };

    const MAX_UNITS: u128 = 0x100000000;

    #[storage]
    struct Storage {
        owner: ContractAddress,
        gateway_locked: bool,
        tag: felt252,
        erc20: ContractAddress,
        vault: ContractAddress,
        rate: u256,
        bit_size: u32,
        auditor_present: bool,
        auditor_key: PubKey,
        auditor_key_number: u128,
        authorized_pools: Map<ContractAddress, bool>,
        balances: Map<(felt252, felt252), CipherBalance>,
        pending: Map<(felt252, felt252), CipherBalance>,
        nonces: Map<(felt252, felt252), u64>,
        audit_set: Map<(felt252, felt252), bool>,
        audit_balances: Map<(felt252, felt252), CipherBalance>,
        ae_balance_set: Map<(felt252, felt252), bool>,
        ae_balances: Map<(felt252, felt252), StoredAEBalance>,
        ae_audit_set: Map<(felt252, felt252), bool>,
        ae_audit_balances: Map<(felt252, felt252), StoredAEBalance>,
        busy: bool,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        GatewayLocked: GatewayLocked,
        AuthorizedPoolUpdated: AuthorizedPoolUpdated,
        TransferEvent: TransferEvent,
        FundEvent: FundEvent,
        OutsideFundEvent: OutsideFundEvent,
        RolloverEvent: RolloverEvent,
        WithdrawEvent: WithdrawEvent,
        RagequitEvent: RagequitEvent,
        BalanceDeclared: BalanceDeclared,
        TransferDeclared: TransferDeclared,
        AuditorPubKeySet: AuditorPubKeySet,
    }

    #[derive(Drop, starknet::Event)]
    pub struct GatewayLocked {
        #[key]
        pub gateway: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct AuthorizedPoolUpdated {
        #[key]
        pub pool: ContractAddress,
        pub allowed: bool,
    }

    #[derive(Drop, starknet::Event)]
    pub struct TransferEvent {
        #[key]
        pub to: PubKey,
        #[key]
        pub from: PubKey,
        #[key]
        pub nonce: u64,
        pub toTongo: ContractAddress,
        pub transferBalance: CipherBalance,
        pub transferBalanceSelf: CipherBalance,
        pub hintTransfer: AEBalance,
        pub hintLeftover: AEBalance,
    }

    #[derive(Drop, starknet::Event)]
    pub struct FundEvent {
        #[key]
        pub to: PubKey,
        #[key]
        pub nonce: u64,
        #[key]
        pub from: ContractAddress,
        pub amount: u128,
    }

    #[derive(Drop, starknet::Event)]
    pub struct OutsideFundEvent {
        #[key]
        pub to: PubKey,
        #[key]
        pub from: ContractAddress,
        pub amount: u128,
    }

    #[derive(Drop, starknet::Event)]
    pub struct RolloverEvent {
        #[key]
        pub to: PubKey,
        #[key]
        pub nonce: u64,
        pub rollovered: CipherBalance,
    }

    #[derive(Drop, starknet::Event)]
    pub struct WithdrawEvent {
        #[key]
        pub from: PubKey,
        #[key]
        pub nonce: u64,
        pub amount: u128,
        pub to: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct RagequitEvent {
        #[key]
        pub from: PubKey,
        #[key]
        pub nonce: u64,
        pub amount: u128,
        pub to: ContractAddress,
    }

    #[derive(Drop, starknet::Event)]
    pub struct BalanceDeclared {
        #[key]
        pub from: PubKey,
        #[key]
        pub nonce: u64,
        pub auditorPubKey: PubKey,
        pub declaredCipherBalance: CipherBalance,
        pub hint: AEBalance,
    }

    #[derive(Drop, starknet::Event)]
    pub struct TransferDeclared {
        #[key]
        pub from: PubKey,
        #[key]
        pub to: PubKey,
        #[key]
        pub nonce: u64,
        pub auditorPubKey: PubKey,
        pub declaredCipherBalance: CipherBalance,
        pub hint: AEBalance,
    }

    #[derive(Drop, starknet::Event)]
    pub struct AuditorPubKeySet {
        #[key]
        pub keyNumber: u128,
        pub AuditorPubKey: PubKey,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        owner: ContractAddress,
        tag: felt252,
        ERC20: ContractAddress,
        rate: u256,
        bit_size: u32,
        auditor_key: Option<PubKey>,
    ) {
        assert(get_tx_info().unbox().chain_id == 'SN_SEPOLIA', 'testnet only');
        let vault = get_caller_address();
        assert(
            !owner.is_zero()
                && !vault.is_zero()
                && !ERC20.is_zero()
                && tag != 0
                && rate > 0
                && rate.high == 0
                && bit_size >= 8
                && bit_size <= 32,
            'config',
        );
        self.owner.write(owner);
        self.gateway_locked.write(false);
        self.tag.write(tag);
        self.erc20.write(ERC20);
        self.vault.write(vault);
        self.rate.write(rate);
        self.bit_size.write(bit_size);
        match auditor_key {
            Option::Some(pk) => {
                let _ = pubkey_to_nz(pk);
                self.auditor_present.write(true);
                self.auditor_key.write(pk);
                self.auditor_key_number.write(1);
                self.emit(AuditorPubKeySet { keyNumber: 1, AuditorPubKey: pk });
            },
            Option::None => {
                self.auditor_present.write(false);
                self.auditor_key_number.write(0);
            },
        }
    }

    fn enter_lock(ref self: ContractState) {
        assert(!self.busy.read(), 'reentrant');
        self.busy.write(true);
    }

    fn exit_lock(ref self: ContractState) {
        self.busy.write(false);
    }

    fn require_gateway(self: @ContractState) {
        assert(
            self.gateway_locked.read() && get_caller_address() == self.owner.read(),
            'gateway only',
        );
    }

    fn require_funder(self: @ContractState) {
        assert(self.gateway_locked.read(), 'gateway only');
        let caller = get_caller_address();
        assert(caller == self.owner.read() || self.authorized_pools.read(caller), 'gateway only');
    }

    fn zero_cipher(y: PubKey) -> CipherBalance {
        let _ = pubkey_to_nz(y);
        CipherBalance { L: StarkPoint { x: y.x, y: y.y }, R: nz_to_stark(gen_point()) }
    }

    fn read_balance(self: @ContractState, y: PubKey) -> CipherBalance {
        let c = self.balances.read((y.x, y.y));
        if c.L.x == 0 && c.L.y == 0 {
            zero_cipher(y)
        } else {
            c
        }
    }

    fn read_pending(self: @ContractState, y: PubKey) -> CipherBalance {
        let c = self.pending.read((y.x, y.y));
        if c.L.x == 0 && c.L.y == 0 {
            zero_cipher(y)
        } else {
            c
        }
    }

    fn prefix_data(self: @ContractState) -> GeneralPrefixData {
        GeneralPrefixData {
            chain_id: get_tx_info().unbox().chain_id,
            tongo_address: get_contract_address(),
            sender_address: get_caller_address(),
        }
    }

    fn handle_balance_audit(
        ref self: ContractState,
        from: PubKey,
        nonce: u64,
        stored_balance: CipherBalance,
        audit_part: Option<Audit>,
        prefix: GeneralPrefixData,
    ) {
        if self.auditor_present.read() {
            let audit = audit_part.expect('audit required');
            let auditor_pk = self.auditor_key.read();
            let inputs = InputsAudit {
                y: from,
                auditorPubKey: auditor_pk,
                storedBalance: stored_balance,
                auditedBalance: audit.auditedBalance,
                prefix_data: prefix,
            };
            verify_audit(inputs, audit);
            self.audit_set.write((from.x, from.y), true);
            self.audit_balances.write((from.x, from.y), audit.auditedBalance);
            self.ae_audit_set.write((from.x, from.y), true);
            self.ae_audit_balances.write((from.x, from.y), pack_ae(audit.hint));
            self.emit(
                BalanceDeclared {
                    from,
                    nonce,
                    auditorPubKey: auditor_pk,
                    declaredCipherBalance: audit.auditedBalance,
                    hint: audit.hint,
                },
            );
        }
    }

    fn handle_transfer_audit(
        ref self: ContractState,
        from: PubKey,
        to: PubKey,
        nonce: u64,
        transfer_self: CipherBalance,
        audit_part: Option<Audit>,
        prefix: GeneralPrefixData,
    ) {
        if self.auditor_present.read() {
            let audit = audit_part.expect('audit required');
            let auditor_pk = self.auditor_key.read();
            let inputs = InputsAudit {
                y: from,
                auditorPubKey: auditor_pk,
                storedBalance: transfer_self,
                auditedBalance: audit.auditedBalance,
                prefix_data: prefix,
            };
            verify_audit(inputs, audit);
            self.emit(
                TransferDeclared {
                    from,
                    to,
                    nonce,
                    auditorPubKey: auditor_pk,
                    declaredCipherBalance: audit.auditedBalance,
                    hint: audit.hint,
                },
            );
        }
    }

    fn pull_and_deposit(ref self: ContractState, from: ContractAddress, erc20_amount: u256) {
        let me = get_contract_address();
        let vault = self.vault.read();
        let tok = ITokenDispatcher { contract_address: self.erc20.read() };
        let from_before = tok.balance_of(from);
        let me_before = tok.balance_of(me);
        let vault_before = tok.balance_of(vault);
        assert(
            tok.transfer_from(from, me, erc20_amount)
                && tok.balance_of(me) == me_before + erc20_amount
                && tok.balance_of(from) + erc20_amount == from_before,
            'transfer',
        );
        if tok.allowance(me, vault) != 0 {
            assert(tok.approve(vault, 0), 'reset');
        }
        assert(tok.approve(vault, erc20_amount), 'approve');
        IVaultDispatcher { contract_address: vault }.deposit(erc20_amount);
        assert(tok.approve(vault, 0), 'reset');
        assert(
            tok.balance_of(me) == me_before && tok.balance_of(vault) == vault_before + erc20_amount,
            'vault',
        );
    }

    fn withdraw_and_send(ref self: ContractState, to: ContractAddress, erc20_amount: u256) {
        let me = get_contract_address();
        let vault = self.vault.read();
        let tok = ITokenDispatcher { contract_address: self.erc20.read() };
        assert(
            !to.is_zero() && to != me && to != vault && to != self.erc20.read(), 'dest',
        );
        let me_before = tok.balance_of(me);
        let vault_before = tok.balance_of(vault);
        let to_before = tok.balance_of(to);
        IVaultDispatcher { contract_address: vault }.withdraw(erc20_amount);
        assert(
            tok.transfer(to, erc20_amount)
                && tok.balance_of(me) == me_before
                && tok.balance_of(vault) + erc20_amount == vault_before
                && tok.balance_of(to) == to_before + erc20_amount,
            'withdraw',
        );
    }

    #[external(v0)]
    fn lock_gateway(ref self: ContractState, gateway: ContractAddress) {
        assert(!self.gateway_locked.read(), 'locked');
        assert(get_caller_address() == self.owner.read(), 'auth');
        assert(
            !gateway.is_zero()
                && gateway != get_contract_address()
                && gateway != self.vault.read()
                && gateway != self.erc20.read(),
            'gateway',
        );
        self.owner.write(gateway);
        self.gateway_locked.write(true);
        self.emit(GatewayLocked { gateway });
    }

    #[external(v0)]
    fn set_authorized_pool(ref self: ContractState, pool: ContractAddress, allowed: bool) {
        require_gateway(@self);
        assert(
            !pool.is_zero()
                && pool != get_contract_address()
                && pool != self.vault.read()
                && pool != self.erc20.read()
                && pool != self.owner.read(),
            'pool',
        );
        self.authorized_pools.write(pool, allowed);
        self.emit(AuthorizedPoolUpdated { pool, allowed });
    }

    #[external(v0)]
    fn fund(ref self: ContractState, fund: Fund) {
        enter_lock(ref self);
        require_gateway(@self);
        assert(fund.amount > 0 && fund.amount < MAX_UNITS, 'amount');
        let _ = pubkey_to_nz(fund.to);
        let nonce = self.nonces.read((fund.to.x, fund.to.y));
        let prefix = prefix_data(@self);
        let inputs = InputsFund { y: fund.to, amount: fund.amount, nonce, prefix_data: prefix };
        verify_fund(inputs, fund.proof);
        let current = read_balance(@self, fund.to);
        let delta = create_cipher_balance(fund.to, fund.amount, 'fund');
        let next_balance = cipher_add(current, delta);
        handle_balance_audit(ref self, fund.to, nonce, next_balance, fund.auditPart, prefix);
        let erc20_amount = u256 { low: fund.amount, high: 0 } * self.rate.read();
        pull_and_deposit(ref self, get_caller_address(), erc20_amount);
        self.balances.write((fund.to.x, fund.to.y), next_balance);
        self.nonces.write((fund.to.x, fund.to.y), nonce + 1);
        self.ae_balance_set.write((fund.to.x, fund.to.y), true);
        self.ae_balances.write((fund.to.x, fund.to.y), pack_ae(fund.hint));
        self.emit(
            FundEvent { to: fund.to, nonce, from: get_caller_address(), amount: fund.amount },
        );
        exit_lock(ref self);
    }

    #[external(v0)]
    fn outside_fund(ref self: ContractState, outsideFund: OutsideFund) {
        enter_lock(ref self);
        require_funder(@self);
        assert(outsideFund.amount > 0 && outsideFund.amount < MAX_UNITS, 'amount');
        let _ = pubkey_to_nz(outsideFund.to);
        let erc20_amount = u256 { low: outsideFund.amount, high: 0 } * self.rate.read();
        pull_and_deposit(ref self, get_caller_address(), erc20_amount);
        let current_pending = read_pending(@self, outsideFund.to);
        let delta = create_cipher_balance(outsideFund.to, outsideFund.amount, 'outside_fund');
        let next_pending = cipher_add(current_pending, delta);
        self.pending.write((outsideFund.to.x, outsideFund.to.y), next_pending);
        self.emit(
            OutsideFundEvent {
                to: outsideFund.to, from: get_caller_address(), amount: outsideFund.amount,
            },
        );
        exit_lock(ref self);
    }

    #[external(v0)]
    fn rollover(ref self: ContractState, rollover: Rollover) {
        enter_lock(ref self);
        require_gateway(@self);
        let _ = pubkey_to_nz(rollover.to);
        let nonce = self.nonces.read((rollover.to.x, rollover.to.y));
        let prefix = prefix_data(@self);
        let inputs = InputsRollOver { y: rollover.to, nonce, prefix_data: prefix };
        verify_rollover(inputs, rollover.proof);
        let current = read_balance(@self, rollover.to);
        let pend = read_pending(@self, rollover.to);
        let next_balance = cipher_add(current, pend);
        self.balances.write((rollover.to.x, rollover.to.y), next_balance);
        self.pending.write((rollover.to.x, rollover.to.y), zero_cipher(rollover.to));
        self.nonces.write((rollover.to.x, rollover.to.y), nonce + 1);
        self.ae_balance_set.write((rollover.to.x, rollover.to.y), true);
        self.ae_balances.write((rollover.to.x, rollover.to.y), pack_ae(rollover.hint));
        self.emit(RolloverEvent { to: rollover.to, nonce, rollovered: pend });
        exit_lock(ref self);
    }

    #[external(v0)]
    fn transfer(
        ref self: ContractState, transfer: Transfer, transfer_options: Option<TransferOptions>,
    ) {
        enter_lock(ref self);
        require_gateway(@self);
        assert(transfer.from != transfer.to, 'self');
        let _ = pubkey_to_nz(transfer.from);
        let _ = pubkey_to_nz(transfer.to);
        match transfer_options {
            Option::Some(opts) => {
                match opts.relayData {
                    Option::Some(r) => { assert(r.fee_to_sender == 0, 'fee blocked'); },
                    Option::None => {},
                }
                assert(opts.externalData.is_none(), 'external blocked');
            },
            Option::None => {},
        }
        let mut opt_data: Array<felt252> = array![];
        transfer_options.serialize(ref opt_data);
        let nonce = self.nonces.read((transfer.from.x, transfer.from.y));
        let current = read_balance(@self, transfer.from);
        let prefix = prefix_data(@self);
        let inputs = InputsTransfer {
            from: transfer.from,
            to: transfer.to,
            nonce,
            currentBalance: current,
            transferBalance: transfer.transferBalance,
            transferBalanceSelf: transfer.transferBalanceSelf,
            auxiliarCipher: transfer.auxiliarCipher,
            auxiliarCipher2: transfer.auxiliarCipher2,
            bit_size: self.bit_size.read(),
            prefix_data: prefix,
            data: opt_data.span(),
        };
        verify_transfer(inputs, transfer.proof);
        let next_balance = cipher_sub(current, transfer.transferBalanceSelf);
        handle_balance_audit(ref self, transfer.from, nonce, next_balance, transfer.auditPart, prefix);
        handle_transfer_audit(
            ref self,
            transfer.from,
            transfer.to,
            nonce,
            transfer.transferBalanceSelf,
            transfer.auditPartTransfer,
            prefix,
        );
        self.balances.write((transfer.from.x, transfer.from.y), next_balance);
        self.nonces.write((transfer.from.x, transfer.from.y), nonce + 1);
        self.ae_balance_set.write((transfer.from.x, transfer.from.y), true);
        self.ae_balances.write((transfer.from.x, transfer.from.y), pack_ae(transfer.hintLeftover));
        let to_pending = read_pending(@self, transfer.to);
        self.pending.write((transfer.to.x, transfer.to.y), cipher_add(to_pending, transfer.transferBalance));
        self.emit(
            TransferEvent {
                to: transfer.to,
                from: transfer.from,
                nonce,
                toTongo: Zero::zero(),
                transferBalance: transfer.transferBalance,
                transferBalanceSelf: transfer.transferBalanceSelf,
                hintTransfer: transfer.hintTransfer,
                hintLeftover: transfer.hintLeftover,
            },
        );
        exit_lock(ref self);
    }

    #[external(v0)]
    fn withdraw(
        ref self: ContractState, withdraw: Withdraw, withdraw_options: Option<WithdrawOptions>,
    ) {
        enter_lock(ref self);
        require_gateway(@self);
        assert(withdraw.amount > 0 && withdraw.amount < MAX_UNITS, 'amount');
        let _ = pubkey_to_nz(withdraw.from);
        match withdraw_options {
            Option::Some(opts) => {
                match opts.relayData {
                    Option::Some(r) => { assert(r.fee_to_sender == 0, 'fee blocked'); },
                    Option::None => {},
                }
            },
            Option::None => {},
        }
        let mut opt_data: Array<felt252> = array![];
        withdraw_options.serialize(ref opt_data);
        let nonce = self.nonces.read((withdraw.from.x, withdraw.from.y));
        let current = read_balance(@self, withdraw.from);
        let prefix = prefix_data(@self);
        let inputs = InputsWithdraw {
            y: withdraw.from,
            nonce,
            to: withdraw.to,
            amount: withdraw.amount,
            currentBalance: current,
            auxiliarCipher: withdraw.auxiliarCipher,
            bit_size: self.bit_size.read(),
            prefix_data: prefix,
            data: opt_data.span(),
        };
        verify_withdraw(inputs, withdraw.proof);
        let delta = create_cipher_balance(withdraw.from, withdraw.amount, 'withdraw');
        let next_balance = cipher_sub(current, delta);
        handle_balance_audit(ref self, withdraw.from, nonce, next_balance, withdraw.auditPart, prefix);
        let erc20_amount = u256 { low: withdraw.amount, high: 0 } * self.rate.read();
        self.balances.write((withdraw.from.x, withdraw.from.y), next_balance);
        self.nonces.write((withdraw.from.x, withdraw.from.y), nonce + 1);
        self.ae_balance_set.write((withdraw.from.x, withdraw.from.y), true);
        self.ae_balances.write((withdraw.from.x, withdraw.from.y), pack_ae(withdraw.hint));
        withdraw_and_send(ref self, withdraw.to, erc20_amount);
        self.emit(WithdrawEvent { from: withdraw.from, nonce, amount: withdraw.amount, to: withdraw.to });
        exit_lock(ref self);
    }

    #[external(v0)]
    fn ragequit(
        ref self: ContractState, ragequit: Ragequit, ragequit_options: Option<RagequitOptions>,
    ) {
        enter_lock(ref self);
        require_gateway(@self);
        assert(ragequit.amount > 0 && ragequit.amount < MAX_UNITS, 'amount');
        let _ = pubkey_to_nz(ragequit.from);
        match ragequit_options {
            Option::Some(opts) => {
                match opts.relayData {
                    Option::Some(r) => { assert(r.fee_to_sender == 0, 'fee blocked'); },
                    Option::None => {},
                }
            },
            Option::None => {},
        }
        let mut opt_data: Array<felt252> = array![];
        ragequit_options.serialize(ref opt_data);
        let nonce = self.nonces.read((ragequit.from.x, ragequit.from.y));
        let current = read_balance(@self, ragequit.from);
        let prefix = prefix_data(@self);
        let inputs = InputsRagequit {
            y: ragequit.from,
            nonce,
            to: ragequit.to,
            amount: ragequit.amount,
            currentBalance: current,
            prefix_data: prefix,
            data: opt_data.span(),
        };
        verify_ragequit(inputs, ragequit.proof);
        let next_balance = zero_cipher(ragequit.from);
        handle_balance_audit(ref self, ragequit.from, nonce, next_balance, ragequit.auditPart, prefix);
        let erc20_amount = u256 { low: ragequit.amount, high: 0 } * self.rate.read();
        self.balances.write((ragequit.from.x, ragequit.from.y), next_balance);
        self.nonces.write((ragequit.from.x, ragequit.from.y), nonce + 1);
        self.ae_balance_set.write((ragequit.from.x, ragequit.from.y), true);
        self.ae_balances.write((ragequit.from.x, ragequit.from.y), pack_ae(ragequit.hint));
        withdraw_and_send(ref self, ragequit.to, erc20_amount);
        self.emit(RagequitEvent { from: ragequit.from, nonce, amount: ragequit.amount, to: ragequit.to });
        exit_lock(ref self);
    }

    #[external(v0)]
    fn change_auditor_key(ref self: ContractState, new_auditor_key: PubKey) {
        enter_lock(ref self);
        require_gateway(@self);
        let _ = pubkey_to_nz(new_auditor_key);
        let next_num = self.auditor_key_number.read() + 1;
        self.auditor_present.write(true);
        self.auditor_key.write(new_auditor_key);
        self.auditor_key_number.write(next_num);
        self.emit(AuditorPubKeySet { keyNumber: next_num, AuditorPubKey: new_auditor_key });
        exit_lock(ref self);
    }

    #[external(v0)]
    fn receive_external_transfer(ref self: ContractState, external: ExternalTransfer) {
        let _ = external;
        assert(false, 'external disabled');
    }

    #[external(v0)]
    fn approveTongo(ref self: ContractState, address: ContractAddress) {
        require_gateway(@self);
        let _ = address;
        assert(false, 'external disabled');
    }

    #[external(v0)]
    fn revokeTongo(ref self: ContractState, address: ContractAddress) {
        require_gateway(@self);
        self.authorized_pools.write(address, false);
        self.emit(AuthorizedPoolUpdated { pool: address, allowed: false });
    }

    #[external(v0)]
    fn get_tongo_config(self: @ContractState) -> TongoConfig {
        let auditor = if self.auditor_present.read() {
            Option::Some(self.auditor_key.read())
        } else {
            Option::None
        };
        TongoConfig {
            address: get_contract_address(),
            tag: self.tag.read(),
            ERC20: self.erc20.read(),
            owner: self.owner.read(),
            vault: self.vault.read(),
            rate: self.rate.read(),
            bit_size: self.bit_size.read(),
            auditor_key: auditor,
        }
    }

    #[external(v0)]
    fn get_vault(self: @ContractState) -> ContractAddress {
        self.vault.read()
    }

    #[external(v0)]
    fn get_tag(self: @ContractState) -> felt252 {
        self.tag.read()
    }

    #[external(v0)]
    fn ERC20(self: @ContractState) -> ContractAddress {
        self.erc20.read()
    }

    #[external(v0)]
    fn get_rate(self: @ContractState) -> u256 {
        self.rate.read()
    }

    #[external(v0)]
    fn get_bit_size(self: @ContractState) -> u32 {
        self.bit_size.read()
    }

    #[external(v0)]
    fn get_owner(self: @ContractState) -> ContractAddress {
        self.owner.read()
    }

    #[external(v0)]
    fn is_gateway_locked(self: @ContractState) -> bool {
        self.gateway_locked.read()
    }

    #[external(v0)]
    fn is_authorized_pool(self: @ContractState, pool: ContractAddress) -> bool {
        self.authorized_pools.read(pool)
    }

    #[external(v0)]
    fn get_balance(self: @ContractState, y: PubKey) -> CipherBalance {
        read_balance(self, y)
    }

    #[external(v0)]
    fn get_pending(self: @ContractState, y: PubKey) -> CipherBalance {
        read_pending(self, y)
    }

    #[external(v0)]
    fn get_audit(self: @ContractState, y: PubKey) -> Option<CipherBalance> {
        if self.audit_set.read((y.x, y.y)) {
            Option::Some(self.audit_balances.read((y.x, y.y)))
        } else {
            Option::None
        }
    }

    #[external(v0)]
    fn get_nonce(self: @ContractState, y: PubKey) -> u64 {
        self.nonces.read((y.x, y.y))
    }

    #[external(v0)]
    fn get_state(self: @ContractState, y: PubKey) -> TongoAccountState {
        let audit = if self.audit_set.read((y.x, y.y)) {
            Option::Some(self.audit_balances.read((y.x, y.y)))
        } else {
            Option::None
        };
        let ae_balance = if self.ae_balance_set.read((y.x, y.y)) {
            Option::Some(unpack_ae(self.ae_balances.read((y.x, y.y))))
        } else {
            Option::None
        };
        let ae_audit_balance = if self.ae_audit_set.read((y.x, y.y)) {
            Option::Some(unpack_ae(self.ae_audit_balances.read((y.x, y.y))))
        } else {
            Option::None
        };
        TongoAccountState {
            balance: read_balance(self, y),
            pending: read_pending(self, y),
            nonce: self.nonces.read((y.x, y.y)),
            audit,
            ae_balance,
            ae_audit_balance,
        }
    }

    #[external(v0)]
    fn auditor_key(self: @ContractState) -> Option<PubKey> {
        if self.auditor_present.read() {
            Option::Some(self.auditor_key.read())
        } else {
            Option::None
        }
    }
}
