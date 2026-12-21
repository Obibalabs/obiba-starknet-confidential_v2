#[starknet::contract]
pub mod ObibaShieldedPool {
    use core::num::traits::Zero;
    use core::poseidon::poseidon_hash_span;
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::{
        ContractAddress, get_block_timestamp, get_caller_address, get_contract_address,
        get_tx_info,
    };
    use super::super::interfaces::{
        ILedgerDispatcher, ILedgerDispatcherTrait, IObibaGatewayViewDispatcher,
        IObibaGatewayViewDispatcherTrait, ITokenDispatcher, ITokenDispatcherTrait,
        IVerifierDispatcher, IVerifierDispatcherTrait, OutsideFund, PubKey,
    };
    use super::super::merkle::{ORDER, digest, node};
    use super::super::roles::{
        PAUSE_DEPOSITS, PAUSE_SHIELDED, ROLE_OWNER, ROLE_RELAYER, ROLE_SECURITY_ADMIN,
    };

    const MAX_TONGO_UNITS: u128 = 0x100000000;
    const CLAIM_MATURATION: u64 = 30;

    #[storage]
    struct Storage {
        gateway: ContractAddress,
        asset: ContractAddress,
        ledger: ContractAddress,
        vault: ContractAddress,
        verifier: ContractAddress,
        tranche_units: u128,
        tranche_amount: u256,
        window: u64,
        reclaim_delay: u64,
        relayer_only_claims: bool,
        epoch: u64,
        open_until: Map<u64, u64>,
        size: Map<u64, u32>,
        sealed: Map<u64, u64>,
        roots: Map<u64, u256>,
        branches: Map<(u64, u32), u256>,
        leaves: Map<(u64, u32), u256>,
        funded: Map<u256, u64>,
        depositor: Map<u256, ContractAddress>,
        entered: Map<(u64, ContractAddress), bool>,
        refunded: Map<u256, bool>,
        spent: Map<u256, bool>,
        nullifiers: Map<(u64, u32), u256>,
        credits: Map<u64, u32>,
        pending: u256,
        busy: bool,
    }

    #[event]
    #[derive(Drop, starknet::Event)]
    pub enum Event {
        Funded: Funded,
        Claimed: Claimed,
        Refunded: Refunded,
        Reclaimed: Reclaimed,
        RelayerPolicyUpdated: RelayerPolicyUpdated,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Funded {
        #[key]
        pub epoch: u64,
        pub commitment: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Claimed {
        #[key]
        pub epoch: u64,
        pub nullifier: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Refunded {
        #[key]
        pub epoch: u64,
        pub commitment: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct Reclaimed {
        #[key]
        pub epoch: u64,
        pub commitment: u256,
        pub nullifier: u256,
    }

    #[derive(Drop, starknet::Event)]
    pub struct RelayerPolicyUpdated {
        pub relayer_only_claims: bool,
        pub actor: ContractAddress,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        gateway: ContractAddress,
        verifier: ContractAddress,
        tranche_units: u128,
        window: u64,
        reclaim_delay: u64,
    ) {
        assert(get_tx_info().unbox().chain_id == 'SN_SEPOLIA', 'testnet only');
        assert(
            !gateway.is_zero()
                && !verifier.is_zero()
                && gateway != verifier
                && window >= 300
                && window <= 86400
                && reclaim_delay >= 300
                && tranche_units > 0
                && tranche_units < MAX_TONGO_UNITS,
            'config',
        );
        let gw = IObibaGatewayViewDispatcher { contract_address: gateway };
        let (asset, ledger, vault, rate) = gw.config();
        assert(!asset.is_zero() && !ledger.is_zero() && !vault.is_zero() && rate > 0, 'gateway');
        let tranche_amount = u256 { low: tranche_units, high: 0 } * rate;
        self.gateway.write(gateway);
        self.asset.write(asset);
        self.ledger.write(ledger);
        self.vault.write(vault);
        self.verifier.write(verifier);
        self.tranche_units.write(tranche_units);
        self.tranche_amount.write(tranche_amount);
        self.window.write(window);
        self.reclaim_delay.write(reclaim_delay);
        self.epoch.write(1);
    }

    fn context(self: @ContractState, e: u64, op: felt252) -> u256 {
        digest(
            poseidon_hash_span(
                array![
                    op,
                    get_tx_info().unbox().chain_id,
                    get_contract_address().into(),
                    self.asset.read().into(),
                    self.ledger.read().into(),
                    e.into(),
                ]
                    .span(),
            ),
        )
    }

    fn verify_semaphore(
        self: @ContractState, expected: u256, scope: u256, msg: felt252, proof: Span<felt252>,
    ) -> u256 {
        let v = IVerifierDispatcher { contract_address: self.verifier.read() };
        let pubin = v.verify_groth16_proof_bn254(proof).expect('proof');
        assert(
            pubin.len() == 4
                && *pubin.at(0) == expected
                && *pubin.at(2) == digest(msg)
                && *pubin.at(3) == scope,
            'binding',
        );
        let nf = *pubin.at(1);
        assert(nf != 0 && nf < ORDER, 'nullifier');
        nf
    }

    #[external(v0)]
    fn set_relayer_only_claims(ref self: ContractState, enabled: bool) {
        let caller = get_caller_address();
        let gw_addr = self.gateway.read();
        if enabled {
            let gw = IObibaGatewayViewDispatcher { contract_address: gw_addr };
            assert(
                caller == gw_addr
                    || gw.has_role(caller, ROLE_OWNER)
                    || gw.has_role(caller, ROLE_SECURITY_ADMIN),
                'auth',
            );
        } else {
            assert(caller == gw_addr, 'auth');
        }
        self.relayer_only_claims.write(enabled);
        self.emit(RelayerPolicyUpdated { relayer_only_claims: enabled, actor: caller });
    }

    #[external(v0)]
    fn fund(ref self: ContractState, e: u64, cm: u256, proof: Span<felt252>) {
        assert(!self.busy.read(), 'reentrant');
        self.busy.write(true);
        let payer = get_caller_address();
        let gw = IObibaGatewayViewDispatcher { contract_address: self.gateway.read() };
        assert(
            !gw.is_paused(PAUSE_DEPOSITS) && !gw.is_paused(PAUSE_SHIELDED) && gw.eligible(payer),
            'auth',
        );
        assert(e == next_epoch(@self) && !self.entered.read((e, payer)), 'epoch');
        assert(cm > 0 && cm < ORDER && self.funded.read(cm) == 0, 'commitment');
        verify_semaphore(@self, cm, context(@self, e, 'OBIBA_FUND'), payer.into(), proof);
        let tranche = self.tranche_amount.read();
        let tok = ITokenDispatcher { contract_address: self.asset.read() };
        let addr = get_contract_address();
        let payer_before = tok.balance_of(payer);
        let balance = tok.balance_of(addr);
        assert(balance >= self.pending.read(), 'reserve');
        assert(
            tok.transfer_from(payer, addr, tranche)
                && tok.balance_of(addr) == balance + tranche
                && tok.balance_of(payer) + tranche == payer_before,
            'fund',
        );
        let slot = self.size.read(e);
        assert(slot < 8, 'full');
        if slot == 0 {
            self.epoch.write(e);
            self.open_until.write(e, get_block_timestamp() + self.window.read());
        }
        self.funded.write(cm, e);
        self.entered.write((e, payer), true);
        self.depositor.write(cm, payer);
        self.leaves.write((e, slot), cm);
        self.size.write(e, slot + 1);
        self.pending.write(self.pending.read() + tranche);
        let mut value = cm;
        let mut level = 0_u32;
        let mut index = slot;
        while level < 3 {
            if index % 2 == 0 {
                self.branches.write((e, level), value);
                break;
            }
            value = node(self.branches.read((e, level)), value);
            level += 1;
            index = index / 2;
        };
        if slot == 7 {
            self.sealed.write(e, get_block_timestamp());
            self.roots.write(e, value);
            self.epoch.write(e + 1);
        }
        self.emit(Funded { epoch: e, commitment: cm });
        self.busy.write(false);
    }

    #[external(v0)]
    fn claim(ref self: ContractState, e: u64, x: felt252, y: felt252, proof: Span<felt252>) {
        assert(!self.busy.read(), 'reentrant');
        self.busy.write(true);
        let gw = IObibaGatewayViewDispatcher { contract_address: self.gateway.read() };
        assert(!gw.is_paused(PAUSE_SHIELDED), 'closed');
        if self.relayer_only_claims.read() {
            assert(gw.has_role(get_caller_address(), ROLE_RELAYER), 'relayer');
        }
        assert(
            self.size.read(e) == 8
                && self.credits.read(e) < 8
                && get_block_timestamp() >= self.sealed.read(e) + CLAIM_MATURATION,
            'pending',
        );
        assert(!gw.is_key_retired(x, y), 'retired');
        let recipient = gw.account_owner(x, y);
        assert(!recipient.is_zero() && gw.authorized_recipient(recipient), 'recipient');
        let msg = poseidon_hash_span(array![x, y, recipient.into()].span());
        let nf = verify_semaphore(
            @self, self.roots.read(e), context(@self, e, 'OBIBA_CLAIM'), msg, proof,
        );
        assert(!self.spent.read(nf), 'spent');
        let idx = self.credits.read(e);
        self.spent.write(nf, true);
        self.nullifiers.write((e, idx), nf);
        self.credits.write(e, idx + 1);
        let tranche = self.tranche_amount.read();
        let addr = get_contract_address();
        let tok = ITokenDispatcher { contract_address: self.asset.read() };
        let ledger = self.ledger.read();
        let vault = self.vault.read();
        let before = tok.balance_of(addr);
        let backing = tok.balance_of(vault);
        assert(before >= self.pending.read(), 'reserve');
        if tok.allowance(addr, ledger) != 0 {
            assert(tok.approve(ledger, 0), 'reset');
        }
        assert(tok.approve(ledger, tranche), 'reserve');
        self.pending.write(self.pending.read() - tranche);
        ILedgerDispatcher { contract_address: ledger }
            .outside_fund(OutsideFund { to: PubKey { x, y }, amount: self.tranche_units.read() });
        assert(tok.approve(ledger, 0), 'reset');
        assert(
            tok.balance_of(addr) + tranche == before && tok.balance_of(vault) == backing + tranche,
            'accounting',
        );
        self.emit(Claimed { epoch: e, nullifier: nf });
        self.busy.write(false);
    }

    #[external(v0)]
    fn refund(ref self: ContractState, e: u64, cm: u256) {
        assert(!self.busy.read(), 'reentrant');
        self.busy.write(true);
        assert(e != 0 && self.funded.read(cm) == e, 'note');
        let payer = self.depositor.read(cm);
        assert(get_caller_address() == payer && !self.refunded.read(cm), 'auth');
        assert(self.size.read(e) < 8 && get_block_timestamp() >= self.open_until.read(e), 'pending');
        let tranche = self.tranche_amount.read();
        let tok = ITokenDispatcher { contract_address: self.asset.read() };
        let before = tok.balance_of(get_contract_address());
        let payer_before = tok.balance_of(payer);
        assert(before >= self.pending.read(), 'reserve');
        self.refunded.write(cm, true);
        self.pending.write(self.pending.read() - tranche);
        assert(
            tok.transfer(payer, tranche)
                && tok.balance_of(get_contract_address()) + tranche == before
                && tok.balance_of(payer) == payer_before + tranche,
            'refund',
        );
        self.emit(Refunded { epoch: e, commitment: cm });
        self.busy.write(false);
    }

    #[external(v0)]
    fn reclaim(ref self: ContractState, e: u64, cm: u256, proof: Span<felt252>) {
        assert(!self.busy.read(), 'reentrant');
        self.busy.write(true);
        assert(e != 0 && self.funded.read(cm) == e, 'note');
        let payer = self.depositor.read(cm);
        assert(get_caller_address() == payer && !self.refunded.read(cm), 'auth');
        assert(
            self.size.read(e) == 8
                && self.credits.read(e) < 8
                && get_block_timestamp() >= self.sealed.read(e) + self.reclaim_delay.read(),
            'pending',
        );
        let msg = poseidon_hash_span(
            array!['OBIBA_RECLAIM', payer.into(), cm.low.into(), cm.high.into()].span(),
        );
        let nf = verify_semaphore(@self, cm, context(@self, e, 'OBIBA_CLAIM'), msg, proof);
        assert(!self.spent.read(nf), 'spent');
        let idx = self.credits.read(e);
        self.spent.write(nf, true);
        self.nullifiers.write((e, idx), nf);
        self.credits.write(e, idx + 1);
        self.refunded.write(cm, true);
        let tranche = self.tranche_amount.read();
        let tok = ITokenDispatcher { contract_address: self.asset.read() };
        let before = tok.balance_of(get_contract_address());
        let payer_before = tok.balance_of(payer);
        assert(before >= self.pending.read(), 'reserve');
        self.pending.write(self.pending.read() - tranche);
        assert(
            tok.transfer(payer, tranche)
                && tok.balance_of(get_contract_address()) + tranche == before
                && tok.balance_of(payer) == payer_before + tranche,
            'reclaim',
        );
        self.emit(Reclaimed { epoch: e, commitment: cm, nullifier: nf });
        self.busy.write(false);
    }

    #[external(v0)]
    fn next_epoch(self: @ContractState) -> u64 {
        let e = self.epoch.read();
        let d = self.open_until.read(e);
        if d != 0 && get_block_timestamp() >= d {
            e + 1
        } else {
            e
        }
    }

    #[external(v0)]
    fn details(self: @ContractState, e: u64) -> (u32, u64, u64, u256, u32, u256) {
        (
            self.size.read(e),
            self.open_until.read(e),
            self.sealed.read(e),
            self.roots.read(e),
            self.credits.read(e),
            self.pending.read(),
        )
    }

    #[external(v0)]
    fn leaves(self: @ContractState, e: u64) -> Array<u256> {
        let mut all = array![];
        let mut i = 0_u32;
        while i < self.size.read(e) {
            all.append(self.leaves.read((e, i)));
            i += 1;
        };
        all
    }

    #[external(v0)]
    fn epoch_state(self: @ContractState, e: u64) -> Array<(u256, bool, u256)> {
        let mut state = array![];
        let mut i = 0_u32;
        while i < self.size.read(e) {
            let cm = self.leaves.read((e, i));
            state.append((cm, self.refunded.read(cm), self.nullifiers.read((e, i))));
            i += 1;
        };
        state
    }

    #[external(v0)]
    fn pool_config(
        self: @ContractState,
    ) -> (ContractAddress, ContractAddress, u128, u256, u64, u64, bool) {
        (
            self.gateway.read(),
            self.verifier.read(),
            self.tranche_units.read(),
            self.tranche_amount.read(),
            self.window.read(),
            self.reclaim_delay.read(),
            self.relayer_only_claims.read(),
        )
    }
}
