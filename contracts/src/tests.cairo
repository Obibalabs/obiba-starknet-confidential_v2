use core::ec::{EcPoint, EcPointTrait, EcStateTrait, NonZeroEcPoint, stark_curve};
use core::integer::u512_safe_div_rem_by_u256;
use core::num::traits::WideMul;
use core::poseidon::poseidon_hash_span;
use starknet::account::Call;
use starknet::syscalls::deploy_syscall;
use starknet::testing::{set_block_timestamp, set_chain_id, set_contract_address, set_version};
use starknet::{ClassHash, ContractAddress, SyscallResultTrait};
use super::business_account::ObibaBusinessAccount;
use super::compliance_registry::ObibaComplianceRegistry;
use super::gateway::ObibaPrivacyGateway;
use super::interfaces::{OutsideFund, PubKey};
use super::merkle::{digest, node};
use super::personal_account::ObibaPersonalAccount;
use super::roles::{
    ACTION_GRACE_PERIOD, KEY_ROTATION_WINDOW, PAUSE_ALL, PAUSE_DEPOSITS, PAUSE_TRANSFERS,
    PAUSE_WITHDRAWALS, ROLE_ATTESTER, ROLE_COMPLIANCE, ROLE_OPS_ADMIN, ROLE_RELAYER, ROLE_SUPPORT,
};
use super::schnorr::STARK_CURVE_ORDER;
use super::shielded_pool::ObibaShieldedPool;

#[starknet::interface]
trait IMockToken<T> {
    fn balance_of(self: @T, account: ContractAddress) -> u256;
    fn allowance(self: @T, owner: ContractAddress, spender: ContractAddress) -> u256;
    fn approve(ref self: T, spender: ContractAddress, amount: u256) -> bool;
    fn transfer(ref self: T, recipient: ContractAddress, amount: u256) -> bool;
    fn transfer_from(ref self: T, from: ContractAddress, to: ContractAddress, amount: u256) -> bool;
    fn mint(ref self: T, to: ContractAddress, amount: u256);
    fn decimals(self: @T) -> u8;
    fn set_decimals(ref self: T, d: u8);
    fn set_fee_bps(ref self: T, bps: u256);
    fn set_sender_fee_bps(ref self: T, bps: u256);
    fn set_reenter(ref self: T, target: ContractAddress, enabled: bool);
}

#[starknet::contract]
mod MockToken {
    use starknet::storage::{
        Map, StorageMapReadAccess, StorageMapWriteAccess, StoragePointerReadAccess,
        StoragePointerWriteAccess,
    };
    use starknet::syscalls::call_contract_syscall;
    use starknet::{ContractAddress, SyscallResultTrait, get_caller_address};

    #[storage]
    struct Storage {
        balances: Map<ContractAddress, u256>,
        allowances: Map<(ContractAddress, ContractAddress), u256>,
        dec: u8,
        fee_bps: u256,
        sender_fee_bps: u256,
        reenter_target: ContractAddress,
        reenter_enabled: bool,
    }

    #[external(v0)]
    fn mint(ref self: ContractState, to: ContractAddress, amount: u256) {
        self.balances.write(to, self.balances.read(to) + amount);
    }

    #[external(v0)]
    fn decimals(self: @ContractState) -> u8 {
        let d = self.dec.read();
        if d == 0 {
            6
        } else {
            d
        }
    }

    #[external(v0)]
    fn set_decimals(ref self: ContractState, d: u8) {
        self.dec.write(d);
    }

    #[external(v0)]
    fn set_fee_bps(ref self: ContractState, bps: u256) {
        self.fee_bps.write(bps);
    }

    #[external(v0)]
    fn set_sender_fee_bps(ref self: ContractState, bps: u256) {
        self.sender_fee_bps.write(bps);
    }

    #[external(v0)]
    fn set_reenter(ref self: ContractState, target: ContractAddress, enabled: bool) {
        self.reenter_target.write(target);
        self.reenter_enabled.write(enabled);
    }

    #[external(v0)]
    fn balance_of(self: @ContractState, account: ContractAddress) -> u256 {
        self.balances.read(account)
    }

    #[external(v0)]
    fn allowance(self: @ContractState, owner: ContractAddress, spender: ContractAddress) -> u256 {
        self.allowances.read((owner, spender))
    }

    #[external(v0)]
    fn approve(ref self: ContractState, spender: ContractAddress, amount: u256) -> bool {
        self.allowances.write((get_caller_address(), spender), amount);
        true
    }

    #[external(v0)]
    fn transfer(ref self: ContractState, recipient: ContractAddress, amount: u256) -> bool {
        let sender = get_caller_address();
        let bal = self.balances.read(sender);
        assert(bal >= amount, 'bal');
        let fee = (amount * self.fee_bps.read()) / 10000;
        self.balances.write(sender, bal - amount);
        self.balances.write(recipient, self.balances.read(recipient) + amount - fee);
        true
    }

    #[external(v0)]
    fn transfer_from(
        ref self: ContractState, from: ContractAddress, to: ContractAddress, amount: u256,
    ) -> bool {
        let spender = get_caller_address();
        let al = self.allowances.read((from, spender));
        assert(al >= amount, 'allowance');
        let extra = (amount * self.sender_fee_bps.read()) / 10000;
        let bal = self.balances.read(from);
        assert(bal >= amount + extra, 'bal');
        self.allowances.write((from, spender), al - amount);
        let fee = (amount * self.fee_bps.read()) / 10000;
        self.balances.write(from, bal - amount - extra);
        self.balances.write(to, self.balances.read(to) + amount - fee);
        if self.reenter_enabled.read() {
            self.reenter_enabled.write(false);
            let target = self.reenter_target.read();
            let _ = call_contract_syscall(
                target, selector!("deposit_public_to_confidential"), array![1, 2, 1].span(),
            )
                .unwrap_syscall();
        }
        true
    }
}

#[starknet::interface]
trait IMockLedger<T> {
    fn get_vault(self: @T) -> ContractAddress;
    fn get_rate(self: @T) -> u256;
    fn get_owner(self: @T) -> ContractAddress;
    fn ERC20(self: @T) -> ContractAddress;
    fn outside_fund(ref self: T, outsideFund: OutsideFund);
    fn change_auditor_key(ref self: T, new_auditor_key: PubKey);
    fn revokeTongo(ref self: T, address: ContractAddress);
    fn set_authorized_pool(ref self: T, pool: ContractAddress, allowed: bool);
    fn is_gateway_locked(self: @T) -> bool;
    fn transfer(ref self: T, from_x: felt252, from_y: felt252, to_x: felt252, to_y: felt252);
    fn rollover(ref self: T, to_x: felt252, to_y: felt252);
    fn withdraw(ref self: T, from_x: felt252, from_y: felt252, to: ContractAddress, amount: u128);
    fn ragequit(ref self: T, from_x: felt252, from_y: felt252, to: ContractAddress, amount: u128);
    fn set_owner(ref self: T, new_owner: ContractAddress);
    fn set_leak_on_transfer(ref self: T, leak: u256);
    fn set_fee_to_sender_on_withdraw(ref self: T, fee: u256);
    fn set_enforce_gateway(ref self: T, gw: ContractAddress);
    fn get_auditor(self: @T) -> PubKey;
    fn last_revoked_tongo(self: @T) -> ContractAddress;
    fn transfers_count(self: @T) -> u32;
    fn rollovers_count(self: @T) -> u32;
}

#[starknet::contract]
mod MockLedger {
    use core::num::traits::Zero;
    use starknet::storage::{StoragePointerReadAccess, StoragePointerWriteAccess};
    use starknet::{ContractAddress, get_caller_address, get_contract_address};
    use super::{IMockTokenDispatcher, IMockTokenDispatcherTrait, OutsideFund, PubKey};

    #[storage]
    struct Storage {
        asset: ContractAddress,
        vault: ContractAddress,
        owner: ContractAddress,
        enforced_gateway: ContractAddress,
        rate: u256,
        auditor: PubKey,
        revoked_tongo: ContractAddress,
        leak_on_transfer: u256,
        fee_to_sender_on_withdraw: u256,
        transfers: u32,
        rollovers: u32,
    }

    #[constructor]
    fn constructor(
        ref self: ContractState,
        asset: ContractAddress,
        vault: ContractAddress,
        owner: ContractAddress,
        rate: u256,
    ) {
        self.asset.write(asset);
        self.vault.write(vault);
        self.owner.write(owner);
        self.rate.write(rate);
    }

    fn check_gateway(self: @ContractState) {
        let gw = self.enforced_gateway.read();
        if !gw.is_zero() {
            assert(get_caller_address() == gw, 'gateway only');
        }
    }

    #[external(v0)]
    fn set_owner(ref self: ContractState, new_owner: ContractAddress) {
        self.owner.write(new_owner);
    }

    #[external(v0)]
    fn set_enforce_gateway(ref self: ContractState, gw: ContractAddress) {
        self.enforced_gateway.write(gw);
    }

    #[external(v0)]
    fn get_vault(self: @ContractState) -> ContractAddress {
        self.vault.read()
    }

    #[external(v0)]
    fn get_rate(self: @ContractState) -> u256 {
        self.rate.read()
    }

    #[external(v0)]
    fn get_owner(self: @ContractState) -> ContractAddress {
        self.owner.read()
    }

    #[external(v0)]
    fn ERC20(self: @ContractState) -> ContractAddress {
        self.asset.read()
    }

    #[external(v0)]
    fn set_leak_on_transfer(ref self: ContractState, leak: u256) {
        self.leak_on_transfer.write(leak);
    }

    #[external(v0)]
    fn set_fee_to_sender_on_withdraw(ref self: ContractState, fee: u256) {
        self.fee_to_sender_on_withdraw.write(fee);
    }

    #[external(v0)]
    fn outside_fund(ref self: ContractState, outsideFund: OutsideFund) {
        let amount = u256 { low: outsideFund.amount, high: 0 } * self.rate.read();
        let tok = IMockTokenDispatcher { contract_address: self.asset.read() };
        assert(tok.transfer_from(get_caller_address(), self.vault.read(), amount), 'tf');
    }

    #[external(v0)]
    fn change_auditor_key(ref self: ContractState, new_auditor_key: PubKey) {
        assert(get_caller_address() == self.owner.read(), 'owner');
        self.auditor.write(new_auditor_key);
    }

    #[external(v0)]
    fn revokeTongo(ref self: ContractState, address: ContractAddress) {
        assert(get_caller_address() == self.owner.read(), 'owner');
        self.revoked_tongo.write(address);
    }

    #[external(v0)]
    fn set_authorized_pool(ref self: ContractState, pool: ContractAddress, allowed: bool) {
        assert(get_caller_address() == self.owner.read(), 'owner');
        let _ = (pool, allowed);
    }

    #[external(v0)]
    fn is_gateway_locked(self: @ContractState) -> bool {
        true
    }

    #[external(v0)]
    fn transfer(
        ref self: ContractState, from_x: felt252, from_y: felt252, to_x: felt252, to_y: felt252,
    ) {
        check_gateway(@self);
        let _ = (from_x, from_y, to_x, to_y);
        self.transfers.write(self.transfers.read() + 1);
        let leak = self.leak_on_transfer.read();
        if leak > 0 {
            let tok = IMockTokenDispatcher { contract_address: self.asset.read() };
            assert(tok.transfer_from(self.vault.read(), get_caller_address(), leak), 'leak');
        }
    }

    #[external(v0)]
    fn rollover(ref self: ContractState, to_x: felt252, to_y: felt252) {
        check_gateway(@self);
        let _ = (to_x, to_y);
        self.rollovers.write(self.rollovers.read() + 1);
    }

    #[external(v0)]
    fn withdraw(
        ref self: ContractState,
        from_x: felt252,
        from_y: felt252,
        to: ContractAddress,
        amount: u128,
    ) {
        check_gateway(@self);
        let _ = (from_x, from_y);
        let erc20_amount = u256 { low: amount, high: 0 } * self.rate.read();
        let tok = IMockTokenDispatcher { contract_address: self.asset.read() };
        assert(tok.transfer_from(self.vault.read(), to, erc20_amount), 'w');
        let fee = self.fee_to_sender_on_withdraw.read();
        if fee > 0 {
            assert(tok.transfer_from(self.vault.read(), get_caller_address(), fee), 'fee');
        }
    }

    #[external(v0)]
    fn ragequit(
        ref self: ContractState,
        from_x: felt252,
        from_y: felt252,
        to: ContractAddress,
        amount: u128,
    ) {
        check_gateway(@self);
        let _ = (from_x, from_y);
        let erc20_amount = u256 { low: amount, high: 0 } * self.rate.read();
        let tok = IMockTokenDispatcher { contract_address: self.asset.read() };
        assert(tok.transfer_from(self.vault.read(), to, erc20_amount), 'rq');
        let _ = get_contract_address();
    }

    #[external(v0)]
    fn get_auditor(self: @ContractState) -> PubKey {
        self.auditor.read()
    }

    #[external(v0)]
    fn last_revoked_tongo(self: @ContractState) -> ContractAddress {
        self.revoked_tongo.read()
    }

    #[external(v0)]
    fn transfers_count(self: @ContractState) -> u32 {
        self.transfers.read()
    }

    #[external(v0)]
    fn rollovers_count(self: @ContractState) -> u32 {
        self.rollovers.read()
    }
}

#[starknet::contract]
mod MockVerifier {
    #[storage]
    struct Storage {}

    #[external(v0)]
    fn verify_groth16_proof_bn254(
        self: @ContractState, proof: Span<felt252>,
    ) -> Result<Span<u256>, felt252> {
        if proof.len() != 8 {
            return Result::Err('bad proof');
        }
        let mut out: Array<u256> = array![];
        let mut i = 0;
        while i < 8 {
            let low: u128 = (*proof.at(i)).try_into().unwrap();
            let high: u128 = (*proof.at(i + 1)).try_into().unwrap();
            out.append(u256 { low, high });
            i += 2;
        };
        Result::Ok(out.span())
    }
}

#[starknet::interface]
trait IGateway<T> {
    fn propose_action(ref self: T, action_hash: felt252, immediate: bool);
    fn approve_action(ref self: T, action_hash: felt252);
    fn cancel_action(ref self: T, action_hash: felt252);
    fn execute_set_role(ref self: T, nonce: u64, actor: ContractAddress, new_mask: u8);
    fn emergency_revoke_role(ref self: T, actor: ContractAddress, revoke_bits: u8);
    fn set_relayer(ref self: T, relayer: ContractAddress, allowed: bool);
    fn pause(ref self: T, mask: u8);
    fn execute_unpause(ref self: T, nonce: u64, clear_mask: u8);
    fn freeze(ref self: T, who: ContractAddress);
    fn execute_unfreeze(ref self: T, nonce: u64, who: ContractAddress);
    fn execute_set_caps(
        ref self: T, nonce: u64, personal_cap: u256, business_cap: u256, global_cap: u256,
    );
    fn execute_set_timelock_delay(ref self: T, nonce: u64, new_delay: u64);
    fn execute_rotate_ledger_auditor(ref self: T, nonce: u64, x: felt252, y: felt252);
    fn execute_revoke_external_tongo(ref self: T, nonce: u64, external_tongo: ContractAddress);
    fn execute_upgrade(ref self: T, nonce: u64, new_class_hash: ClassHash);
    fn execute_freeze_upgrades(ref self: T, nonce: u64);
    fn escalate_incident(
        ref self: T, account: ContractAddress, case_id_hash: felt252, reason_hash: felt252,
    );
    fn admit_account(
        ref self: T,
        account: ContractAddress,
        account_class: u8,
        can_shielded_fund: bool,
        can_receive: bool,
    );
    fn admit_smart_account(
        ref self: T,
        account: ContractAddress,
        expected_class: u8,
        can_shielded_fund: bool,
        can_receive: bool,
    );
    fn register_confidential_key(
        ref self: T, x: felt252, y: felt252, r_x: felt252, r_y: felt252, s: felt252,
    );
    fn propose_key_rotation(
        ref self: T, new_x: felt252, new_y: felt252, r_x: felt252, r_y: felt252, s: felt252,
    );
    fn cancel_key_rotation(ref self: T);
    fn execute_key_rotation(ref self: T);
    fn deposit_public_to_confidential(
        ref self: T, to_x: felt252, to_y: felt252, tongo_units: u128,
    );
    fn deposit_public_to_confidential_idempotent(
        ref self: T, op_id: felt252, to_x: felt252, to_y: felt252, tongo_units: u128,
    );
    fn confidential_transfer(ref self: T, payload: Span<felt252>);
    fn confidential_rollover(ref self: T, payload: Span<felt252>);
    fn withdraw_confidential_to_public(ref self: T, payload: Span<felt252>);
    fn ragequit_confidential_to_public(ref self: T, payload: Span<felt252>);
    fn public_transfer_external(ref self: T, to: ContractAddress, amount: u256);
    fn public_transfer_external_idempotent(
        ref self: T, op_id: felt252, to: ContractAddress, amount: u256,
    );
    fn account_owner(self: @T, x: felt252, y: felt252) -> ContractAddress;
    fn account_owner_raw(self: @T, x: felt252, y: felt252) -> ContractAddress;
    fn is_key_retired(self: @T, x: felt252, y: felt252) -> bool;
    fn is_halted(self: @T) -> bool;
    fn is_paused(self: @T, flag: u8) -> bool;
    fn get_pause_mask(self: @T) -> u8;
    fn has_role(self: @T, actor: ContractAddress, role: u8) -> bool;
    fn get_role(self: @T, actor: ContractAddress) -> u8;
    fn get_account_status(self: @T, actor: ContractAddress) -> (u8, bool, bool, bool, bool, u64);
    fn get_account_class(self: @T, actor: ContractAddress) -> u8;
    fn get_account_key(self: @T, actor: ContractAddress) -> PubKey;
    fn is_op_settled(self: @T, actor: ContractAddress, op_id: felt252) -> bool;
    fn get_caps(self: @T) -> (u256, u256, u256);
    fn daily_exit_usage(self: @T, day: u64, account: ContractAddress) -> (u256, u256);
    fn governance_state(self: @T) -> (u32, u32, u32, u8, u64, bool);
}

#[starknet::interface]
trait IPool<T> {
    fn set_relayer_only_claims(ref self: T, enabled: bool);
    fn fund(ref self: T, e: u64, cm: u256, proof: Span<felt252>);
    fn claim(ref self: T, e: u64, x: felt252, y: felt252, proof: Span<felt252>);
    fn refund(ref self: T, e: u64, cm: u256);
    fn reclaim(ref self: T, e: u64, cm: u256, proof: Span<felt252>);
    fn details(self: @T, e: u64) -> (u32, u64, u64, u256, u32, u256);
}

#[starknet::interface]
trait IPersonal<T> {
    fn __validate__(self: @T, calls: Array<Call>) -> felt252;
    fn __execute__(ref self: T, calls: Array<Call>) -> Array<Span<felt252>>;
    fn execute_from_outside(
        ref self: T,
        expected_caller: felt252,
        nonce: felt252,
        execute_after: u64,
        execute_before: u64,
        calls: Array<Call>,
        signature: Span<felt252>,
    ) -> Array<Span<felt252>>;
    fn is_valid_signature(self: @T, hash: felt252, signature: Array<felt252>) -> felt252;
    fn rotate_public_key(ref self: T, new_public_key: felt252);
    fn set_passkey(ref self: T, x: u256, y: u256);
    fn set_guardian(ref self: T, guardian: ContractAddress, delay: u64);
    fn revoke_guardian(ref self: T);
    fn bind_gateway_policy(ref self: T, gateway: ContractAddress, ledger: ContractAddress);
    fn migrate_gateway_policy(ref self: T, new_gateway: ContractAddress, new_ledger: ContractAddress);
    fn initiate_recovery(ref self: T, new_public_key: felt252);
    fn cancel_recovery(ref self: T);
    fn finalize_recovery(ref self: T);
    fn account_class(self: @T) -> u8;
    fn get_public_key(self: @T) -> felt252;
    fn is_outside_nonce_used(self: @T, nonce: felt252) -> bool;
    fn get_policy(self: @T) -> (ContractAddress, ContractAddress);
}

#[starknet::interface]
trait IBusiness<T> {
    fn propose_policy_action(ref self: T, action_hash: felt252);
    fn approve_policy_action(ref self: T, action_hash: felt252);
    fn cancel_policy_action(ref self: T, action_hash: felt252);
    fn execute_set_role(ref self: T, nonce: u64, member: ContractAddress, role_mask: u8);
    fn revoke_member(ref self: T, member: ContractAddress);
    fn execute_set_threshold(ref self: T, nonce: u64, threshold: u32);
    fn lower_daily_public_cap(ref self: T, new_cap: u256);
    fn execute_set_daily_public_cap(ref self: T, nonce: u64, cap: u256);
    fn pause(ref self: T);
    fn execute_unpause(ref self: T, nonce: u64);
    fn invalidate_pending_proposals(ref self: T);
    fn propose_payment(
        ref self: T,
        to: ContractAddress,
        selector: felt252,
        calldata_hash: felt252,
        public_amount: u256,
        expires_at: u64,
    ) -> u64;
    fn approve_payment(ref self: T, proposal_id: u64);
    fn cancel_payment(ref self: T, proposal_id: u64);
    fn execute_payment(ref self: T, proposal_id: u64, call: Call) -> Span<felt252>;
    fn account_class(self: @T) -> u8;
    fn get_role(self: @T, member: ContractAddress) -> u8;
    fn is_viewer(self: @T, member: ContractAddress) -> bool;
}

#[starknet::interface]
trait IRegistry<T> {
    fn propose_action(ref self: T, action_hash: felt252, immediate: bool);
    fn approve_action(ref self: T, action_hash: felt252);
    fn cancel_action(ref self: T, action_hash: felt252);
    fn execute_set_role(ref self: T, nonce: u64, actor: ContractAddress, new_mask: u8);
    fn emergency_revoke_role(ref self: T, actor: ContractAddress, revoke_bits: u8);
    fn pause(ref self: T);
    fn execute_unpause(ref self: T, nonce: u64);
    fn execute_auditor_rotation(ref self: T, nonce: u64, x: felt252, y: felt252);
    fn grant_disclosure(
        ref self: T,
        grant_id: felt252,
        reviewer: ContractAddress,
        scope_hash: felt252,
        purpose_tag: felt252,
        expires_at: u64,
        incoming_only: bool,
    );
    fn revoke_disclosure(ref self: T, grant_id: felt252);
    fn is_disclosure_valid(
        self: @T,
        grant_id: felt252,
        owner: ContractAddress,
        reviewer: ContractAddress,
        scope_hash: felt252,
    ) -> bool;
    fn issue_credential(
        ref self: T,
        credential_id: felt252,
        subject: ContractAddress,
        credential_type: felt252,
        claim_commitment: felt252,
        expires_at: u64,
    );
    fn revoke_credential(ref self: T, issuer: ContractAddress, credential_id: felt252);
    fn verify_credential(
        self: @T,
        issuer: ContractAddress,
        credential_id: felt252,
        subject: ContractAddress,
        credential_type: felt252,
        claim_commitment: felt252,
    ) -> bool;
    fn record_compliance_access(
        ref self: T, case_id_hash: felt252, auditor_epoch: u64, scope_commitment: felt252,
    ) -> u64;
    fn record_scoped_access(
        ref self: T,
        owner: ContractAddress,
        grant_id: felt252,
        scope_hash: felt252,
        case_id_hash: felt252,
    ) -> u64;
    fn current_auditor(self: @T) -> (u64, PubKey, u64);
    fn auditor_at(self: @T, epoch: u64) -> (PubKey, u64);
    fn access_log_count(self: @T) -> u64;
}

fn addr(v: felt252) -> ContractAddress {
    v.try_into().unwrap()
}

fn scalar_mul_g(sk: felt252) -> (felt252, felt252) {
    let gen = EcPointTrait::new_nz(stark_curve::GEN_X, stark_curve::GEN_Y).unwrap();
    let mut state = EcStateTrait::init();
    state.add_mul(sk, gen);
    let pt: EcPoint = state.finalize();
    let nz: NonZeroEcPoint = pt.try_into().unwrap();
    nz.coordinates()
}

fn sign_pop(
    chain_id: felt252,
    gateway: ContractAddress,
    account: ContractAddress,
    nonce: u64,
    sk: felt252,
    k: felt252,
) -> (felt252, felt252, felt252, felt252, felt252) {
    let (px, py) = scalar_mul_g(sk);
    let (rx, ry) = scalar_mul_g(k);
    let e = poseidon_hash_span(
        array![
            'OBIBA_POP_V2',
            chain_id,
            gateway.into(),
            account.into(),
            nonce.into(),
            px,
            py,
            rx,
            ry,
        ]
            .span(),
    );
    let e_u256: u256 = e.into();
    let sk_u256: u256 = sk.into();
    let k_u256: u256 = k.into();
    let order_nz: NonZero<u256> = STARK_CURVE_ORDER.try_into().unwrap();
    let e_mod = e_u256 % STARK_CURVE_ORDER;
    let (_, prod_mod) = u512_safe_div_rem_by_u256(e_mod.wide_mul(sk_u256), order_nz);
    let s_u256 = (k_u256 + prod_mod) % STARK_CURVE_ORDER;
    let s: felt252 = s_u256.try_into().unwrap();
    (px, py, rx, ry, s)
}

fn pack_proof(root: u256, nf: u256, msg: felt252, scope: u256) -> Array<felt252> {
    let m = digest(msg);
    array![
        root.low.into(),
        root.high.into(),
        nf.low.into(),
        nf.high.into(),
        m.low.into(),
        m.high.into(),
        scope.low.into(),
        scope.high.into(),
    ]
}

fn pool_scope(
    pool: ContractAddress, asset: ContractAddress, ledger: ContractAddress, e: u64, op: felt252,
) -> u256 {
    digest(
        poseidon_hash_span(
            array![op, 'SN_SEPOLIA', pool.into(), asset.into(), ledger.into(), e.into()].span(),
        ),
    )
}

fn gw_hash(gw: ContractAddress, tag: felt252, nonce: u64, params: Array<felt252>) -> felt252 {
    let mut data: Array<felt252> = array![
        'OBIBA_GOV_V1', tag, 'SN_SEPOLIA', gw.into(), nonce.into(),
    ];
    let mut i = 0;
    while i < params.len() {
        data.append(*params.at(i));
        i += 1;
    };
    poseidon_hash_span(data.span())
}

fn reg_hash(reg: ContractAddress, tag: felt252, nonce: u64, params: Array<felt252>) -> felt252 {
    let mut data: Array<felt252> = array![
        'OBIBA_REG_V1', tag, 'SN_SEPOLIA', reg.into(), nonce.into(),
    ];
    let mut i = 0;
    while i < params.len() {
        data.append(*params.at(i));
        i += 1;
    };
    poseidon_hash_span(data.span())
}

fn biz_hash(biz: ContractAddress, tag: felt252, nonce: u64, params: Array<felt252>) -> felt252 {
    let mut data: Array<felt252> = array![
        'OBIBA_BIZ_V1', tag, 'SN_SEPOLIA', biz.into(), nonce.into(),
    ];
    let mut i = 0;
    while i < params.len() {
        data.append(*params.at(i));
        i += 1;
    };
    poseidon_hash_span(data.span())
}

fn approve_and_wait_gw(
    gw: IGatewayDispatcher,
    owner: ContractAddress,
    checker: ContractAddress,
    h: felt252,
    immediate: bool,
    wait_ts: u64,
) {
    set_contract_address(owner);
    gw.propose_action(h, immediate);
    set_contract_address(checker);
    gw.approve_action(h);
    if !immediate {
        set_block_timestamp(wait_ts);
    }
}

#[derive(Copy, Drop)]
struct Env {
    owner: ContractAddress,
    checker: ContractAddress,
    security: ContractAddress,
    ops: ContractAddress,
    vault: ContractAddress,
    token: IMockTokenDispatcher,
    ledger: IMockLedgerDispatcher,
    verifier: ContractAddress,
    gateway: IGatewayDispatcher,
    pool: IPoolDispatcher,
}

fn setup_env() -> Env {
    set_chain_id('SN_SEPOLIA');
    set_block_timestamp(1000);
    let owner = addr(0xA1);
    let checker = addr(0xA2);
    let security = addr(0xA3);
    let ops = addr(0xA4);
    let vault = addr(0xB1);
    let (tok_addr, _) = deploy_syscall(MockToken::TEST_CLASS_HASH.try_into().unwrap(), 1, array![].span(), false)
        .unwrap_syscall();
    let (ver_addr, _) = deploy_syscall(
        MockVerifier::TEST_CLASS_HASH.try_into().unwrap(), 2, array![].span(), false,
    )
        .unwrap_syscall();
    let (led_addr, _) = deploy_syscall(
        MockLedger::TEST_CLASS_HASH.try_into().unwrap(),
        3,
        array![tok_addr.into(), vault.into(), owner.into(), 1000, 0].span(),
        false,
    )
        .unwrap_syscall();
    let (gw_addr, _) = deploy_syscall(
        ObibaPrivacyGateway::TEST_CLASS_HASH.try_into().unwrap(),
        4,
        array![
            owner.into(),
            checker.into(),
            security.into(),
            ops.into(),
            tok_addr.into(),
            6,
            led_addr.into(),
            vault.into(),
            100,
            50000,
            0,
            200000,
            0,
            250000,
            0,
        ]
            .span(),
        false,
    )
        .unwrap_syscall();
    let ledger = IMockLedgerDispatcher { contract_address: led_addr };
    ledger.set_owner(gw_addr);
    let (pool_addr, _) = deploy_syscall(
        ObibaShieldedPool::TEST_CLASS_HASH.try_into().unwrap(),
        5,
        array![gw_addr.into(), ver_addr.into(), 10, 300, 600].span(),
        false,
    )
        .unwrap_syscall();
    let tok = IMockTokenDispatcher { contract_address: tok_addr };
    set_contract_address(vault);
    tok.approve(led_addr, 1000000000000);
    Env {
        owner,
        checker,
        security,
        ops,
        vault,
        token: tok,
        ledger,
        verifier: ver_addr,
        gateway: IGatewayDispatcher { contract_address: gw_addr },
        pool: IPoolDispatcher { contract_address: pool_addr },
    }
}

#[test]
fn test_full_flows_idempotency_and_retired_key_drain() {
    let env = setup_env();
    let alice = addr(0xC1);
    let bob = addr(0xC2);
    let ext = addr(0xD1);

    set_contract_address(env.ops);
    env.gateway.admit_account(alice, 1, true, true);
    env.gateway.admit_account(bob, 2, true, true);

    let (ax, ay, arx, ary, asig) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, alice, 0, 111, 222);
    set_contract_address(alice);
    env.gateway.register_confidential_key(ax, ay, arx, ary, asig);

    let (bx, by, brx, bry, bsig) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, bob, 0, 333, 444);
    set_contract_address(bob);
    env.gateway.register_confidential_key(bx, by, brx, bry, bsig);

    env.token.mint(alice, 200000);
    set_contract_address(alice);
    env.token.approve(env.gateway.contract_address, 100000);
    env.gateway.deposit_public_to_confidential_idempotent('DEP_1', ax, ay, 40);
    assert(env.gateway.is_op_settled(alice, 'DEP_1'), 'settled');
    assert(env.token.balance_of(env.vault) == 40000, 'vault');
    assert(env.token.allowance(env.gateway.contract_address, env.ledger.contract_address) == 0, 'al0');

    env.gateway.confidential_transfer(array![ax, ay, bx, by].span());
    set_contract_address(bob);
    env.gateway.confidential_rollover(array![bx, by].span());

    let (ax2, ay2, arx2, ary2, asig2) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, alice, 1, 555, 666);
    set_contract_address(alice);
    env.gateway.propose_key_rotation(ax2, ay2, arx2, ary2, asig2);
    set_block_timestamp(1101);
    env.gateway.execute_key_rotation();
    assert(env.gateway.is_key_retired(ax, ay), 'retired');
    assert(env.gateway.account_owner_raw(ax, ay) == alice, 'raw owner');
    assert(env.gateway.account_owner(ax, ay) == addr(0), 'active hidden');

    env.gateway.confidential_rollover(array![ax, ay].span());
    env.gateway.withdraw_confidential_to_public(array![ax, ay, ext.into(), 10].span());
    assert(env.token.balance_of(ext) == 10000, 'drained old key');

    env.gateway.public_transfer_external_idempotent('PUB_1', ext, 15000);
    assert(env.gateway.is_op_settled(alice, 'PUB_1'), 'pub settled');
    assert(env.token.balance_of(ext) == 25000, 'ext total');
}

#[test]
#[should_panic(expected: ('duplicate', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_idempotent_deposit_replay_rejected() {
    let env = setup_env();
    let alice = addr(0xC1);
    set_contract_address(env.ops);
    env.gateway.admit_account(alice, 1, true, true);
    let (ax, ay, arx, ary, asig) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, alice, 0, 111, 222);
    set_contract_address(alice);
    env.gateway.register_confidential_key(ax, ay, arx, ary, asig);
    env.token.mint(alice, 100000);
    env.token.approve(env.gateway.contract_address, 100000);
    env.gateway.deposit_public_to_confidential_idempotent('OP_1', ax, ay, 10);
    env.gateway.deposit_public_to_confidential_idempotent('OP_1', ax, ay, 10);
}

#[test]
#[should_panic(expected: ('retired', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_deposit_to_retired_key_rejected() {
    let env = setup_env();
    let alice = addr(0xC1);
    set_contract_address(env.ops);
    env.gateway.admit_account(alice, 1, true, true);
    let (ax, ay, arx, ary, asig) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, alice, 0, 111, 222);
    set_contract_address(alice);
    env.gateway.register_confidential_key(ax, ay, arx, ary, asig);
    let (ax2, ay2, arx2, ary2, asig2) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, alice, 1, 555, 666);
    env.gateway.propose_key_rotation(ax2, ay2, arx2, ary2, asig2);
    set_block_timestamp(1101);
    env.gateway.execute_key_rotation();
    env.token.mint(alice, 50000);
    env.token.approve(env.gateway.contract_address, 50000);
    env.gateway.deposit_public_to_confidential(ax, ay, 5);
}

#[test]
#[should_panic(expected: ('taken', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_retired_key_hijack_rejected() {
    let env = setup_env();
    let alice = addr(0xC1);
    let attacker = addr(0xC2);
    set_contract_address(env.ops);
    env.gateway.admit_account(alice, 1, true, true);
    env.gateway.admit_account(attacker, 1, true, true);
    let (ax, ay, arx, ary, asig) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, alice, 0, 111, 222);
    set_contract_address(alice);
    env.gateway.register_confidential_key(ax, ay, arx, ary, asig);
    let (ax2, ay2, arx2, ary2, asig2) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, alice, 1, 555, 666);
    env.gateway.propose_key_rotation(ax2, ay2, arx2, ary2, asig2);
    set_block_timestamp(1101);
    env.gateway.execute_key_rotation();
    let (hx, hy, hrx, hry, hsig) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, attacker, 0, 111, 777);
    set_contract_address(attacker);
    env.gateway.register_confidential_key(hx, hy, hrx, hry, hsig);
}

#[test]
#[should_panic(expected: ('pop', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_schnorr_pop_nonce_replay_rejected() {
    let env = setup_env();
    let alice = addr(0xC1);
    set_contract_address(env.ops);
    env.gateway.admit_account(alice, 1, true, true);
    let (ax, ay, arx, ary, asig) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, alice, 0, 111, 222);
    set_contract_address(alice);
    env.gateway.register_confidential_key(ax, ay, arx, ary, asig);
    let (ax2, ay2, arx2, ary2, asig2) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, alice, 0, 555, 666);
    env.gateway.propose_key_rotation(ax2, ay2, arx2, ary2, asig2);
}

#[test]
#[should_panic(expected: ('pop', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_schnorr_malleated_scalar_rejected() {
    let env = setup_env();
    let alice = addr(0xC1);
    set_contract_address(env.ops);
    env.gateway.admit_account(alice, 1, true, true);
    let (ax, ay, arx, ary, _) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, alice, 0, 111, 222);
    let bad_s_u256: u256 = STARK_CURVE_ORDER + 1;
    let bad_s: felt252 = bad_s_u256.try_into().unwrap();
    set_contract_address(alice);
    env.gateway.register_confidential_key(ax, ay, arx, ary, bad_s);
}

#[test]
fn test_granular_pause_rbac_maker_checker_and_emergency_revoke() {
    let env = setup_env();
    let alice = addr(0xC1);
    let bob = addr(0xC2);
    let support = addr(0xE1);
    let relayer = addr(0xE2);

    let h_sup = gw_hash(env.gateway.contract_address, 'SET_ROLE', 1, array![support.into(), ROLE_SUPPORT.into()]);
    approve_and_wait_gw(env.gateway, env.owner, env.checker, h_sup, false, 1101);
    set_contract_address(env.owner);
    env.gateway.execute_set_role(1, support, ROLE_SUPPORT);
    assert(env.gateway.has_role(support, ROLE_SUPPORT), 'sup role');

    set_contract_address(env.ops);
    env.gateway.set_relayer(relayer, true);
    assert(env.gateway.has_role(relayer, ROLE_RELAYER), 'relayer');
    env.gateway.admit_account(alice, 1, true, true);
    env.gateway.admit_account(bob, 1, true, true);

    let (ax, ay, arx, ary, asig) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, alice, 0, 111, 222);
    set_contract_address(alice);
    env.gateway.register_confidential_key(ax, ay, arx, ary, asig);
    let (bx, by, brx, bry, bsig) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, bob, 0, 333, 444);
    set_contract_address(bob);
    env.gateway.register_confidential_key(bx, by, brx, bry, bsig);

    set_contract_address(support);
    env.gateway.escalate_incident(alice, 'CASE_99', 'SUSPICIOUS');

    set_contract_address(env.security);
    env.gateway.pause(PAUSE_WITHDRAWALS);
    assert(env.gateway.is_paused(PAUSE_WITHDRAWALS), 'w paused');
    assert(!env.gateway.is_paused(PAUSE_TRANSFERS), 't open');

    set_contract_address(alice);
    env.gateway.confidential_transfer(array![ax, ay, bx, by].span());

    let h_unp = gw_hash(env.gateway.contract_address, 'UNPAUSE', 2, array![PAUSE_WITHDRAWALS.into()]);
    approve_and_wait_gw(env.gateway, env.owner, env.checker, h_unp, true, 1101);
    set_contract_address(env.owner);
    env.gateway.execute_unpause(2, PAUSE_WITHDRAWALS);
    assert(!env.gateway.is_paused(PAUSE_WITHDRAWALS), 'w resumed');

    set_contract_address(env.security);
    env.gateway.emergency_revoke_role(relayer, ROLE_RELAYER);
    assert(!env.gateway.has_role(relayer, ROLE_RELAYER), 'revoked immediately');

    let h_aud = gw_hash(env.gateway.contract_address, 'ROTATE_AUDITOR', 3, array![ax, ay]);
    approve_and_wait_gw(env.gateway, env.owner, env.checker, h_aud, false, 1205);
    set_contract_address(env.owner);
    env.gateway.execute_rotate_ledger_auditor(3, ax, ay);
    assert(env.ledger.get_auditor() == PubKey { x: ax, y: ay }, 'aud rotated');

    let ext_tongo = addr(0x999);
    let h_rev = gw_hash(env.gateway.contract_address, 'REVOKE_TONGO', 4, array![ext_tongo.into()]);
    approve_and_wait_gw(env.gateway, env.owner, env.checker, h_rev, false, 1310);
    set_contract_address(env.owner);
    env.gateway.execute_revoke_external_tongo(4, ext_tongo);
    assert(env.ledger.last_revoked_tongo() == ext_tongo, 'revoked tongo');
}

#[test]
#[should_panic(expected: ('closed', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_granular_withdrawal_pause_blocks_withdraw() {
    let env = setup_env();
    let alice = addr(0xC1);
    set_contract_address(env.ops);
    env.gateway.admit_account(alice, 1, true, true);
    let (ax, ay, arx, ary, asig) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, alice, 0, 111, 222);
    set_contract_address(alice);
    env.gateway.register_confidential_key(ax, ay, arx, ary, asig);
    set_contract_address(env.security);
    env.gateway.pause(PAUSE_WITHDRAWALS);
    set_contract_address(alice);
    env.gateway.withdraw_confidential_to_public(array![ax, ay, addr(0xD1).into(), 1].span());
}

#[test]
#[should_panic(expected: ('auth', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_support_cannot_freeze_account() {
    let env = setup_env();
    let support = addr(0xE1);
    let h = gw_hash(env.gateway.contract_address, 'SET_ROLE', 1, array![support.into(), ROLE_SUPPORT.into()]);
    approve_and_wait_gw(env.gateway, env.owner, env.checker, h, false, 1101);
    set_contract_address(env.owner);
    env.gateway.execute_set_role(1, support, ROLE_SUPPORT);
    set_contract_address(support);
    env.gateway.freeze(addr(0xC1));
}

#[test]
#[should_panic(expected: ('auth', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_support_cannot_admit_or_pause() {
    let env = setup_env();
    let support = addr(0xE1);
    let h = gw_hash(env.gateway.contract_address, 'SET_ROLE', 1, array![support.into(), ROLE_SUPPORT.into()]);
    approve_and_wait_gw(env.gateway, env.owner, env.checker, h, false, 1101);
    set_contract_address(env.owner);
    env.gateway.execute_set_role(1, support, ROLE_SUPPORT);
    set_contract_address(support);
    env.gateway.pause(PAUSE_DEPOSITS);
}

#[test]
#[should_panic(expected: ('support sod', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_support_cannot_be_combined_with_ops_admin() {
    let env = setup_env();
    let support = addr(0xE1);
    let bad_mask = ROLE_SUPPORT | ROLE_OPS_ADMIN;
    let h = gw_hash(env.gateway.contract_address, 'SET_ROLE', 1, array![support.into(), bad_mask.into()]);
    approve_and_wait_gw(env.gateway, env.owner, env.checker, h, false, 1101);
    set_contract_address(env.owner);
    env.gateway.execute_set_role(1, support, bad_mask);
}

#[test]
#[should_panic(expected: ('relayer sod', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_relayer_cannot_hold_admin_role() {
    let env = setup_env();
    set_contract_address(env.ops);
    env.gateway.set_relayer(env.security, true);
}

#[test]
#[should_panic(expected: ('unapproved', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_owner_cannot_execute_without_checker_approval() {
    let env = setup_env();
    let h = gw_hash(env.gateway.contract_address, 'SET_CAPS', 1, array![90000, 0, 200000, 0, 300000, 0]);
    set_contract_address(env.owner);
    env.gateway.propose_action(h, false);
    set_block_timestamp(2000);
    env.gateway.execute_set_caps(1, 90000, 200000, 300000);
}

#[test]
#[should_panic(expected: ('timelock', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_immediate_flag_rejected_for_timelocked_caps() {
    let env = setup_env();
    let h = gw_hash(env.gateway.contract_address, 'SET_CAPS', 1, array![90000, 0, 200000, 0, 300000, 0]);
    approve_and_wait_gw(env.gateway, env.owner, env.checker, h, true, 1000);
    set_contract_address(env.owner);
    env.gateway.execute_set_caps(1, 90000, 200000, 300000);
}

#[test]
#[should_panic(expected: ('timelock', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_expired_gov_action_rejected() {
    let env = setup_env();
    let h = gw_hash(env.gateway.contract_address, 'SET_CAPS', 1, array![90000, 0, 200000, 0, 300000, 0]);
    approve_and_wait_gw(env.gateway, env.owner, env.checker, h, false, 1100 + ACTION_GRACE_PERIOD + 1);
    set_contract_address(env.owner);
    env.gateway.execute_set_caps(1, 90000, 200000, 300000);
}

#[test]
#[should_panic(expected: ('unapproved', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_security_admin_cancels_malicious_upgrade() {
    let env = setup_env();
    let bad_class: ClassHash = 0x12345.try_into().unwrap();
    let h = gw_hash(env.gateway.contract_address, 'UPGRADE', 1, array![bad_class.into()]);
    approve_and_wait_gw(env.gateway, env.owner, env.checker, h, false, 1105);
    set_contract_address(env.security);
    env.gateway.cancel_action(h);
    set_contract_address(env.owner);
    env.gateway.execute_upgrade(1, bad_class);
}

#[test]
#[should_panic(expected: ('upgrade', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_frozen_upgrades_block_future_upgrade() {
    let env = setup_env();
    let hf = gw_hash(env.gateway.contract_address, 'FREEZE_UPGRADES', 1, array![]);
    approve_and_wait_gw(env.gateway, env.owner, env.checker, hf, false, 1105);
    set_contract_address(env.owner);
    env.gateway.execute_freeze_upgrades(1);
    let bad_class: ClassHash = 0x12345.try_into().unwrap();
    let hu = gw_hash(env.gateway.contract_address, 'UPGRADE', 2, array![bad_class.into()]);
    approve_and_wait_gw(env.gateway, env.owner, env.checker, hu, false, 1210);
    set_contract_address(env.owner);
    env.gateway.execute_upgrade(2, bad_class);
}

#[test]
#[should_panic(expected: ('last owner', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_cannot_remove_last_owner() {
    let env = setup_env();
    let h = gw_hash(env.gateway.contract_address, 'SET_ROLE', 1, array![env.owner.into(), 0]);
    approve_and_wait_gw(env.gateway, env.owner, env.checker, h, false, 1105);
    set_contract_address(env.owner);
    env.gateway.execute_set_role(1, env.owner, 0);
}

#[test]
#[should_panic(expected: ('accounting', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_withdraw_hidden_fee_to_sender_rejected() {
    let env = setup_env();
    let alice = addr(0xC1);
    set_contract_address(env.ops);
    env.gateway.admit_account(alice, 1, true, true);
    let (ax, ay, arx, ary, asig) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, alice, 0, 111, 222);
    set_contract_address(alice);
    env.gateway.register_confidential_key(ax, ay, arx, ary, asig);
    env.token.mint(env.vault, 100000);
    env.ledger.set_fee_to_sender_on_withdraw(500);
    env.gateway.withdraw_confidential_to_public(array![ax, ay, addr(0xD1).into(), 10].span());
}

#[test]
#[should_panic(expected: ('transfer', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_sender_fee_token_rejected_on_public_transfer() {
    let env = setup_env();
    let alice = addr(0xC1);
    set_contract_address(env.ops);
    env.gateway.admit_account(alice, 1, true, true);
    env.token.mint(alice, 100000);
    env.token.set_sender_fee_bps(100);
    set_contract_address(alice);
    env.token.approve(env.gateway.contract_address, 50000);
    env.gateway.public_transfer_external(addr(0xD1), 10000);
}

#[test]
#[should_panic(expected: ('reentrant', 'ENTRYPOINT_FAILED', 'ENTRYPOINT_FAILED', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_reentrancy_callback_rejected() {
    let env = setup_env();
    let alice = addr(0xC1);
    set_contract_address(env.ops);
    env.gateway.admit_account(alice, 1, true, true);
    let (ax, ay, arx, ary, asig) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, alice, 0, 111, 222);
    set_contract_address(alice);
    env.gateway.register_confidential_key(ax, ay, arx, ary, asig);
    env.token.mint(alice, 50000);
    env.token.approve(env.gateway.contract_address, 50000);
    env.token.set_reenter(env.gateway.contract_address, true);
    env.gateway.deposit_public_to_confidential(ax, ay, 5);
}

#[test]
#[should_panic(expected: ('addr', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_withdraw_to_asset_token_address_rejected() {
    let env = setup_env();
    let alice = addr(0xC1);
    set_contract_address(env.ops);
    env.gateway.admit_account(alice, 1, true, true);
    let (ax, ay, arx, ary, asig) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, alice, 0, 111, 222);
    set_contract_address(alice);
    env.gateway.register_confidential_key(ax, ay, arx, ary, asig);
    env.token.mint(env.vault, 50000);
    env.gateway.withdraw_confidential_to_public(
        array![ax, ay, env.token.contract_address.into(), 5].span(),
    );
}

#[test]
#[should_panic(expected: ('account cap', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_extreme_u256_amount_hits_clean_cap_not_overflow() {
    let env = setup_env();
    let alice = addr(0xC1);
    set_contract_address(env.ops);
    env.gateway.admit_account(alice, 1, true, true);
    set_contract_address(alice);
    env.gateway.public_transfer_external(
        addr(0xD1), u256 { low: 0xffffffffffffffffffffffffffffffff, high: 0xffffffffffffffffffffffffffffffff },
    );
}

#[test]
fn test_shielded_pool_exact_reclaim_binding_relayer_mode_and_halt_recovery() {
    let env = setup_env();
    let rec = addr(0xD9);
    let relayer = addr(0xE9);
    set_contract_address(env.ops);
    env.gateway.admit_account(rec, 1, false, true);
    env.gateway.set_relayer(relayer, true);
    let (rx, ry, rrx, rry, rsig) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, rec, 0, 777, 888);
    set_contract_address(rec);
    env.gateway.register_confidential_key(rx, ry, rrx, rry, rsig);

    let mut cms: Array<u256> = array![];
    let mut i: u32 = 0;
    while i < 8 {
        let p = addr(0x100 + i.into());
        let cm: u256 = 1000 + i.into();
        set_contract_address(env.ops);
        env.gateway.admit_account(p, 1, true, false);
        env.token.mint(p, 20000);
        set_contract_address(p);
        env.token.approve(env.pool.contract_address, 10000);
        let fscope = pool_scope(
            env.pool.contract_address, env.token.contract_address, env.ledger.contract_address, 1, 'OBIBA_FUND',
        );
        let proof = pack_proof(cm, 5000 + i.into(), p.into(), fscope);
        env.pool.fund(1, cm, proof.span());
        cms.append(cm);
        i += 1;
    };

    let l01 = node(*cms.at(0), *cms.at(1));
    let l23 = node(*cms.at(2), *cms.at(3));
    let l45 = node(*cms.at(4), *cms.at(5));
    let l67 = node(*cms.at(6), *cms.at(7));
    let root = node(node(l01, l23), node(l45, l67));

    set_contract_address(env.security);
    env.pool.set_relayer_only_claims(true);

    set_block_timestamp(1040);
    let cscope = pool_scope(
        env.pool.contract_address, env.token.contract_address, env.ledger.contract_address, 1, 'OBIBA_CLAIM',
    );
    let cmsg = poseidon_hash_span(array![rx, ry, rec.into()].span());
    set_contract_address(relayer);
    env.pool.claim(1, rx, ry, pack_proof(root, 9001, cmsg, cscope).span());
    assert(env.token.balance_of(env.vault) == 10000, 'claimed');

    set_contract_address(env.security);
    env.gateway.pause(PAUSE_ALL);

    set_block_timestamp(1650);
    let payer1 = addr(0x101);
    let cm1 = *cms.at(1);
    let rmsg = poseidon_hash_span(
        array!['OBIBA_RECLAIM', payer1.into(), cm1.low.into(), cm1.high.into()].span(),
    );
    set_contract_address(payer1);
    env.pool.reclaim(1, cm1, pack_proof(cm1, 9002, rmsg, cscope).span());
    assert(env.token.balance_of(payer1) == 20000, 'reclaimed while halted');
}

#[test]
#[should_panic(expected: ('binding', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_shielded_reclaim_cannot_substitute_other_commitment() {
    let env = setup_env();
    let mut i: u32 = 0;
    while i < 8 {
        let p = addr(0x100 + i.into());
        let cm: u256 = 1000 + i.into();
        set_contract_address(env.ops);
        env.gateway.admit_account(p, 1, true, false);
        env.token.mint(p, 20000);
        set_contract_address(p);
        env.token.approve(env.pool.contract_address, 10000);
        let fscope = pool_scope(
            env.pool.contract_address, env.token.contract_address, env.ledger.contract_address, 1, 'OBIBA_FUND',
        );
        env.pool.fund(1, cm, pack_proof(cm, 5000 + i.into(), p.into(), fscope).span());
        i += 1;
    };
    set_block_timestamp(1650);
    let payer0 = addr(0x100);
    let cm0: u256 = 1000;
    let cm1: u256 = 1001;
    let cscope = pool_scope(
        env.pool.contract_address, env.token.contract_address, env.ledger.contract_address, 1, 'OBIBA_CLAIM',
    );
    let rmsg = poseidon_hash_span(
        array!['OBIBA_RECLAIM', payer0.into(), cm0.low.into(), cm0.high.into()].span(),
    );
    set_contract_address(payer0);
    env.pool.reclaim(1, cm0, pack_proof(cm1, 9999, rmsg, cscope).span());
}

#[test]
#[should_panic(expected: ('relayer', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_shielded_claim_rejects_revoked_relayer() {
    let env = setup_env();
    let relayer = addr(0xE9);
    set_contract_address(env.ops);
    env.gateway.set_relayer(relayer, true);
    set_contract_address(env.security);
    env.pool.set_relayer_only_claims(true);
    env.gateway.emergency_revoke_role(relayer, ROLE_RELAYER);
    set_contract_address(relayer);
    env.pool.claim(1, 1, 2, array![].span());
}

#[test]
fn test_personal_account_hardening_outside_exec_and_recovery_veto() {
    let env = setup_env();
    let guardian = addr(0xF1);
    let relayer = addr(0xF2);
    let (pub_x, _) = scalar_mul_g(0x1234);
    let (acc_addr, _) = deploy_syscall(
        ObibaPersonalAccount::TEST_CLASS_HASH.try_into().unwrap(),
        21,
        array![
            pub_x,
            guardian.into(),
            120,
            env.gateway.contract_address.into(),
            env.ledger.contract_address.into(),
            1,
        ]
            .span(),
        false,
    )
        .unwrap_syscall();
    let acc = IPersonalDispatcher { contract_address: acc_addr };
    assert(acc.account_class() == 1, 'class 1');

    set_contract_address(env.ops);
    env.gateway.admit_smart_account(acc_addr, 1, true, true);

    set_contract_address(guardian);
    acc.initiate_recovery(0x9999);
    set_contract_address(acc_addr);
    acc.set_guardian(addr(0xF3), 180);

    set_contract_address(addr(0xF3));
    acc.initiate_recovery(0x8888);
    set_block_timestamp(1185);
    acc.finalize_recovery();
    assert(acc.get_public_key() == 0x8888, 'recovered');

    set_contract_address(env.gateway.contract_address);
    acc.migrate_gateway_policy(addr(0xAA1), addr(0xAA2));
    let (ng, nl) = acc.get_policy();
    assert(ng == addr(0xAA1) && nl == addr(0xAA2), 'migrated');
    let _ = relayer;
}

#[test]
#[should_panic(expected: ('locked', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_personal_account_cannot_overwrite_bound_ledger() {
    let env = setup_env();
    let (acc_addr, _) = deploy_syscall(
        ObibaPersonalAccount::TEST_CLASS_HASH.try_into().unwrap(),
        22,
        array![
            0x1234,
            addr(0xF1).into(),
            120,
            env.gateway.contract_address.into(),
            env.ledger.contract_address.into(),
            1,
        ]
            .span(),
        false,
    )
        .unwrap_syscall();
    let acc = IPersonalDispatcher { contract_address: acc_addr };
    set_contract_address(acc_addr);
    acc.bind_gateway_policy(addr(0x91), addr(0x92));
}

#[test]
#[should_panic(expected: ('auth', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_personal_account_non_gateway_cannot_migrate_policy() {
    let env = setup_env();
    let (acc_addr, _) = deploy_syscall(
        ObibaPersonalAccount::TEST_CLASS_HASH.try_into().unwrap(),
        23,
        array![
            0x1234,
            addr(0xF1).into(),
            120,
            env.gateway.contract_address.into(),
            env.ledger.contract_address.into(),
            1,
        ]
            .span(),
        false,
    )
        .unwrap_syscall();
    let acc = IPersonalDispatcher { contract_address: acc_addr };
    set_contract_address(acc_addr);
    acc.migrate_gateway_policy(addr(0x91), addr(0x92));
}

#[test]
#[should_panic(expected: ('version', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_personal_account_rejects_v0_tx() {
    let env = setup_env();
    let (acc_addr, _) = deploy_syscall(
        ObibaPersonalAccount::TEST_CLASS_HASH.try_into().unwrap(),
        24,
        array![
            0x1234,
            addr(0xF1).into(),
            120,
            env.gateway.contract_address.into(),
            env.ledger.contract_address.into(),
            1,
        ]
            .span(),
        false,
    )
        .unwrap_syscall();
    let acc = IPersonalDispatcher { contract_address: acc_addr };
    set_version(0);
    set_contract_address(addr(0));
    acc.__execute__(array![]);
}

#[test]
fn test_adversarial_personal_account_p256_high_s_malleability_rejected() {
    let env = setup_env();
    let (acc_addr, _) = deploy_syscall(
        ObibaPersonalAccount::TEST_CLASS_HASH.try_into().unwrap(),
        25,
        array![
            0x1234,
            addr(0xF1).into(),
            120,
            env.gateway.contract_address.into(),
            env.ledger.contract_address.into(),
            1,
        ]
            .span(),
        false,
    )
        .unwrap_syscall();
    let acc = IPersonalDispatcher { contract_address: acc_addr };
    let px: u256 = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296;
    let py: u256 = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5;
    set_contract_address(acc_addr);
    acc.set_passkey(px, py);
    let high_s: u256 = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550;
    let res = acc.is_valid_signature(
        0x123, array![1, 1, 0, high_s.low.into(), high_s.high.into()],
    );
    assert(res == 0, 'high s rejected');
}

#[test]
#[should_panic(expected: ('window', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_outside_exec_expired_window_rejected() {
    let env = setup_env();
    let (acc_addr, _) = deploy_syscall(
        ObibaPersonalAccount::TEST_CLASS_HASH.try_into().unwrap(),
        26,
        array![
            0x1234,
            addr(0xF1).into(),
            120,
            env.gateway.contract_address.into(),
            env.ledger.contract_address.into(),
            1,
        ]
            .span(),
        false,
    )
        .unwrap_syscall();
    let acc = IPersonalDispatcher { contract_address: acc_addr };
    set_block_timestamp(2000);
    set_contract_address(addr(0xF2));
    acc.execute_from_outside('ANY_CALLER', 77, 1000, 1500, array![], array![1, 2].span());
}

#[test]
#[should_panic(expected: ('class mismatch', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_personal_account_cannot_be_admitted_as_business() {
    let env = setup_env();
    let (acc_addr, _) = deploy_syscall(
        ObibaPersonalAccount::TEST_CLASS_HASH.try_into().unwrap(),
        27,
        array![
            0x1234,
            addr(0xF1).into(),
            120,
            env.gateway.contract_address.into(),
            env.ledger.contract_address.into(),
            1,
        ]
            .span(),
        false,
    )
        .unwrap_syscall();
    set_contract_address(env.ops);
    env.gateway.admit_smart_account(acc_addr, 2, true, true);
}

#[test]
fn test_business_hardening_policy_epoch_and_actual_erc20_cap() {
    let env = setup_env();
    let admin1 = addr(0x51);
    let admin2 = addr(0x55);
    let maker = addr(0x52);
    let checker = addr(0x53);
    let ext = addr(0x59);
    let (biz_addr, _) = deploy_syscall(
        ObibaBusinessAccount::TEST_CLASS_HASH.try_into().unwrap(),
        31,
        array![
            admin1.into(),
            maker.into(),
            checker.into(),
            1,
            env.token.contract_address.into(),
            env.gateway.contract_address.into(),
            env.ledger.contract_address.into(),
            50000,
            0,
            100,
        ]
            .span(),
        false,
    )
        .unwrap_syscall();
    let biz = IBusinessDispatcher { contract_address: biz_addr };
    assert(biz.account_class() == 2, 'biz class');
    set_contract_address(env.ops);
    env.gateway.admit_smart_account(biz_addr, 2, true, true);

    let h_a2 = biz_hash(biz_addr, 'SET_ROLE', 1, array![admin2.into(), 1]);
    set_contract_address(admin1);
    biz.propose_policy_action(h_a2);
    set_block_timestamp(1105);
    biz.execute_set_role(1, admin2, 1);

    env.token.mint(biz_addr, 100000);
    let cd = array![ext.into(), 30000, 0];
    let cd_hash = poseidon_hash_span(cd.span());
    set_contract_address(maker);
    let pid = biz.propose_payment(env.token.contract_address, selector!("transfer"), cd_hash, 30000, 5000);
    set_contract_address(checker);
    biz.approve_payment(pid);
    biz.execute_payment(
        pid, Call { to: env.token.contract_address, selector: selector!("transfer"), calldata: cd.span() },
    );
    assert(env.token.balance_of(ext) == 30000, 'paid');
}

#[test]
#[should_panic(expected: ('daily cap', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_business_maker_cannot_lie_zero_public_amount_to_bypass_cap() {
    let env = setup_env();
    let admin1 = addr(0x51);
    let maker = addr(0x52);
    let checker = addr(0x53);
    let ext = addr(0x59);
    let (biz_addr, _) = deploy_syscall(
        ObibaBusinessAccount::TEST_CLASS_HASH.try_into().unwrap(),
        32,
        array![
            admin1.into(),
            maker.into(),
            checker.into(),
            1,
            env.token.contract_address.into(),
            env.gateway.contract_address.into(),
            env.ledger.contract_address.into(),
            50000,
            0,
            100,
        ]
            .span(),
        false,
    )
        .unwrap_syscall();
    let biz = IBusinessDispatcher { contract_address: biz_addr };
    env.token.mint(biz_addr, 100000);
    let cd = array![ext.into(), 80000, 0];
    let cd_hash = poseidon_hash_span(cd.span());
    set_contract_address(maker);
    let pid = biz.propose_payment(env.token.contract_address, selector!("transfer"), cd_hash, 0, 5000);
    set_contract_address(checker);
    biz.approve_payment(pid);
    biz.execute_payment(
        pid, Call { to: env.token.contract_address, selector: selector!("transfer"), calldata: cd.span() },
    );
}

#[test]
#[should_panic(expected: ('unapproved', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_business_revoked_checker_invalidates_pending_proposal() {
    let env = setup_env();
    let admin1 = addr(0x51);
    let maker = addr(0x52);
    let checker = addr(0x53);
    let ext = addr(0x59);
    let (biz_addr, _) = deploy_syscall(
        ObibaBusinessAccount::TEST_CLASS_HASH.try_into().unwrap(),
        33,
        array![
            admin1.into(),
            maker.into(),
            checker.into(),
            1,
            env.token.contract_address.into(),
            env.gateway.contract_address.into(),
            env.ledger.contract_address.into(),
            50000,
            0,
            100,
        ]
            .span(),
        false,
    )
        .unwrap_syscall();
    let biz = IBusinessDispatcher { contract_address: biz_addr };
    env.token.mint(biz_addr, 100000);
    let cd = array![ext.into(), 10000, 0];
    let cd_hash = poseidon_hash_span(cd.span());
    set_contract_address(maker);
    let pid = biz.propose_payment(env.token.contract_address, selector!("transfer"), cd_hash, 10000, 5000);
    set_contract_address(checker);
    biz.approve_payment(pid);
    set_contract_address(admin1);
    biz.revoke_member(checker);
    set_contract_address(maker);
    biz.execute_payment(
        pid, Call { to: env.token.contract_address, selector: selector!("transfer"), calldata: cd.span() },
    );
}

#[test]
#[should_panic(expected: ('role', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_business_cannot_combine_maker_and_checker() {
    let env = setup_env();
    let admin1 = addr(0x51);
    let maker = addr(0x52);
    let checker = addr(0x53);
    let (biz_addr, _) = deploy_syscall(
        ObibaBusinessAccount::TEST_CLASS_HASH.try_into().unwrap(),
        34,
        array![
            admin1.into(),
            maker.into(),
            checker.into(),
            1,
            env.token.contract_address.into(),
            env.gateway.contract_address.into(),
            env.ledger.contract_address.into(),
            50000,
            0,
            100,
        ]
            .span(),
        false,
    )
        .unwrap_syscall();
    let biz = IBusinessDispatcher { contract_address: biz_addr };
    let h = biz_hash(biz_addr, 'SET_ROLE', 1, array![maker.into(), 6]);
    set_contract_address(admin1);
    biz.propose_policy_action(h);
    set_block_timestamp(1105);
    biz.execute_set_role(1, maker, 6);
}

#[test]
#[should_panic(expected: ('second admin', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_business_single_admin_blocked_when_two_admins_exist() {
    let env = setup_env();
    let admin1 = addr(0x51);
    let admin2 = addr(0x55);
    let maker = addr(0x52);
    let checker = addr(0x53);
    let (biz_addr, _) = deploy_syscall(
        ObibaBusinessAccount::TEST_CLASS_HASH.try_into().unwrap(),
        35,
        array![
            admin1.into(),
            maker.into(),
            checker.into(),
            1,
            env.token.contract_address.into(),
            env.gateway.contract_address.into(),
            env.ledger.contract_address.into(),
            50000,
            0,
            100,
        ]
            .span(),
        false,
    )
        .unwrap_syscall();
    let biz = IBusinessDispatcher { contract_address: biz_addr };
    let h1 = biz_hash(biz_addr, 'SET_ROLE', 1, array![admin2.into(), 1]);
    set_contract_address(admin1);
    biz.propose_policy_action(h1);
    set_block_timestamp(1105);
    biz.execute_set_role(1, admin2, 1);

    let h2 = biz_hash(biz_addr, 'SET_CAP', 2, array![9999999, 0]);
    biz.propose_policy_action(h2);
    set_block_timestamp(1300);
    biz.execute_set_daily_public_cap(2, 9999999);
}

#[test]
fn test_compliance_registry_support_scoped_access_and_frontrun_resistance() {
    set_chain_id('SN_SEPOLIA');
    set_block_timestamp(1000);
    let owner = addr(0xA1);
    let checker = addr(0xA2);
    let security = addr(0xA3);
    let support = addr(0xE1);
    let comp = addr(0xE2);
    let attester = addr(0xE3);
    let user = addr(0xC1);
    let attacker = addr(0xC9);
    let (ax1, ay1) = scalar_mul_g(701);
    let (ax2, ay2) = scalar_mul_g(702);

    let (reg_addr, _) = deploy_syscall(
        ObibaComplianceRegistry::TEST_CLASS_HASH.try_into().unwrap(),
        41,
        array![owner.into(), checker.into(), security.into(), ax1, ay1, 100].span(),
        false,
    )
        .unwrap_syscall();
    let reg = IRegistryDispatcher { contract_address: reg_addr };

    let h1 = reg_hash(reg_addr, 'SET_ROLE', 1, array![support.into(), ROLE_SUPPORT.into()]);
    set_contract_address(owner);
    reg.propose_action(h1, false);
    set_contract_address(checker);
    reg.approve_action(h1);
    let h2 = reg_hash(reg_addr, 'SET_ROLE', 2, array![comp.into(), ROLE_COMPLIANCE.into()]);
    set_contract_address(owner);
    reg.propose_action(h2, false);
    set_contract_address(checker);
    reg.approve_action(h2);
    let h3 = reg_hash(reg_addr, 'SET_ROLE', 3, array![attester.into(), ROLE_ATTESTER.into()]);
    set_contract_address(owner);
    reg.propose_action(h3, false);
    set_contract_address(checker);
    reg.approve_action(h3);
    set_block_timestamp(1105);
    set_contract_address(owner);
    reg.execute_set_role(1, support, ROLE_SUPPORT);
    reg.execute_set_role(2, comp, ROLE_COMPLIANCE);
    reg.execute_set_role(3, attester, ROLE_ATTESTER);

    set_contract_address(attacker);
    reg.grant_disclosure('G1', support, 'S_ATK', 'SUPPORT', 2000, true);
    set_contract_address(user);
    reg.grant_disclosure('G1', support, 'S_USER', 'SUPPORT', 2000, true);
    assert(reg.is_disclosure_valid('G1', user, support, 'S_USER'), 'no squat');

    set_contract_address(support);
    let e1 = reg.record_scoped_access(user, 'G1', 'S_USER', 'TICKET_1');
    assert(e1 == 1, 'logged');

    set_contract_address(user);
    reg.revoke_disclosure('G1');
    assert(!reg.is_disclosure_valid('G1', user, support, 'S_USER'), 'revoked');

    set_contract_address(attester);
    reg.issue_credential('CRED1', user, 'INCOME', 'CM1', 9000);
    assert(reg.verify_credential(attester, 'CRED1', user, 'INCOME', 'CM1'), 'cred ok');

    set_contract_address(security);
    reg.pause();
    reg.revoke_credential(attester, 'CRED1');
    assert(!reg.verify_credential(attester, 'CRED1', user, 'INCOME', 'CM1'), 'emerg rev');

    let hu = reg_hash(reg_addr, 'UNPAUSE', 4, array![]);
    set_contract_address(owner);
    reg.propose_action(hu, true);
    set_contract_address(checker);
    reg.approve_action(hu);
    set_contract_address(owner);
    reg.execute_unpause(4);

    let hr = reg_hash(reg_addr, 'ROTATE_AUDITOR', 5, array![ax2, ay2]);
    set_contract_address(owner);
    reg.propose_action(hr, false);
    set_contract_address(checker);
    reg.approve_action(hr);
    set_block_timestamp(1210);
    set_contract_address(owner);
    reg.execute_auditor_rotation(5, ax2, ay2);
    let (ep, cur, _) = reg.current_auditor();
    let (old, _) = reg.auditor_at(1);
    assert(ep == 2 && cur == PubKey { x: ax2, y: ay2 } && old == PubKey { x: ax1, y: ay1 }, 'hist');
}

#[test]
#[should_panic(expected: ('grant', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_support_disclosure_ttl_over_7_days_rejected() {
    set_chain_id('SN_SEPOLIA');
    set_block_timestamp(1000);
    let (ax1, ay1) = scalar_mul_g(701);
    let (reg_addr, _) = deploy_syscall(
        ObibaComplianceRegistry::TEST_CLASS_HASH.try_into().unwrap(),
        42,
        array![addr(0xA1).into(), addr(0xA2).into(), addr(0xA3).into(), ax1, ay1, 100].span(),
        false,
    )
        .unwrap_syscall();
    let reg = IRegistryDispatcher { contract_address: reg_addr };
    set_contract_address(addr(0xC1));
    reg.grant_disclosure('G1', addr(0xE1), 'SCOPE', 'SUPPORT', 1000 + 604801, true);
}

#[test]
#[should_panic(expected: ('grant', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_support_scoped_access_after_revoke_rejected() {
    set_chain_id('SN_SEPOLIA');
    set_block_timestamp(1000);
    let owner = addr(0xA1);
    let checker = addr(0xA2);
    let security = addr(0xA3);
    let support = addr(0xE1);
    let user = addr(0xC1);
    let (ax1, ay1) = scalar_mul_g(701);
    let (reg_addr, _) = deploy_syscall(
        ObibaComplianceRegistry::TEST_CLASS_HASH.try_into().unwrap(),
        43,
        array![owner.into(), checker.into(), security.into(), ax1, ay1, 100].span(),
        false,
    )
        .unwrap_syscall();
    let reg = IRegistryDispatcher { contract_address: reg_addr };
    let h1 = reg_hash(reg_addr, 'SET_ROLE', 1, array![support.into(), ROLE_SUPPORT.into()]);
    set_contract_address(owner);
    reg.propose_action(h1, false);
    set_contract_address(checker);
    reg.approve_action(h1);
    set_block_timestamp(1105);
    set_contract_address(owner);
    reg.execute_set_role(1, support, ROLE_SUPPORT);
    set_contract_address(user);
    reg.grant_disclosure('G1', support, 'SCOPE', 'SUPPORT', 2000, true);
    reg.revoke_disclosure('G1');
    set_contract_address(support);
    reg.record_scoped_access(user, 'G1', 'SCOPE', 'TICKET_2');
}

#[test]
#[should_panic(expected: ('grant', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_support_scoped_access_after_expiry_rejected() {
    set_chain_id('SN_SEPOLIA');
    set_block_timestamp(1000);
    let owner = addr(0xA1);
    let checker = addr(0xA2);
    let security = addr(0xA3);
    let support = addr(0xE1);
    let user = addr(0xC1);
    let (ax1, ay1) = scalar_mul_g(701);
    let (reg_addr, _) = deploy_syscall(
        ObibaComplianceRegistry::TEST_CLASS_HASH.try_into().unwrap(),
        44,
        array![owner.into(), checker.into(), security.into(), ax1, ay1, 100].span(),
        false,
    )
        .unwrap_syscall();
    let reg = IRegistryDispatcher { contract_address: reg_addr };
    let h1 = reg_hash(reg_addr, 'SET_ROLE', 1, array![support.into(), ROLE_SUPPORT.into()]);
    set_contract_address(owner);
    reg.propose_action(h1, false);
    set_contract_address(checker);
    reg.approve_action(h1);
    set_block_timestamp(1105);
    set_contract_address(owner);
    reg.execute_set_role(1, support, ROLE_SUPPORT);
    set_contract_address(user);
    reg.grant_disclosure('G1', support, 'SCOPE', 'SUPPORT', 2000, true);
    set_block_timestamp(2001);
    set_contract_address(support);
    reg.record_scoped_access(user, 'G1', 'SCOPE', 'TICKET_3');
}

#[test]
#[should_panic(expected: ('operator', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_revoked_support_cannot_log_scoped_access() {
    set_chain_id('SN_SEPOLIA');
    set_block_timestamp(1000);
    let owner = addr(0xA1);
    let checker = addr(0xA2);
    let security = addr(0xA3);
    let support = addr(0xE1);
    let user = addr(0xC1);
    let (ax1, ay1) = scalar_mul_g(701);
    let (reg_addr, _) = deploy_syscall(
        ObibaComplianceRegistry::TEST_CLASS_HASH.try_into().unwrap(),
        45,
        array![owner.into(), checker.into(), security.into(), ax1, ay1, 100].span(),
        false,
    )
        .unwrap_syscall();
    let reg = IRegistryDispatcher { contract_address: reg_addr };
    let h1 = reg_hash(reg_addr, 'SET_ROLE', 1, array![support.into(), ROLE_SUPPORT.into()]);
    set_contract_address(owner);
    reg.propose_action(h1, false);
    set_contract_address(checker);
    reg.approve_action(h1);
    set_block_timestamp(1105);
    set_contract_address(owner);
    reg.execute_set_role(1, support, ROLE_SUPPORT);
    set_contract_address(user);
    reg.grant_disclosure('G1', support, 'SCOPE', 'SUPPORT', 2000, true);
    set_contract_address(security);
    reg.emergency_revoke_role(support, ROLE_SUPPORT);
    set_contract_address(support);
    reg.record_scoped_access(user, 'G1', 'SCOPE', 'TICKET_4');
}

#[test]
#[should_panic(expected: ('gateway only', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_gateway_enforced_ledger_blocks_direct_eoa_bypass() {
    let env = setup_env();
    env.ledger.set_enforce_gateway(env.gateway.contract_address);
    set_contract_address(addr(0xC1));
    env.ledger.withdraw(1, 2, addr(0xD1), 1);
}

#[test]
fn test_invariant_conservation_and_cap_fuzz_simulation() {
    let env = setup_env();
    env.ledger.set_enforce_gateway(env.gateway.contract_address);
    let u1 = addr(0xC1);
    let u2 = addr(0xC2);
    let u3 = addr(0xC3);
    let ext = addr(0xD1);

    set_contract_address(env.ops);
    env.gateway.admit_account(u1, 1, true, true);
    env.gateway.admit_account(u2, 1, true, true);
    env.gateway.admit_account(u3, 2, true, true);

    let (x1, y1, rx1, ry1, s1) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, u1, 0, 11, 21);
    set_contract_address(u1);
    env.gateway.register_confidential_key(x1, y1, rx1, ry1, s1);
    let (x2, y2, rx2, ry2, s2) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, u2, 0, 12, 22);
    set_contract_address(u2);
    env.gateway.register_confidential_key(x2, y2, rx2, ry2, s2);
    let (x3, y3, rx3, ry3, s3) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, u3, 0, 13, 23);
    set_contract_address(u3);
    env.gateway.register_confidential_key(x3, y3, rx3, ry3, s3);

    let init_per_user: u256 = 500000;
    env.token.mint(u1, init_per_user);
    env.token.mint(u2, init_per_user);
    env.token.mint(u3, init_per_user);
    let total_supply: u256 = init_per_user * 3;
    let mut expected_vault: u256 = 0;

    let mut seed: u64 = 0x5EED1234;
    let mut day: u64 = 1;
    let mut step: u32 = 0;
    while step < 30 {
        seed = (seed * 1103515245 + 12345) % 2147483648;
        if step % 10 == 0 {
            day += 1;
            set_block_timestamp(day * 86400 + 100);
        }
        let op = seed % 4;
        let units: u128 = ((seed / 7) % 10 + 1).into();
        let amount: u256 = u256 { low: units, high: 0 } * 1000;

        if op == 0 {
            set_contract_address(u1);
            env.token.approve(env.gateway.contract_address, amount);
            env.gateway.deposit_public_to_confidential(x1, y1, units);
            expected_vault += amount;
        } else if op == 1 {
            set_contract_address(u3);
            env.token.approve(env.gateway.contract_address, amount);
            env.gateway.deposit_public_to_confidential(x3, y3, units);
            expected_vault += amount;
        } else if op == 2 {
            set_contract_address(u1);
            env.gateway.confidential_transfer(array![x1, y1, x2, y2].span());
        } else {
            let (u3_used, g_used) = env.gateway.daily_exit_usage(day, u3);
            if expected_vault >= amount && u3_used + amount <= 200000 && g_used + amount <= 250000 {
                set_contract_address(u3);
                env.gateway.withdraw_confidential_to_public(
                    array![x3, y3, ext.into(), units.into()].span(),
                );
                expected_vault -= amount;
            }
        }

        assert(env.token.balance_of(env.gateway.contract_address) == 0, 'gw zero');
        assert(
            env.token.allowance(env.gateway.contract_address, env.ledger.contract_address) == 0,
            'zero al',
        );
        assert(env.token.balance_of(env.vault) == expected_vault, 'vault cons');
        let sum = env.token.balance_of(u1)
            + env.token.balance_of(u2)
            + env.token.balance_of(u3)
            + env.token.balance_of(ext)
            + env.token.balance_of(env.vault)
            + env.token.balance_of(env.gateway.contract_address);
        assert(sum == total_supply, 'supply cons');
        let (u1_exit, g_exit) = env.gateway.daily_exit_usage(day, u1);
        let (u3_exit, _) = env.gateway.daily_exit_usage(day, u3);
        assert(u1_exit <= 50000 && u3_exit <= 200000 && g_exit <= 250000, 'cap inv');
        step += 1;
    };
}

#[test]
#[should_panic(expected: ('rotation', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_expired_key_rotation_rejected() {
    let env = setup_env();
    let alice = addr(0xC1);
    set_contract_address(env.ops);
    env.gateway.admit_account(alice, 1, true, true);
    let (ax, ay, arx, ary, asig) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, alice, 0, 111, 222);
    set_contract_address(alice);
    env.gateway.register_confidential_key(ax, ay, arx, ary, asig);
    let (ax2, ay2, arx2, ary2, asig2) = sign_pop('SN_SEPOLIA', env.gateway.contract_address, alice, 1, 555, 666);
    env.gateway.propose_key_rotation(ax2, ay2, arx2, ary2, asig2);
    set_block_timestamp(1100 + KEY_ROTATION_WINDOW + 1);
    env.gateway.execute_key_rotation();
}

#[test]
#[should_panic(expected: ('auth', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_ops_admin_cannot_pause() {
    let env = setup_env();
    set_contract_address(env.ops);
    env.gateway.pause(PAUSE_DEPOSITS);
}

#[test]
#[should_panic(expected: ('auth', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_relayer_cannot_admit_or_freeze() {
    let env = setup_env();
    let relayer = addr(0xE2);
    set_contract_address(env.ops);
    env.gateway.set_relayer(relayer, true);
    set_contract_address(relayer);
    env.gateway.admit_account(addr(0xC9), 1, true, true);
}

#[test]
#[should_panic(expected: ('auth', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_security_admin_cannot_unpause() {
    let env = setup_env();
    set_contract_address(env.security);
    env.gateway.pause(PAUSE_WITHDRAWALS);
    let h = gw_hash(env.gateway.contract_address, 'UNPAUSE', 1, array![PAUSE_WITHDRAWALS.into()]);
    approve_and_wait_gw(env.gateway, env.owner, env.checker, h, true, 1000);
    set_contract_address(env.security);
    env.gateway.execute_unpause(1, PAUSE_WITHDRAWALS);
}

#[test]
#[should_panic(expected: ('operator', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_support_cannot_log_compliance_master_access() {
    set_chain_id('SN_SEPOLIA');
    set_block_timestamp(1000);
    let owner = addr(0xA1);
    let checker = addr(0xA2);
    let security = addr(0xA3);
    let support = addr(0xE1);
    let (ax1, ay1) = scalar_mul_g(701);
    let (reg_addr, _) = deploy_syscall(
        ObibaComplianceRegistry::TEST_CLASS_HASH.try_into().unwrap(),
        46,
        array![owner.into(), checker.into(), security.into(), ax1, ay1, 100].span(),
        false,
    )
        .unwrap_syscall();
    let reg = IRegistryDispatcher { contract_address: reg_addr };
    let h1 = reg_hash(reg_addr, 'SET_ROLE', 1, array![support.into(), ROLE_SUPPORT.into()]);
    set_contract_address(owner);
    reg.propose_action(h1, false);
    set_contract_address(checker);
    reg.approve_action(h1);
    set_block_timestamp(1105);
    set_contract_address(owner);
    reg.execute_set_role(1, support, ROLE_SUPPORT);
    set_contract_address(support);
    reg.record_compliance_access('CASE_1', 1, 'SCOPE_1');
}

#[test]
#[should_panic(expected: ('bypass', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_personal_account_execute_blocks_direct_ledger_call() {
    let env = setup_env();
    let (acc_addr, _) = deploy_syscall(
        ObibaPersonalAccount::TEST_CLASS_HASH.try_into().unwrap(),
        28,
        array![
            0x1234,
            addr(0xF1).into(),
            120,
            env.gateway.contract_address.into(),
            env.ledger.contract_address.into(),
            1,
        ]
            .span(),
        false,
    )
        .unwrap_syscall();
    let acc = IPersonalDispatcher { contract_address: acc_addr };
    set_version(3);
    set_contract_address(addr(0));
    acc.__execute__(
        array![
            Call {
                to: env.ledger.contract_address,
                selector: selector!("withdraw"),
                calldata: array![1, 2, 3, 4].span(),
            },
        ],
    );
}

#[test]
#[should_panic(expected: ('delay', 'ENTRYPOINT_FAILED'))]
fn test_adversarial_personal_recovery_cancelled_when_guardian_revoked() {
    let env = setup_env();
    let guardian = addr(0xF1);
    let (acc_addr, _) = deploy_syscall(
        ObibaPersonalAccount::TEST_CLASS_HASH.try_into().unwrap(),
        29,
        array![
            0x1234,
            guardian.into(),
            120,
            env.gateway.contract_address.into(),
            env.ledger.contract_address.into(),
            1,
        ]
            .span(),
        false,
    )
        .unwrap_syscall();
    let acc = IPersonalDispatcher { contract_address: acc_addr };
    set_contract_address(guardian);
    acc.initiate_recovery(0x9999);
    set_contract_address(acc_addr);
    acc.revoke_guardian();
    set_block_timestamp(1200);
    acc.finalize_recovery();
}
